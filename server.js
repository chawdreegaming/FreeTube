require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const { Pool } = require("pg");
const crypto = require("crypto");
const { promisify } = require("util");
const multer = require("multer");
const cloudinary = require("cloudinary").v2;

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const scryptAsync = promisify(crypto.scrypt);

app.disable("x-powered-by");
app.use(helmet());
app.use(express.json({ limit: "100kb" }));

const allowedOrigins = (process.env.FRONTEND_ORIGIN || "")
  .split(",").map(x => x.trim()).filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    if (!origin || !allowedOrigins.length || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    callback(new Error("Origin not allowed by CORS"));
  },
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      max: 5,
      connectionTimeoutMillis: 10000,
      idleTimeoutMillis: 30000,
      ssl: process.env.DATABASE_SSL === "false"
        ? false
        : { rejectUnauthorized: false }
    })
  : null;

if (pool) {
  pool.on("error", e => console.error("Database pool error:", e.message));
}

const cloudinaryConfigured = Boolean(
  process.env.CLOUDINARY_CLOUD_NAME &&
  process.env.CLOUDINARY_API_KEY &&
  process.env.CLOUDINARY_API_SECRET
);

if (cloudinaryConfigured) {
  cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET,
    secure: true
  });
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024, files: 1 },
  fileFilter(req, file, callback) {
    const types = [
      "image/jpeg", "image/png", "image/webp", "image/gif",
      "video/mp4", "video/webm", "video/quicktime"
    ];
    if (!types.includes(file.mimetype)) {
      return callback(new Error(
        "Unsupported file type. Use JPG, PNG, WEBP, GIF, MP4 or WEBM."
      ));
    }
    callback(null, true);
  }
});

function cleanText(value, max = 2000) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function authReady(res) {
  if (!pool) {
    res.status(503).json({ error: "DATABASE_URL is not configured." });
    return false;
  }
  if (!process.env.JWT_SECRET ||
      Buffer.byteLength(process.env.JWT_SECRET, "utf8") < 32) {
    res.status(503).json({
      error: "JWT_SECRET must contain at least 32 bytes."
    });
    return false;
  }
  return true;
}

function makeUsernameBase(name) {
  let username = String(name || "")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 40);
  return username.length < 3 ? "user" : username;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  return scryptAsync(password, salt, 64)
    .then(key => `scrypt$${salt}$${key.toString("hex")}`);
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = String(storedHash).split("$");
    if (parts.length !== 3 || parts[0] !== "scrypt") return false;
    const expected = Buffer.from(parts[2], "hex");
    if (expected.length !== 64) return false;
    const actual = await scryptAsync(password, parts[1], 64);
    return crypto.timingSafeEqual(expected, actual);
  } catch (_) {
    return false;
  }
}

function createToken(user) {
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    sub: String(user.id),
    username: user.username,
    iat: now,
    exp: now + 7 * 24 * 60 * 60
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = crypto.createHmac("sha256", process.env.JWT_SECRET)
    .update(encoded).digest("base64url");
  return `${encoded}.${signature}`;
}

function verifyToken(token) {
  if (typeof token !== "string" || token.length > 4096) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encoded, supplied] = parts;
  const expected = crypto.createHmac("sha256", process.env.JWT_SECRET)
    .update(encoded).digest();
  const actual = Buffer.from(supplied, "base64url");
  if (actual.length !== expected.length ||
      !crypto.timingSafeEqual(actual, expected)) return null;
  try {
    const payload = JSON.parse(
      Buffer.from(encoded, "base64url").toString("utf8")
    );
    if (!payload.sub || !Number.isInteger(payload.exp) ||
        payload.exp <= Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch (_) {
    return null;
  }
}

async function requireAuth(req, res, next) {
  if (!authReady(res)) return;
  const match = (req.get("authorization") || "").match(/^Bearer\s+(.+)$/i);
  if (!match) return res.status(401).json({ error: "Authentication required." });
  const payload = verifyToken(match[1]);
  if (!payload) {
    return res.status(401).json({ error: "Invalid or expired access token." });
  }

  try {
    const result = await pool.query(
      `SELECT id, username, email, role, account_status, created_at
       FROM users WHERE id::text = $1 LIMIT 1`,
      [String(payload.sub)]
    );
    if (!result.rows.length) {
      return res.status(401).json({ error: "Account not found." });
    }
    const user = result.rows[0];
    if (String(user.account_status).toLowerCase() !== "active") {
      return res.status(403).json({ error: "This account is not active." });
    }
    req.user = user;
    next();
  } catch (e) {
    next(e);
  }
}

function requireAdmin(req, res, next) {
  if (String(req.user?.role || "").toLowerCase() !== "admin") {
    return res.status(403).json({ error: "Admin access required." });
  }
  next();
}

// Moderators receive only explicitly granted tools. Admins retain full access.
function requireModeratorPermission(permission) {
  return async function (req, res, next) {
    if (String(req.user?.role || "").toLowerCase() === "admin") return next();
    try {
      const result = await pool.query(
        `SELECT permissions FROM ft_moderators
         WHERE user_id=$1 AND active=TRUE LIMIT 1`,
        [String(req.user.id)]
      );
      const permissions = result.rows[0]?.permissions || {};
      if (permissions[permission] === true) return next();
      return res.status(403).json({
        error: "You do not have permission to use this moderation tool."
      });
    } catch (error) {
      next(error);
    }
  };
}

function publicUser(user) {
  return {
    id: String(user.id),
    username: user.username,
    email: user.email,
    role: user.role,
    account_status: user.account_status,
    created_at: user.created_at
  };
}

function checkFileSignature(buffer, type) {
  if (!buffer || buffer.length < 12) return false;
  if (type === "image/jpeg") {
    return buffer[0] === 255 && buffer[1] === 216 && buffer[2] === 255;
  }
  if (type === "image/png") {
    return buffer.subarray(0, 8).equals(
      Buffer.from([137,80,78,71,13,10,26,10])
    );
  }
  if (type === "image/gif") {
    return ["GIF87a", "GIF89a"].includes(
      buffer.subarray(0, 6).toString("ascii")
    );
  }
  if (type === "image/webp") {
    return buffer.subarray(0, 4).toString("ascii") === "RIFF" &&
      buffer.subarray(8, 12).toString("ascii") === "WEBP";
  }
  if (type === "video/mp4" || type === "video/quicktime") {
    return buffer.subarray(4, 8).toString("ascii") === "ftyp";
  }
  if (type === "video/webm") {
    return buffer.subarray(0, 4).equals(Buffer.from([26,69,223,163]));
  }
  return false;
}

function sendCloudinaryUpload(buffer, mimetype) {
  return new Promise((resolve, reject) => {
    const resourceType = mimetype.startsWith("video/") ? "video" : "image";
    const stream = cloudinary.uploader.upload_stream(
      {
        folder: "freetube", resource_type: resourceType,
        quality: "auto:good", fetch_format: "auto",
        ...(resourceType === "image"
          ? { transformation: [{ width: 1920, height: 1920, crop: "limit" }] }
          : { transformation: [{ width: 1280, crop: "limit" }] })
      },
      (error, result) => {
        if (error) return reject(error);
        resolve({
          url: result.secure_url,
          public_id: result.public_id,
          resource_type: result.resource_type,
          bytes: result.bytes
        });
      }
    );
    stream.end(buffer);
  });
}

async function initializeDatabase() {
  if (!pool) return;

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ft_profiles (
      user_id TEXT PRIMARY KEY,
      display_name VARCHAR(80),
      bio VARCHAR(500),
      avatar_url TEXT,
      cover_url TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ft_posts (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      content TEXT NOT NULL DEFAULT '',
      media_url TEXT,
      media_type VARCHAR(20),
      media_public_id TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ft_likes (
      post_id BIGINT NOT NULL REFERENCES ft_posts(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(post_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS ft_comments (
      id BIGSERIAL PRIMARY KEY,
      post_id BIGINT NOT NULL REFERENCES ft_posts(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      content VARCHAR(2000) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ft_messages (
      id BIGSERIAL PRIMARY KEY,
      sender_id TEXT NOT NULL,
      recipient_id TEXT NOT NULL,
      content VARCHAR(5000) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      read_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS ft_notifications (
      id BIGSERIAL PRIMARY KEY,
      recipient_id TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      type VARCHAR(30) NOT NULL,
      post_id BIGINT,
      message TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      read_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS ft_follows (
      follower_id TEXT NOT NULL,
      following_id TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(follower_id, following_id),
      CHECK(follower_id <> following_id)
    );

    CREATE TABLE IF NOT EXISTS ft_post_reports (
      id BIGSERIAL PRIMARY KEY,
      post_id BIGINT NOT NULL REFERENCES ft_posts(id) ON DELETE CASCADE,
      reporter_id TEXT NOT NULL,
      reason VARCHAR(500) NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending','reviewed','dismissed')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(post_id, reporter_id)
    );

    -- Additive report metadata: preserve existing reports while storing full user submissions and decisions.
    ALTER TABLE ft_post_reports ADD COLUMN IF NOT EXISTS reason_category VARCHAR(80);
    ALTER TABLE ft_post_reports ADD COLUMN IF NOT EXISTS details TEXT;
    ALTER TABLE ft_post_reports ADD COLUMN IF NOT EXISTS reviewed_by TEXT;
    ALTER TABLE ft_post_reports ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;
    ALTER TABLE ft_post_reports ADD COLUMN IF NOT EXISTS resolution VARCHAR(30);
    ALTER TABLE ft_post_reports ADD COLUMN IF NOT EXISTS moderator_note TEXT;

    CREATE TABLE IF NOT EXISTS ft_post_report_actions (
      id BIGSERIAL PRIMARY KEY,
      report_id BIGINT NOT NULL,
      post_id BIGINT NOT NULL,
      action VARCHAR(30) NOT NULL,
      reviewed_by TEXT NOT NULL,
      moderator_note TEXT,
      report_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ft_post_views (
      post_id BIGINT NOT NULL REFERENCES ft_posts(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      view_day DATE NOT NULL DEFAULT CURRENT_DATE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(post_id, user_id, view_day)
    );

    -- Shares reference the original post; media is never copied or re-uploaded.
    CREATE TABLE IF NOT EXISTS ft_post_shares (
      id BIGSERIAL PRIMARY KEY,
      post_id BIGINT NOT NULL REFERENCES ft_posts(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      caption VARCHAR(2000) NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(post_id,user_id)
    );
    CREATE INDEX IF NOT EXISTS ft_post_shares_user_idx
      ON ft_post_shares(user_id,created_at DESC);
    CREATE INDEX IF NOT EXISTS ft_post_shares_post_idx
      ON ft_post_shares(post_id,created_at DESC);

    ALTER TABLE ft_profiles ADD COLUMN IF NOT EXISTS location VARCHAR(120);
    ALTER TABLE ft_profiles ADD COLUMN IF NOT EXISTS hometown VARCHAR(120);
    ALTER TABLE ft_profiles ADD COLUMN IF NOT EXISTS birthday DATE;
    ALTER TABLE ft_profiles ADD COLUMN IF NOT EXISTS work VARCHAR(160);
    ALTER TABLE ft_profiles ADD COLUMN IF NOT EXISTS education VARCHAR(160);
    ALTER TABLE ft_profiles ADD COLUMN IF NOT EXISTS blue_badge_status VARCHAR(20) NOT NULL DEFAULT 'none';
    ALTER TABLE ft_profiles ADD COLUMN IF NOT EXISTS blue_badge_expires_at TIMESTAMPTZ;
    ALTER TABLE ft_profiles ADD COLUMN IF NOT EXISTS blue_badge_duration_months INTEGER;

    ALTER TABLE ft_posts ADD COLUMN IF NOT EXISTS moderation_status VARCHAR(20) NOT NULL DEFAULT 'approved';
    ALTER TABLE ft_posts ADD COLUMN IF NOT EXISTS moderation_result JSONB;
    ALTER TABLE ft_posts ADD COLUMN IF NOT EXISTS reaction_counts JSONB NOT NULL DEFAULT '{}'::jsonb;

    -- Photos never require moderation. Convert old pending photo posts to approved.
    UPDATE ft_posts SET moderation_status='approved'
      WHERE LOWER(COALESCE(media_type,''))='image' AND moderation_status='pending';

    ALTER TABLE ft_messages ADD COLUMN IF NOT EXISTS media_url TEXT;
    ALTER TABLE ft_messages ADD COLUMN IF NOT EXISTS media_type VARCHAR(20);
    ALTER TABLE ft_messages ADD COLUMN IF NOT EXISTS media_public_id TEXT;
    CREATE INDEX IF NOT EXISTS ft_messages_expiry_idx ON ft_messages(created_at);

    CREATE TABLE IF NOT EXISTS ft_post_reactions (
      post_id BIGINT NOT NULL REFERENCES ft_posts(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      reaction VARCHAR(16) NOT NULL CHECK (reaction IN ('love','haha','sad','angry')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(post_id,user_id)
    );
    CREATE TABLE IF NOT EXISTS ft_friend_requests (
      id BIGSERIAL PRIMARY KEY,
      sender_id TEXT NOT NULL,
      recipient_id TEXT NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','declined','cancelled')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(sender_id,recipient_id), CHECK(sender_id <> recipient_id)
    );
    CREATE TABLE IF NOT EXISTS ft_friends (
      user_id TEXT NOT NULL,
      friend_id TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY(user_id,friend_id), CHECK(user_id <> friend_id)
    );
    CREATE TABLE IF NOT EXISTS ft_admin_notices (
      id BIGSERIAL PRIMARY KEY,
      admin_id TEXT NOT NULL,
      title VARCHAR(160) NOT NULL,
      body VARCHAR(3000) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS ft_moderators (
      user_id TEXT PRIMARY KEY,
      username VARCHAR(50) NOT NULL,
      permissions JSONB NOT NULL DEFAULT '{"moderation":true,"reports":false}'::jsonb,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      granted_by TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS ft_moderators_active_idx
      ON ft_moderators(active);
    CREATE TABLE IF NOT EXISTS ft_monetization (
      user_id TEXT PRIMARY KEY,
      enabled BOOLEAN NOT NULL DEFAULT FALSE,
      status VARCHAR(20) NOT NULL DEFAULT 'pending',
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS ft_manual_payments (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      purpose VARCHAR(30) NOT NULL CHECK(purpose IN ('blue_badge','monetization','other')),
      amount NUMERIC(12,2) NOT NULL CHECK(amount > 0),
      duration_months INTEGER NOT NULL DEFAULT 1 CHECK(duration_months IN (1,3,6,12)),
      currency VARCHAR(8) NOT NULL DEFAULT 'BDT',
      method VARCHAR(40) NOT NULL,
      transaction_ref VARCHAR(160) NOT NULL,
      payer_account VARCHAR(160) NOT NULL DEFAULT '',
      status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
      admin_note VARCHAR(500),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ,
      UNIQUE(method,transaction_ref)
    );
    CREATE TABLE IF NOT EXISTS ft_payment_methods (
      id BIGSERIAL PRIMARY KEY,
      code VARCHAR(50) NOT NULL UNIQUE,
      name VARCHAR(80) NOT NULL,
      region VARCHAR(20) NOT NULL DEFAULT 'global' CHECK(region IN ('bangladesh','india','global')),
      currency VARCHAR(8) NOT NULL DEFAULT 'BDT',
      price_amount NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK(price_amount >= 0),
      account_name VARCHAR(160) NOT NULL DEFAULT '',
      account_details VARCHAR(500) NOT NULL DEFAULT '',
      instructions VARCHAR(1500) NOT NULL DEFAULT '',
      qr_image_url TEXT NOT NULL DEFAULT '',
      enabled BOOLEAN NOT NULL DEFAULT FALSE,
      sort_order INTEGER NOT NULL DEFAULT 100,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE ft_manual_payments ADD COLUMN IF NOT EXISTS duration_months INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE ft_payment_methods ADD COLUMN IF NOT EXISTS price_1_month NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK(price_1_month >= 0);
    ALTER TABLE ft_payment_methods ADD COLUMN IF NOT EXISTS price_3_months NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK(price_3_months >= 0);
    ALTER TABLE ft_payment_methods ADD COLUMN IF NOT EXISTS price_6_months NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK(price_6_months >= 0);
    ALTER TABLE ft_payment_methods ADD COLUMN IF NOT EXISTS price_12_months NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK(price_12_months >= 0);

    CREATE TABLE IF NOT EXISTS ft_password_resets (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TIMESTAMPTZ NOT NULL,
      used_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS ft_reactions_post_idx ON ft_post_reactions(post_id);
    CREATE INDEX IF NOT EXISTS ft_friend_requests_recipient_idx ON ft_friend_requests(recipient_id,status,created_at DESC);
    CREATE INDEX IF NOT EXISTS ft_manual_payments_status_idx ON ft_manual_payments(status,created_at DESC);

    CREATE INDEX IF NOT EXISTS ft_posts_created_idx
      ON ft_posts(created_at DESC);
    CREATE INDEX IF NOT EXISTS ft_comments_post_idx
      ON ft_comments(post_id, created_at);
    CREATE INDEX IF NOT EXISTS ft_messages_pair_idx
      ON ft_messages(sender_id, recipient_id, created_at);
    CREATE INDEX IF NOT EXISTS ft_notifications_recipient_idx
      ON ft_notifications(recipient_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS ft_follows_following_idx
      ON ft_follows(following_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS ft_reports_status_idx
      ON ft_post_reports(status, created_at DESC);
    CREATE INDEX IF NOT EXISTS ft_post_views_post_idx
      ON ft_post_views(post_id);

    -- Tournament tables are additive. Existing Social App tables/data are untouched.
    CREATE TABLE IF NOT EXISTS ft_tournament_profiles (
      user_id TEXT PRIMARY KEY,
      free_fire_name VARCHAR(80) NOT NULL DEFAULT '',
      free_fire_uid VARCHAR(40) NOT NULL UNIQUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ft_tournaments (
      id BIGSERIAL PRIMARY KEY,
      title VARCHAR(120) NOT NULL,
      description VARCHAR(2000) NOT NULL DEFAULT '',
      mode VARCHAR(20) NOT NULL DEFAULT 'Squad'
        CHECK (mode IN ('Solo','Duo','Squad')),
      map_name VARCHAR(80) NOT NULL DEFAULT 'Bermuda',
      entry_fee NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK (entry_fee >= 0),
      prize_pool NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK (prize_pool >= 0),
      prize_mode VARCHAR(20) NOT NULL DEFAULT 'fixed'
        CHECK (prize_mode IN ('fixed','dynamic')),
      prize_percentage NUMERIC(5,2) NOT NULL DEFAULT 0
        CHECK (prize_percentage >= 0 AND prize_percentage <= 100),
      max_players INTEGER NOT NULL DEFAULT 100 CHECK (max_players > 0),
      banner_url TEXT NOT NULL DEFAULT '',
      scheduled_at TIMESTAMPTZ,
      status VARCHAR(20) NOT NULL DEFAULT 'upcoming'
        CHECK (status IN ('upcoming','live','completed','cancelled')),
      created_by TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS ft_tournaments_status_date_idx
      ON ft_tournaments(status, scheduled_at);

    CREATE TABLE IF NOT EXISTS ft_tournament_registrations (
      id BIGSERIAL PRIMARY KEY,
      tournament_id BIGINT NOT NULL REFERENCES ft_tournaments(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'registered'
        CHECK (status IN ('registered','cancelled','disqualified')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(tournament_id, user_id)
    );

    CREATE INDEX IF NOT EXISTS ft_tournament_registrations_tournament_idx
      ON ft_tournament_registrations(tournament_id, created_at);

    -- Tournament Admin/User connection: all additions are isolated to tournament tables.
    ALTER TABLE ft_tournaments ADD COLUMN IF NOT EXISTS tournament_type VARCHAR(30) NOT NULL DEFAULT 'br-match';
    ALTER TABLE ft_tournaments ADD COLUMN IF NOT EXISTS registration_open BOOLEAN NOT NULL DEFAULT TRUE;
    ALTER TABLE ft_tournaments ADD COLUMN IF NOT EXISTS team_limit INTEGER;
    CREATE TABLE IF NOT EXISTS ft_tournament_teams (
      id BIGSERIAL PRIMARY KEY,
      tournament_id BIGINT NOT NULL REFERENCES ft_tournaments(id) ON DELETE CASCADE,
      captain_user_id TEXT NOT NULL,
      team_name VARCHAR(100) NOT NULL,
      players JSONB NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','disqualified')),
      admin_note VARCHAR(500) NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(tournament_id,captain_user_id)
    );
    CREATE INDEX IF NOT EXISTS ft_tournament_teams_list_idx ON ft_tournament_teams(tournament_id,status,created_at);
    CREATE TABLE IF NOT EXISTS ft_tournament_knockout (
      id BIGSERIAL PRIMARY KEY,
      tournament_id BIGINT NOT NULL REFERENCES ft_tournaments(id) ON DELETE CASCADE,
      round_number INTEGER NOT NULL CHECK(round_number BETWEEN 1 AND 6),
      round_name VARCHAR(40) NOT NULL,
      team_id BIGINT NOT NULL REFERENCES ft_tournament_teams(id) ON DELETE CASCADE,
      position INTEGER NOT NULL DEFAULT 0,
      score NUMERIC(12,2) NOT NULL DEFAULT 0,
      qualified BOOLEAN NOT NULL DEFAULT FALSE,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(tournament_id,round_number,team_id)
    );
    CREATE INDEX IF NOT EXISTS ft_tournament_knockout_round_idx ON ft_tournament_knockout(tournament_id,round_number,position);
    CREATE TABLE IF NOT EXISTS ft_tournament_payment_settings (
      id SMALLINT PRIMARY KEY DEFAULT 1 CHECK(id=1),
      methods JSONB NOT NULL DEFAULT '[{"code":"bkash","name":"bKash","enabled":false,"account":"","instructions":""},{"code":"nagad","name":"Nagad","enabled":false,"account":"","instructions":""},{"code":"rocket","name":"Rocket","enabled":false,"account":"","instructions":""},{"code":"binance","name":"Binance","enabled":false,"account":"","instructions":""},{"code":"redotpay","name":"RedotPay","enabled":false,"account":"","instructions":""}]'::jsonb,
      updated_by TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    INSERT INTO ft_tournament_payment_settings(id) VALUES(1) ON CONFLICT(id) DO NOTHING;
  `);

  const defaultPaymentMethods = [
    ['bkash','bKash','bangladesh','BDT',10],
    ['nagad','Nagad','bangladesh','BDT',20],
    ['rocket','Rocket','bangladesh','BDT',30],
    ['upi','UPI','india','INR',40],
    ['phonepe','PhonePe','india','INR',50],
    ['google_pay','Google Pay','india','INR',60],
    ['paytm','Paytm','india','INR',70],
    ['binance','Binance Crypto','global','USDT',80],
    ['redotpay','RedotPay','global','USDT',90]
  ];
  for (const [code,name,region,currency,sortOrder] of defaultPaymentMethods) {
    await pool.query(
      `INSERT INTO ft_payment_methods(code,name,region,currency,sort_order,enabled)
       VALUES($1,$2,$3,$4,$5,FALSE) ON CONFLICT(code) DO NOTHING`,
      [code,name,region,currency,sortOrder]
    );
  }


  // Tournament wallet and match history: additive schema; never alters Social App data.
  await pool.query(`
    CREATE TABLE IF NOT EXISTS ft_tournament_wallets (
      user_id TEXT PRIMARY KEY,
      balance NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK (balance >= 0),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS ft_tournament_transactions (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      type VARCHAR(20) NOT NULL CHECK (type IN ('deposit','withdrawal','entry_fee','prize')),
      amount NUMERIC(14,2) NOT NULL CHECK (amount > 0),
      currency VARCHAR(8) NOT NULL DEFAULT 'BDT',
      payment_method VARCHAR(80) NOT NULL DEFAULT '',
      transaction_ref VARCHAR(160) NOT NULL DEFAULT '',
      destination VARCHAR(180) NOT NULL DEFAULT '',
      status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','rejected','completed')),
      admin_note VARCHAR(500) NOT NULL DEFAULT '',
      reviewed_by TEXT,
      reviewed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS ft_tournament_tx_user_idx
      ON ft_tournament_transactions(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS ft_tournament_tx_status_idx
      ON ft_tournament_transactions(status, created_at DESC);
    CREATE TABLE IF NOT EXISTS ft_tournament_game_history (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      tournament_id BIGINT REFERENCES ft_tournaments(id) ON DELETE SET NULL,
      match_name VARCHAR(140) NOT NULL,
      game_mode VARCHAR(40) NOT NULL DEFAULT '',
      played_at TIMESTAMPTZ,
      player_or_team VARCHAR(120) NOT NULL DEFAULT '',
      rank INTEGER,
      kills INTEGER NOT NULL DEFAULT 0 CHECK (kills >= 0),
      result VARCHAR(120) NOT NULL DEFAULT '',
      prize_amount NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK (prize_amount >= 0),
      status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','verified','rejected')),
      verified_by TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS ft_tournament_history_user_idx
      ON ft_tournament_game_history(user_id, played_at DESC);
  `);

  const adminEmail = cleanText(process.env.ADMIN_EMAIL, 255).toLowerCase();
  if (adminEmail) {
    const result = await pool.query(
      "UPDATE users SET role='admin' WHERE LOWER(email)=$1 RETURNING id",
      [adminEmail]
    );
    if (!result.rowCount) {
      console.warn("ADMIN_EMAIL does not match an existing user.");
    }
  }
  console.log("FreeTube tables initialized.");
}


/* Register API routes from the routes folder. */
const registerRoutes = require("./routes");
const { purgeExpiredMessages } = registerRoutes(app, {
  pool,
  cloudinary,
  cloudinaryConfigured,
  upload,
  cleanText,
  authReady,
  makeUsernameBase,
  hashPassword,
  verifyPassword,
  createToken,
  requireAuth,
  requireAdmin,
  requireModeratorPermission,
  publicUser,
  checkFileSignature,
  sendCloudinaryUpload
});

app.use((req, res) => {
  res.status(404).json({ error: "Route not found." });
});

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error.message === "Origin not allowed by CORS") {
    return res.status(403).json({ error: "Origin not allowed." });
  }
  if (error instanceof multer.MulterError) {
    return res.status(400).json({
      error: error.code === "LIMIT_FILE_SIZE"
        ? "File is too large. Maximum size is 50 MB."
        : "Upload failed. Check the file and try again."
    });
  }
  if (error.message && error.message.startsWith("Unsupported file type")) {
    return res.status(400).json({ error: error.message });
  }

  console.error("Request failed:", {
    code: error.code,
    message: error.message
  });
  res.status(500).json({ error: "Internal server error." });
});

async function startServer() {
  try {
    if (pool) {
      await initializeDatabase();
      setInterval(() => purgeExpiredMessages().catch(e => console.error("Message cleanup failed:", e.message)), 5 * 60 * 1000).unref();
      await purgeExpiredMessages().catch(e => console.error("Initial message cleanup failed:", e.message));
    }
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`FreeTube API listening on port ${PORT}`);
    });
  } catch (e) {
    console.error("Startup failed:", e.message);
    process.exit(1);
  }
}

async function shutdown() {
  if (pool) await pool.end().catch(() => {});
  process.exit(0);
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
startServer();
