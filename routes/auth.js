"use strict";

// Authentication routes: registration, login and current-user profile.
module.exports = function registerAuthRoutes(app, deps) {
  const {
    pool, cleanText, authReady, makeUsernameBase, hashPassword,
    verifyPassword, createToken, requireAuth, publicUser
  } = deps;

app.post("/api/auth/register", async (req, res, next) => {
  if (!authReady(res)) return;
  let client;

  try {
    const fullName = cleanText(
      req.body.full_name || req.body.fullName || req.body.name, 80
    );
    const email = cleanText(req.body.email, 255).toLowerCase();
    const password = typeof req.body.password === "string"
      ? req.body.password : "";

    if (fullName.length < 2) {
      return res.status(400).json({ error: "Full name must contain at least 2 characters." });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: "Enter a valid email address." });
    }
    const bytes = Buffer.byteLength(password, "utf8");
    if (bytes < 8 || bytes > 128) {
      return res.status(400).json({ error: "Password must be 8-128 bytes long." });
    }

    const passwordHash = await hashPassword(password);
    const base = makeUsernameBase(fullName);
    client = await pool.connect();
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [base]);

    const existing = await client.query(
      "SELECT id FROM users WHERE LOWER(email)=LOWER($1) LIMIT 1",
      [email]
    );
    if (existing.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "This email is already registered." });
    }

    let user = null;
    for (let i = 0; i < 100; i++) {
      const suffix = i ? String(i + 1) : "";
      const username = suffix
        ? base.slice(0, 50 - suffix.length) + suffix
        : base;

      await client.query("SAVEPOINT username_attempt");
      try {
        const result = await client.query(
          `INSERT INTO users
             (username,email,password_hash,role,account_status)
           VALUES ($1,$2,$3,'creator','active')
           RETURNING id,username,email,role,account_status,created_at`,
          [username, email, passwordHash]
        );
        user = result.rows[0];
        await client.query("RELEASE SAVEPOINT username_attempt");
        break;
      } catch (e) {
        await client.query("ROLLBACK TO SAVEPOINT username_attempt");
        await client.query("RELEASE SAVEPOINT username_attempt");
        if (e.code !== "23505") throw e;

        const duplicateEmail = await client.query(
          "SELECT id FROM users WHERE LOWER(email)=LOWER($1) LIMIT 1",
          [email]
        );
        if (duplicateEmail.rowCount) {
          await client.query("ROLLBACK");
          return res.status(409).json({ error: "This email is already registered." });
        }
      }
    }

    if (!user) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "Could not generate a username." });
    }

    await client.query(
      `INSERT INTO ft_profiles(user_id,display_name)
       VALUES($1,$2)
       ON CONFLICT(user_id) DO NOTHING`,
      [String(user.id), fullName]
    );

    await client.query("COMMIT");
    res.status(201).json({
      message: "Account created successfully.",
      token: createToken(user),
      user: { ...publicUser(user), display_name: fullName }
    });
  } catch (e) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    next(e);
  } finally {
    if (client) client.release();
  }
});

app.post("/api/auth/login", async (req, res, next) => {
  if (!authReady(res)) return;

  try {
    const identifier = cleanText(
      req.body.identifier || req.body.email || req.body.username, 255
    );
    const password = typeof req.body.password === "string"
      ? req.body.password : "";

    if (!identifier || !password) {
      return res.status(400).json({ error: "Enter your email/username and password." });
    }

    const result = await pool.query(
      `SELECT id,username,email,password_hash,role,account_status,created_at
       FROM users
       WHERE LOWER(email)=LOWER($1) OR LOWER(username)=LOWER($1)
       LIMIT 1`,
      [identifier]
    );

    const user = result.rows[0];
    if (!user || !(await verifyPassword(password, user.password_hash))) {
      return res.status(401).json({ error: "Invalid username/email or password." });
    }
    if (String(user.account_status).toLowerCase() !== "active") {
      return res.status(403).json({ error: "This account is not active." });
    }

    await pool.query(
      `INSERT INTO ft_profiles(user_id,display_name)
       VALUES($1,$2) ON CONFLICT(user_id) DO NOTHING`,
      [String(user.id), user.username]
    );

    res.json({
      message: "Login successful.",
      token: createToken(user),
      user: publicUser(user)
    });
  } catch (e) {
    next(e);
  }
});

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

};
