"use strict";

/*
 * Tournament API routes extracted from the original routes/index.js.
 * Route handlers and SQL statements are preserved as supplied.
 */
module.exports = function registerTournamentRoutes(app, deps) {
  const { pool, cleanText, requireAuth, requireAdmin } = deps;

function tournamentDbReady(res) {
  if (!pool) {
    res.status(503).json({ error: "Database is not configured." });
    return false;
  }
  return true;
}

app.get("/api/tournament/tournaments", async (req, res, next) => {
  if (!tournamentDbReady(res)) return;
  try {
    const result = await pool.query(`
      SELECT t.id::text AS id, t.title, t.description, t.tournament_type, t.mode,
             t.registration_open, t.team_limit, t.map_name, t.entry_fee::float8 AS entry_fee,
             t.prize_pool::float8 AS prize_pool, t.prize_mode,
             t.prize_percentage::float8 AS prize_percentage,
             t.max_players, t.banner_url, t.scheduled_at, t.status,
             t.created_at,
             COUNT(r.id) FILTER (WHERE r.status='registered')::int AS registered_count
      FROM ft_tournaments t
      LEFT JOIN ft_tournament_registrations r ON r.tournament_id=t.id
      WHERE t.status <> 'cancelled'
      GROUP BY t.id
      ORDER BY t.scheduled_at ASC NULLS LAST, t.created_at DESC
    `);
    res.json({ tournaments: result.rows });
  } catch (e) { next(e); }
});

app.get("/api/tournament/tournaments/:id", async (req, res, next) => {
  if (!tournamentDbReady(res)) return;
  try {
    const id = Number.parseInt(req.params.id, 10);
    if (!Number.isSafeInteger(id) || id < 1) {
      return res.status(400).json({ error: "Invalid tournament ID." });
    }
    const result = await pool.query(`
      SELECT t.id::text AS id, t.title, t.description, t.tournament_type, t.mode,
             t.registration_open, t.team_limit, t.map_name, t.entry_fee::float8 AS entry_fee,
             t.prize_pool::float8 AS prize_pool, t.prize_mode,
             t.prize_percentage::float8 AS prize_percentage,
             t.max_players, t.banner_url, t.scheduled_at, t.status,
             t.created_at,
             COUNT(r.id) FILTER (WHERE r.status='registered')::int AS registered_count
      FROM ft_tournaments t
      LEFT JOIN ft_tournament_registrations r ON r.tournament_id=t.id
      WHERE t.id=$1
      GROUP BY t.id
    `, [id]);
    if (!result.rowCount) return res.status(404).json({ error: "Tournament not found." });
    res.json({ tournament: result.rows[0] });
  } catch (e) { next(e); }
});

app.get("/api/tournament/profile", requireAuth, async (req, res, next) => {
  try {
    const result = await pool.query(`
      SELECT tp.free_fire_name, tp.free_fire_uid, tp.updated_at,
             u.username, COALESCE(NULLIF(p.display_name,''),u.username) AS display_name,
             p.avatar_url
      FROM users u
      LEFT JOIN ft_profiles p ON p.user_id=u.id::text
      LEFT JOIN ft_tournament_profiles tp ON tp.user_id=u.id::text
      WHERE u.id::text=$1
      LIMIT 1
    `, [String(req.user.id)]);
    if (!result.rowCount) return res.status(404).json({ error: "Social profile not found." });
    res.json({ profile: result.rows[0] });
  } catch (e) { next(e); }
});

app.put("/api/tournament/profile", requireAuth, async (req, res, next) => {
  try {
    const freeFireName = cleanText(req.body.free_fire_name, 80);
    const freeFireUid = cleanText(req.body.free_fire_uid, 40);
    if (!freeFireName || !/^[0-9]{5,20}$/.test(freeFireUid)) {
      return res.status(400).json({
        error: "Enter your Free Fire name and a valid numeric UID (5–20 digits)."
      });
    }
    const result = await pool.query(`
      INSERT INTO ft_tournament_profiles(user_id,free_fire_name,free_fire_uid,updated_at)
      VALUES($1,$2,$3,NOW())
      ON CONFLICT(user_id) DO UPDATE SET
        free_fire_name=EXCLUDED.free_fire_name,
        free_fire_uid=EXCLUDED.free_fire_uid,
        updated_at=NOW()
      RETURNING free_fire_name,free_fire_uid,updated_at
    `, [String(req.user.id), freeFireName, freeFireUid]);
    res.json({ message: "Tournament profile saved.", profile: result.rows[0] });
  } catch (e) {
    if (e.code === "23505") {
      return res.status(409).json({ error: "This Free Fire UID is already linked to another account." });
    }
    next(e);
  }
});

app.post("/api/tournament/tournaments", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const title = cleanText(req.body.title, 120);
    const description = cleanText(req.body.description, 2000);
    const mode = cleanText(req.body.mode, 20);
    const tournamentType = normalizeTournamentType(req.body.tournament_type || req.body.type || "br-match");
    const mapName = cleanText(req.body.map_name || "Bermuda", 80);
    const entryFee = Number(req.body.entry_fee ?? 0);
    const prizePool = Number(req.body.prize_pool ?? 0);
    const prizeMode = cleanText(req.body.prize_mode || "fixed", 20);
    const prizePercentage = Number(req.body.prize_percentage ?? 0);
    const maxPlayers = Number.parseInt(req.body.max_players, 10);
    const bannerUrl = cleanText(req.body.banner_url, 2000);
    const scheduledAt = req.body.scheduled_at ? new Date(req.body.scheduled_at) : null;

    if (!title || !tournamentType || !["Solo","Duo","Squad"].includes(mode) ||
        !Number.isFinite(entryFee) || entryFee < 0 ||
        !Number.isFinite(prizePool) || prizePool < 0 ||
        !["fixed","dynamic"].includes(prizeMode) ||
        !Number.isFinite(prizePercentage) || prizePercentage < 0 || prizePercentage > 100 ||
        !Number.isSafeInteger(maxPlayers) || maxPlayers < 1 ||
        (scheduledAt && Number.isNaN(scheduledAt.getTime())) ||
        (bannerUrl && !/^https:\/\//i.test(bannerUrl))) {
      return res.status(400).json({ error: "Please provide valid tournament details." });
    }

    const result = await pool.query(`
      INSERT INTO ft_tournaments
        (title,description,tournament_type,mode,map_name,entry_fee,prize_pool,prize_mode,
         prize_percentage,max_players,team_limit,banner_url,scheduled_at,status,created_by)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'upcoming',$14)
      RETURNING id::text AS id,title,description,tournament_type,mode,map_name,
                entry_fee::float8 AS entry_fee,prize_pool::float8 AS prize_pool,
                prize_mode,prize_percentage::float8 AS prize_percentage,
                max_players,banner_url,scheduled_at,status,created_at
    `, [title,description,tournamentType,mode,mapName,entryFee,prizePool,prizeMode,
        prizePercentage,maxPlayers,tournamentType === "free-fire-cup" ? 13 : maxPlayers,bannerUrl,scheduledAt,String(req.user.id)]);
    res.status(201).json({ message: "Tournament created.", tournament: result.rows[0] });
  } catch (e) { next(e); }
});

app.patch("/api/tournament/tournaments/:id", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const id = Number.parseInt(req.params.id, 10);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: "Invalid tournament ID." });
    const current = await pool.query("SELECT * FROM ft_tournaments WHERE id=$1", [id]);
    if (!current.rowCount) return res.status(404).json({ error: "Tournament not found." });
    const old = current.rows[0], b = req.body;
    const title = b.title === undefined ? old.title : cleanText(b.title,120);
    const description = b.description === undefined ? old.description : cleanText(b.description,2000);
    const mode = b.mode === undefined ? old.mode : cleanText(b.mode,20);
    const tournamentType = b.tournament_type === undefined && b.type === undefined ? (old.tournament_type || "br-match") : normalizeTournamentType(b.tournament_type || b.type);
    const mapName = b.map_name === undefined ? old.map_name : cleanText(b.map_name,80);
    const entryFee = b.entry_fee === undefined ? Number(old.entry_fee) : Number(b.entry_fee);
    const prizePool = b.prize_pool === undefined ? Number(old.prize_pool) : Number(b.prize_pool);
    const prizeMode = b.prize_mode === undefined ? old.prize_mode : cleanText(b.prize_mode,20);
    const prizePercentage = b.prize_percentage === undefined ? Number(old.prize_percentage) : Number(b.prize_percentage);
    const maxPlayers = b.max_players === undefined ? old.max_players : Number.parseInt(b.max_players,10);
    const bannerUrl = b.banner_url === undefined ? old.banner_url : cleanText(b.banner_url,2000);
    const scheduledAt = b.scheduled_at === undefined ? old.scheduled_at : (b.scheduled_at ? new Date(b.scheduled_at) : null);
    const status = b.status === undefined ? old.status : cleanText(b.status,20);
    if (!title || !tournamentType || !["Solo","Duo","Squad"].includes(mode) ||
        !Number.isFinite(entryFee) || entryFee < 0 ||
        !Number.isFinite(prizePool) || prizePool < 0 ||
        !["fixed","dynamic"].includes(prizeMode) ||
        !Number.isFinite(prizePercentage) || prizePercentage < 0 || prizePercentage > 100 ||
        !Number.isSafeInteger(maxPlayers) || maxPlayers < 1 ||
        !["upcoming","live","completed","cancelled"].includes(status) ||
        (scheduledAt && Number.isNaN(new Date(scheduledAt).getTime())) ||
        (bannerUrl && !/^https:\/\//i.test(bannerUrl))) {
      return res.status(400).json({ error: "Invalid tournament details." });
    }
    const updated = await pool.query(`
      UPDATE ft_tournaments SET title=$1,description=$2,tournament_type=$3,mode=$4,map_name=$5,
        entry_fee=$6,prize_pool=$7,prize_mode=$8,prize_percentage=$9,
        max_players=$10,team_limit=$11,banner_url=$12,scheduled_at=$13,status=$14,updated_at=NOW()
      WHERE id=$15
      RETURNING id::text AS id,title,description,tournament_type,mode,map_name,
        entry_fee::float8 AS entry_fee,prize_pool::float8 AS prize_pool,
        prize_mode,prize_percentage::float8 AS prize_percentage,max_players,
        banner_url,scheduled_at,status,created_at
    `, [title,description,tournamentType,mode,mapName,entryFee,prizePool,prizeMode,
        prizePercentage,maxPlayers,tournamentType === "free-fire-cup" ? 13 : (old.team_limit || maxPlayers),bannerUrl,scheduledAt,status,id]);
    res.json({ tournament: updated.rows[0] });
  } catch (e) { next(e); }
});

app.delete("/api/tournament/tournaments/:id", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const id = Number.parseInt(req.params.id,10);
    if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: "Invalid tournament ID." });
    const result = await pool.query(
      "UPDATE ft_tournaments SET status='cancelled',updated_at=NOW() WHERE id=$1 RETURNING id",
      [id]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Tournament not found." });
    res.json({ message: "Tournament cancelled. Existing records were preserved." });
  } catch (e) { next(e); }
});



// ============================================================
// TOURNAMENT WALLET, MANUAL PAYMENTS & VERIFIED GAME HISTORY
// All money movements are isolated from the Social App wallet.
// ============================================================
app.get("/api/tournament/wallet", requireAuth, async (req, res, next) => {
  try {
    await pool.query(
      "INSERT INTO ft_tournament_wallets(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING",
      [String(req.user.id)]
    );
    const r = await pool.query(
      "SELECT balance::float8 AS balance, updated_at FROM ft_tournament_wallets WHERE user_id=$1",
      [String(req.user.id)]
    );
    res.json({ wallet: r.rows[0] });
  } catch (e) { next(e); }
});

app.get("/api/tournament/transactions", requireAuth, async (req, res, next) => {
  try {
    const r = await pool.query(`
      SELECT id::text AS id,type,amount::float8 AS amount,currency,
             payment_method,transaction_ref,destination,status,admin_note,created_at,updated_at
      FROM ft_tournament_transactions WHERE user_id=$1
      ORDER BY created_at DESC LIMIT 100
    `, [String(req.user.id)]);
    res.json({ transactions: r.rows });
  } catch (e) { next(e); }
});

app.post("/api/tournament/deposits", requireAuth, async (req, res, next) => {
  try {
    const amount = Number(req.body.amount);
    const method = cleanText(req.body.payment_method,80);
    const reference = cleanText(req.body.transaction_ref,160);
    if (!Number.isFinite(amount) || amount < 10 || amount > 10000000 || !method || !reference) {
      return res.status(400).json({ error: "Enter a valid amount, payment method and transaction reference." });
    }
    const configured = await pool.query("SELECT methods FROM ft_tournament_payment_settings WHERE id=1");
    const methods = configured.rows[0]?.methods || [];
    const selected = methods.find(x => String(x.code).toLowerCase() === method.toLowerCase() || String(x.name).toLowerCase() === method.toLowerCase());
    if (!selected || selected.enabled !== true) return res.status(400).json({error:"This Tournament Wallet payment method is not enabled by Admin."});
    const duplicate = await pool.query("SELECT id FROM ft_tournament_transactions WHERE LOWER(payment_method)=LOWER($1) AND transaction_ref=$2 LIMIT 1",[selected.name,reference]);
    if (duplicate.rowCount) return res.status(409).json({error:"This transaction reference has already been submitted."});
    const r = await pool.query(`
      INSERT INTO ft_tournament_transactions
        (user_id,type,amount,payment_method,transaction_ref,status)
      VALUES($1,'deposit',$2,$3,$4,'pending')
      RETURNING id::text AS id,type,amount::float8 AS amount,status,created_at
    `, [String(req.user.id),amount,selected.name,reference]);
    await pool.query(`INSERT INTO ft_notifications(recipient_id,actor_id,type,message) SELECT id::text,$1,'tournament_deposit',$2 FROM users WHERE LOWER(role)='admin'`,[String(req.user.id),`Tournament deposit request from ${req.user.username}.`]);
    res.status(201).json({ message:"Deposit submitted for Admin review.", transaction:r.rows[0] });
  } catch (e) { next(e); }
});

app.post("/api/tournament/withdrawals", requireAuth, async (req, res, next) => {
  const client = await pool.connect();
  try {
    const amount = Number(req.body.amount);
    const method = cleanText(req.body.payment_method,80);
    const destination = cleanText(req.body.destination,180);
    if (!Number.isFinite(amount) || amount < 10 || amount > 10000000 || !method || !destination) {
      return res.status(400).json({ error: "Enter a valid amount, withdrawal method and receiving account." });
    }
    await client.query("BEGIN");
    await client.query("INSERT INTO ft_tournament_wallets(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING",[String(req.user.id)]);
    const w = await client.query("SELECT balance FROM ft_tournament_wallets WHERE user_id=$1 FOR UPDATE",[String(req.user.id)]);
    const pending = await client.query(
      "SELECT COALESCE(SUM(amount),0)::numeric AS amount FROM ft_tournament_transactions WHERE user_id=$1 AND type='withdrawal' AND status='pending'",
      [String(req.user.id)]
    );
    if (Number(w.rows[0].balance) - Number(pending.rows[0].amount) < amount) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error:"Insufficient available Tournament Wallet balance." });
    }
    const configured = await client.query("SELECT methods FROM ft_tournament_payment_settings WHERE id=1");
    const methods = configured.rows[0]?.methods || [];
    const selected = methods.find(x => String(x.code).toLowerCase() === method.toLowerCase() || String(x.name).toLowerCase() === method.toLowerCase());
    if (!selected || selected.enabled !== true) { await client.query("ROLLBACK"); return res.status(400).json({error:"This Tournament Wallet withdrawal method is not enabled by Admin."}); }
    const r = await client.query(`
      INSERT INTO ft_tournament_transactions(user_id,type,amount,payment_method,destination,status)
      VALUES($1,'withdrawal',$2,$3,$4,'pending')
      RETURNING id::text AS id,type,amount::float8 AS amount,status,created_at
    `,[String(req.user.id),amount,selected.name,destination]);
    await client.query(`INSERT INTO ft_notifications(recipient_id,actor_id,type,message) SELECT id::text,$1,'tournament_withdrawal',$2 FROM users WHERE LOWER(role)='admin'`,[String(req.user.id),`Tournament withdrawal request from ${req.user.username}.`]);
    await client.query("COMMIT");
    res.status(201).json({message:"Withdrawal request submitted for Admin review.",transaction:r.rows[0]});
  } catch(e) {
    await client.query("ROLLBACK").catch(()=>{});
    next(e);
  } finally { client.release(); }
});

// Admin payment queue. Approvals are idempotent and balance updates are atomic.
app.get("/api/admin/tournament/transactions", requireAuth, requireAdmin, async (req,res,next) => {
  try {
    const status = cleanText(req.query.status || "pending",20);
    if (!["pending","approved","rejected","completed","all"].includes(status))
      return res.status(400).json({error:"Invalid status filter."});
    const r = await pool.query(`
      SELECT t.id::text AS id,t.user_id,u.username,t.type,t.amount::float8 AS amount,
        t.currency,t.payment_method,t.transaction_ref,t.destination,t.status,t.admin_note,t.created_at
      FROM ft_tournament_transactions t LEFT JOIN users u ON u.id::text=t.user_id
      WHERE ($1='all' OR t.status=$1) ORDER BY t.created_at ASC LIMIT 300
    `,[status]);
    res.json({transactions:r.rows});
  } catch(e) { next(e); }
});

app.patch("/api/admin/tournament/transactions/:id", requireAuth, requireAdmin, async (req,res,next) => {
  const client = await pool.connect();
  try {
    const id = Number.parseInt(req.params.id,10);
    const action = cleanText(req.body.action,20);
    const note = cleanText(req.body.admin_note,500);
    if (!Number.isSafeInteger(id) || id < 1 || !["approve","reject"].includes(action))
      return res.status(400).json({error:"Invalid transaction review request."});
    await client.query("BEGIN");
    const q = await client.query("SELECT * FROM ft_tournament_transactions WHERE id=$1 FOR UPDATE",[id]);
    if (!q.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({error:"Transaction not found."}); }
    const tx = q.rows[0];
    if (tx.status !== "pending") { await client.query("ROLLBACK"); return res.status(409).json({error:"This request has already been reviewed."}); }
    await client.query("INSERT INTO ft_tournament_wallets(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING",[tx.user_id]);
    if (action === "approve" && tx.type === "deposit") {
      await client.query("UPDATE ft_tournament_wallets SET balance=balance+$2,updated_at=NOW() WHERE user_id=$1",[tx.user_id,tx.amount]);
    }
    if (action === "approve" && tx.type === "withdrawal") {
      const w = await client.query("SELECT balance FROM ft_tournament_wallets WHERE user_id=$1 FOR UPDATE",[tx.user_id]);
      const pendingOthers = await client.query(
        "SELECT COALESCE(SUM(amount),0)::numeric AS amount FROM ft_tournament_transactions WHERE user_id=$1 AND type='withdrawal' AND status='pending' AND id<>$2",
        [tx.user_id,id]
      );
      if (Number(w.rows[0].balance) - Number(pendingOthers.rows[0].amount) < Number(tx.amount)) {
        await client.query("ROLLBACK");
        return res.status(409).json({error:"Wallet balance is no longer sufficient; request was not approved."});
      }
      await client.query("UPDATE ft_tournament_wallets SET balance=balance-$2,updated_at=NOW() WHERE user_id=$1",[tx.user_id,tx.amount]);
    }
    const status = action === "reject" ? "rejected" : (tx.type === "withdrawal" ? "completed" : "approved");
    const updated = await client.query(`
      UPDATE ft_tournament_transactions SET status=$1,admin_note=$2,reviewed_by=$3,
        reviewed_at=NOW(),updated_at=NOW() WHERE id=$4
      RETURNING id::text AS id,type,amount::float8 AS amount,status,admin_note,reviewed_at
    `,[status,note,String(req.user.id),id]);
    await client.query(`INSERT INTO ft_notifications(recipient_id,actor_id,type,message) VALUES($1,$2,'tournament_transaction',$3)`,[tx.user_id,String(req.user.id),`Your Tournament Wallet ${tx.type} request was ${status}. ${note}`]);
    await client.query("COMMIT");
    res.json({message:`Transaction ${status}.`,transaction:updated.rows[0]});
  } catch(e) {
    await client.query("ROLLBACK").catch(()=>{});
    next(e);
  } finally { client.release(); }
});

app.get("/api/tournament/game-history", requireAuth, async (req,res,next) => {
  try {
    const r = await pool.query(`
      SELECT h.id::text AS id,h.match_name,h.game_mode,h.played_at,h.player_or_team,
        h.rank,h.kills,h.result,h.prize_amount::float8 AS prize_amount,h.status
      FROM ft_tournament_game_history h
      WHERE h.user_id=$1 AND h.status='verified'
      ORDER BY h.played_at DESC NULLS LAST,h.created_at DESC LIMIT 100
    `,[String(req.user.id)]);
    res.json({history:r.rows});
  } catch(e) { next(e); }
});

app.get("/api/admin/tournament/game-history", requireAuth, requireAdmin, async (req,res,next) => {
  try {
    const status=cleanText(req.query.status || "pending",20);
    if (!["pending","verified","rejected","all"].includes(status))
      return res.status(400).json({error:"Invalid status filter."});
    const r=await pool.query(`
      SELECT h.id::text AS id,h.user_id,u.username,h.match_name,h.game_mode,h.played_at,
        h.player_or_team,h.rank,h.kills,h.result,h.prize_amount::float8 AS prize_amount,h.status
      FROM ft_tournament_game_history h LEFT JOIN users u ON u.id::text=h.user_id
      WHERE ($1='all' OR h.status=$1) ORDER BY h.created_at DESC LIMIT 300
    `,[status]);
    res.json({history:r.rows});
  } catch(e) { next(e); }
});

app.post("/api/admin/tournament/game-history", requireAuth, requireAdmin, async (req,res,next) => {
  try {
    const userId=cleanText(req.body.user_id,100);
    const matchName=cleanText(req.body.match_name,140);
    const gameMode=cleanText(req.body.game_mode,40);
    const playerOrTeam=cleanText(req.body.player_or_team,120);
    const result=cleanText(req.body.result,120);
    const rank=req.body.rank===null || req.body.rank==="" || req.body.rank===undefined ? null : Number(req.body.rank);
    const kills=Number(req.body.kills ?? 0);
    const prize=Number(req.body.prize_amount ?? 0);
    const playedAt=req.body.played_at ? new Date(req.body.played_at) : new Date();
    if (!userId || !matchName || !playerOrTeam || (rank!==null && (!Number.isInteger(rank)||rank<1)) ||
        !Number.isInteger(kills)||kills<0||!Number.isFinite(prize)||prize<0||Number.isNaN(playedAt.getTime()))
      return res.status(400).json({error:"Invalid game history details."});
    const r=await pool.query(`
      INSERT INTO ft_tournament_game_history
        (user_id,tournament_id,match_name,game_mode,played_at,player_or_team,rank,kills,result,prize_amount,status,verified_by)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'verified',$11)
      RETURNING id::text AS id,user_id,match_name,game_mode,played_at,player_or_team,rank,kills,result,prize_amount::float8 AS prize_amount,status
    `,[userId,req.body.tournament_id ? Number(req.body.tournament_id) : null,matchName,gameMode,playedAt,playerOrTeam,rank,kills,result,prize,String(req.user.id)]);
    if (prize > 0) {
      await pool.query("INSERT INTO ft_tournament_wallets(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING",[userId]);
      await pool.query("UPDATE ft_tournament_wallets SET balance=balance+$2,updated_at=NOW() WHERE user_id=$1",[userId,prize]);
      await pool.query(`INSERT INTO ft_tournament_transactions(user_id,type,amount,status,admin_note,reviewed_by,reviewed_at)
        VALUES($1,'prize',$2,'completed','Tournament prize credited',$3,NOW())`,[userId,prize,String(req.user.id)]);
    }
    res.status(201).json({history:r.rows[0]});
  } catch(e) { next(e); }
});



// ============================================================
// TOURNAMENT ADMIN <-> USER CONNECTION FIX (additive routes)
// ============================================================
const TOURNAMENT_TYPES = ["br-match", "clash-squad", "free-fire-cup"];
const TOURNAMENT_METHODS = ["bkash", "nagad", "rocket", "binance", "redotpay"];
const CUP_ROUND_COUNTS = [13, 10, 8, 4, 2, 1];

function normalizeTournamentType(value) {
  const v = cleanText(value, 30).toLowerCase().replace(/_/g, "-");
  return TOURNAMENT_TYPES.includes(v) ? v : "";
}
function teamPlayerCount(mode, type) {
  return type === "free-fire-cup" || mode === "Squad" ? 4 : mode === "Duo" ? 2 : 1;
}
function validatePlayers(players, expected) {
  if (!Array.isArray(players) || players.length !== expected) return "Exactly " + expected + " player(s) are required.";
  const seen = new Set();
  for (const p of players) {
    const name = cleanText(p?.name || p?.free_fire_name, 80);
    const uid = cleanText(p?.uid || p?.free_fire_uid, 20);
    if (!name || !/^[0-9]{5,20}$/.test(uid)) return "Every player needs a Free Fire name and numeric UID (5–20 digits).";
    if (seen.has(uid)) return "A player UID cannot be repeated in the same team.";
    seen.add(uid);
  }
  return "";
}

// Public payment methods are read-only to users; credentials/secrets are never stored here.
app.get("/api/tournament/payment-settings", async (req,res,next) => {
  try {
    const r = await pool.query("SELECT methods,updated_at FROM ft_tournament_payment_settings WHERE id=1");
    res.json({ methods: r.rows[0]?.methods || [], updated_at: r.rows[0]?.updated_at || null });
  } catch(e) { next(e); }
});
app.get("/api/admin/tournament/payment-settings", requireAuth, requireAdmin, async (req,res,next) => {
  try {
    const r = await pool.query("SELECT methods,updated_at FROM ft_tournament_payment_settings WHERE id=1");
    res.json({ methods: r.rows[0]?.methods || [], updated_at: r.rows[0]?.updated_at || null });
  } catch(e) { next(e); }
});
app.put("/api/admin/tournament/payment-settings", requireAuth, requireAdmin, async (req,res,next) => {
  try {
    if (!Array.isArray(req.body.methods)) return res.status(400).json({error:"methods must be an array."});
    const supplied = new Map();
    for (const item of req.body.methods) {
      const code = cleanText(item?.code,30).toLowerCase();
      if (!TOURNAMENT_METHODS.includes(code) || supplied.has(code)) return res.status(400).json({error:"Only bKash, Nagad, Rocket, Binance and RedotPay can be configured."});
      const account = cleanText(item.account || item.account_details,180);
      const instructions = cleanText(item.instructions,500);
      supplied.set(code,{code,name:({bkash:"bKash",nagad:"Nagad",rocket:"Rocket",binance:"Binance",redotpay:"RedotPay"})[code],enabled:Boolean(item.enabled) && Boolean(account),account,instructions});
    }
    const methods = TOURNAMENT_METHODS.map(code => supplied.get(code) || ({code,name:({bkash:"bKash",nagad:"Nagad",rocket:"Rocket",binance:"Binance",redotpay:"RedotPay"})[code],enabled:false,account:"",instructions:""}));
    const r = await pool.query(`INSERT INTO ft_tournament_payment_settings(id,methods,updated_by,updated_at) VALUES(1,$1::jsonb,$2,NOW()) ON CONFLICT(id) DO UPDATE SET methods=EXCLUDED.methods,updated_by=EXCLUDED.updated_by,updated_at=NOW() RETURNING methods,updated_at`,[JSON.stringify(methods),String(req.user.id)]);
    res.json({message:"Tournament payment settings saved.",methods:r.rows[0].methods,updated_at:r.rows[0].updated_at});
  } catch(e) { next(e); }
});

// Admin tournament list alias used by the Admin dashboard.
app.get("/api/admin/tournament/tournaments", requireAuth, requireAdmin, async (req,res,next) => {
  try {
    const r = await pool.query(`SELECT t.id::text AS id,t.title,t.description,t.tournament_type,t.mode,t.map_name,t.entry_fee::float8 AS entry_fee,t.prize_pool::float8 AS prize_pool,t.prize_mode,t.prize_percentage::float8 AS prize_percentage,t.max_players,t.team_limit,t.registration_open,t.banner_url,t.scheduled_at,t.status,COUNT(DISTINCT tm.id) FILTER(WHERE tm.status='approved')::int AS approved_teams,COUNT(DISTINCT tm.id)::int AS total_teams FROM ft_tournaments t LEFT JOIN ft_tournament_teams tm ON tm.tournament_id=t.id GROUP BY t.id ORDER BY t.created_at DESC`);
    res.json({tournaments:r.rows});
  } catch(e) { next(e); }
});

// Add/replace tournament type support while retaining old tournament fields and records.
app.post("/api/tournament/teams/register", requireAuth, async (req,res,next) => {
  const client = await pool.connect();
  try {
    const tournamentId = Number.parseInt(req.body.tournament_id,10);
    const teamName = cleanText(req.body.team_name,100) || req.user.username;
    if (!Number.isSafeInteger(tournamentId) || tournamentId < 1) {
      return res.status(400).json({error:"Valid tournament_id is required."});
    }

    await client.query("BEGIN");
    // Lock the tournament row so simultaneous joins cannot overbook the last slot.
    const t = await client.query(
      `SELECT id,tournament_type,mode,team_limit,max_players,registration_open,status,entry_fee,title,scheduled_at
       FROM ft_tournaments WHERE id=$1 FOR UPDATE`,
      [tournamentId]
    );
    if (!t.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({error:"Tournament not found."});
    }
    const tournament = t.rows[0];
    if (tournament.registration_open === false || tournament.status !== "upcoming") {
      await client.query("ROLLBACK");
      return res.status(409).json({error:"Registration is closed."});
    }
    if (tournament.scheduled_at && new Date(tournament.scheduled_at).getTime() <= Date.now()) {
      await client.query("ROLLBACK");
      return res.status(409).json({error:"Tournament registration has closed because the start time has passed."});
    }

    const type = normalizeTournamentType(tournament.tournament_type) || "br-match";
    const expected = teamPlayerCount(tournament.mode,type);
    const players = req.body.players;
    const problem = validatePlayers(players,expected);
    if (problem) {
      await client.query("ROLLBACK");
      return res.status(400).json({error:problem});
    }

    // Captain must use the Free Fire identity saved in their authenticated profile.
    const profile = await client.query(
      "SELECT free_fire_name,free_fire_uid FROM ft_tournament_profiles WHERE user_id=$1",
      [String(req.user.id)]
    );
    if (!profile.rowCount || !profile.rows[0].free_fire_name || !profile.rows[0].free_fire_uid) {
      await client.query("ROLLBACK");
      return res.status(400).json({error:"Save your Free Fire Name and UID in your Tournament Profile before joining."});
    }
    const captainName = cleanText(profile.rows[0].free_fire_name,80);
    const captainUid = cleanText(profile.rows[0].free_fire_uid,20);
    const submittedCaptain = players[0] || {};
    if (cleanText(submittedCaptain.name || submittedCaptain.free_fire_name,80) !== captainName ||
        cleanText(submittedCaptain.uid || submittedCaptain.free_fire_uid,20) !== captainUid) {
      await client.query("ROLLBACK");
      return res.status(400).json({error:"The first player must be your saved Free Fire profile."});
    }

    const normalized = players.map(p=>({
      name:cleanText(p.name || p.free_fire_name,80),
      uid:cleanText(p.uid || p.free_fire_uid,20)
    }));

    const existing = await client.query(
      "SELECT id FROM ft_tournament_teams WHERE tournament_id=$1 AND captain_user_id=$2 LIMIT 1",
      [tournamentId,String(req.user.id)]
    );
    if (existing.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({error:"You have already joined this tournament."});
    }

    const count = await client.query(
      "SELECT COUNT(*)::int AS n FROM ft_tournament_teams WHERE tournament_id=$1 AND status IN ('approved','pending')",
      [tournamentId]
    );
    const maxTeams = type === "free-fire-cup"
      ? 13
      : (Number(tournament.team_limit) > 0
          ? Number(tournament.team_limit)
          : Math.max(1,Math.floor(Number(tournament.max_players || expected) / expected)));
    if (Number(count.rows[0].n) >= maxTeams) {
      await client.query("ROLLBACK");
      return res.status(409).json({error:"All tournament slots are full."});
    }

    const fee = Number(tournament.entry_fee || 0);
    if (!Number.isFinite(fee) || fee < 0) {
      await client.query("ROLLBACK");
      return res.status(409).json({error:"Tournament entry fee is invalid. Please contact Admin."});
    }

    // For Solo, Duo and Squad the captain is the payer. Teammates do not need wallets.
    await client.query(
      "INSERT INTO ft_tournament_wallets(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING",
      [String(req.user.id)]
    );
    const wallet = await client.query(
      "SELECT balance FROM ft_tournament_wallets WHERE user_id=$1 FOR UPDATE",
      [String(req.user.id)]
    );
    if (Number(wallet.rows[0].balance) < fee) {
      await client.query("ROLLBACK");
      return res.status(400).json({error:`Insufficient Tournament Wallet balance. Required: ৳${fee.toLocaleString("en-BD")}.`});
    }

    if (fee > 0) {
      await client.query(
        "UPDATE ft_tournament_wallets SET balance=balance-$2,updated_at=NOW() WHERE user_id=$1",
        [String(req.user.id),fee]
      );
    }

    const team = await client.query(
      `INSERT INTO ft_tournament_teams(tournament_id,captain_user_id,team_name,players,status,admin_note,updated_at)
       VALUES($1,$2,$3,$4::jsonb,'approved','',NOW())
       RETURNING id::text AS id,tournament_id::text AS tournament_id,team_name,players,status,created_at`,
      [tournamentId,String(req.user.id),teamName,JSON.stringify(normalized)]
    );

    await client.query(
      `INSERT INTO ft_tournament_registrations(tournament_id,user_id,status)
       VALUES($1,$2,'registered')
       ON CONFLICT(tournament_id,user_id) DO UPDATE SET status='registered'`,
      [tournamentId,String(req.user.id)]
    );

    if (fee > 0) {
      await client.query(
        `INSERT INTO ft_tournament_transactions(user_id,type,amount,status,admin_note,reviewed_at,updated_at)
         VALUES($1,'entry_fee',$2,'completed',$3,NOW(),NOW())`,
        [String(req.user.id),fee,`Entry fee for ${tournament.title} (Team #${team.rows[0].id})`]
      );
    }

    await client.query("COMMIT");
    res.status(201).json({
      message:"Tournament joined successfully. No Admin approval is required.",
      team:team.rows[0],
      charged_amount:fee,
      payer_user_id:String(req.user.id)
    });
  } catch(e) {
    await client.query("ROLLBACK").catch(()=>{});
    if (e.code === "23505") return res.status(409).json({error:"You have already joined this tournament."});
    next(e);
  } finally {
    client.release();
  }
});

app.get("/api/tournament/my-teams", requireAuth, async (req,res,next) => {
  try { const r=await pool.query(`SELECT tm.id::text AS id,tm.tournament_id::text AS tournament_id,tm.team_name,tm.players,tm.status,tm.admin_note,tm.created_at,t.title,t.tournament_type,t.mode FROM ft_tournament_teams tm JOIN ft_tournaments t ON t.id=tm.tournament_id WHERE tm.captain_user_id=$1 ORDER BY tm.created_at DESC`,[String(req.user.id)]); res.json({teams:r.rows}); }
  catch(e){next(e);}
});
app.get("/api/admin/tournament/teams", requireAuth, requireAdmin, async (req,res,next) => {
  try { const status=cleanText(req.query.status||"all",20); if(!["all","pending","approved","rejected","disqualified"].includes(status)) return res.status(400).json({error:"Invalid team status."}); const r=await pool.query(`SELECT tm.id::text AS id,tm.tournament_id::text AS tournament_id,tm.captain_user_id,u.username,tm.team_name,tm.players,tm.status,tm.admin_note,tm.created_at,t.title,t.tournament_type,t.mode FROM ft_tournament_teams tm JOIN ft_tournaments t ON t.id=tm.tournament_id LEFT JOIN users u ON u.id::text=tm.captain_user_id WHERE ($1='all' OR tm.status=$1) ORDER BY tm.created_at DESC LIMIT 500`,[status]); res.json({teams:r.rows}); }
  catch(e){next(e);}
});
app.get("/api/admin/tournament/tournaments/:id/teams", requireAuth, requireAdmin, async (req,res,next) => {
  try { const id=Number.parseInt(req.params.id,10); if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:"Invalid tournament ID."}); const r=await pool.query(`SELECT tm.id::text AS id,tm.tournament_id::text AS tournament_id,tm.captain_user_id,u.username,tm.team_name,tm.players,tm.status,tm.admin_note,tm.created_at FROM ft_tournament_teams tm LEFT JOIN users u ON u.id::text=tm.captain_user_id WHERE tm.tournament_id=$1 ORDER BY tm.created_at`,[id]); res.json({teams:r.rows}); }
  catch(e){next(e);}
});
app.patch("/api/admin/tournament/teams/:teamId", requireAuth, requireAdmin, async (req,res,next) => {
  try { const id=Number.parseInt(req.params.teamId,10),status=cleanText(req.body.status||req.body.action,20).toLowerCase(),note=cleanText(req.body.admin_note,500); const nextStatus=({approve:"approved",reject:"rejected",disqualify:"disqualified",approved:"approved",rejected:"rejected",disqualified:"disqualified"})[status]; if(!Number.isSafeInteger(id)||id<1||!nextStatus)return res.status(400).json({error:"Choose approve, reject or disqualify."}); const r=await pool.query(`UPDATE ft_tournament_teams SET status=$1,admin_note=$2,updated_at=NOW() WHERE id=$3 RETURNING id::text AS id,tournament_id::text AS tournament_id,captain_user_id,team_name,players,status,admin_note`,[nextStatus,note,id]); if(!r.rowCount)return res.status(404).json({error:"Team registration not found."}); await pool.query(`INSERT INTO ft_notifications(recipient_id,actor_id,type,message) VALUES($1,$2,'tournament', $3)`,[r.rows[0].captain_user_id,String(req.user.id),`Your team ${r.rows[0].team_name} registration was ${nextStatus}. ${note}`]); res.json({team:r.rows[0]}); }
  catch(e){next(e);}
});

// Knockout setup and scoring. Free Fire Cup uses 13 -> 10 -> 8 -> 4 -> 2 -> 1.
app.get("/api/admin/tournament/tournaments/:id/knockout", requireAuth, requireAdmin, async (req,res,next) => {
  try { const id=Number.parseInt(req.params.id,10); if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:"Invalid tournament ID."}); const r=await pool.query(`SELECT k.id::text AS id,k.round_number,k.round_name,k.team_id::text AS team_id,k.position,k.score,k.qualified,tm.team_name,tm.players FROM ft_tournament_knockout k JOIN ft_tournament_teams tm ON tm.id=k.team_id WHERE k.tournament_id=$1 ORDER BY k.round_number,k.position`,[id]); res.json({rounds:r.rows,expected_counts:CUP_ROUND_COUNTS}); }
  catch(e){next(e);}
});
app.post("/api/admin/tournament/tournaments/:id/knockout", requireAuth, requireAdmin, async (req,res,next) => {
  const client=await pool.connect();
  try { const id=Number.parseInt(req.params.id,10),round=Number.parseInt(req.body.round_number,10); if(!Number.isSafeInteger(id)||id<1||!Number.isSafeInteger(round)||round<1||round>6)return res.status(400).json({error:"Invalid tournament or round."}); const t=await client.query("SELECT tournament_type FROM ft_tournaments WHERE id=$1",[id]); if(!t.rowCount)return res.status(404).json({error:"Tournament not found."}); const isCup=normalizeTournamentType(t.rows[0].tournament_type)==="free-fire-cup"; const teams=Array.isArray(req.body.teams)?req.body.teams:[]; if(!teams.length)return res.status(400).json({error:"Select teams for this round."}); const expected=isCup?CUP_ROUND_COUNTS[round-1]:teams.length; if(isCup&&teams.length!==expected)return res.status(400).json({error:`Round ${round} must contain ${expected} teams.`}); const ids=teams.map(x=>Number.parseInt(typeof x==="object"?x.team_id:x,10)); if(ids.some(x=>!Number.isSafeInteger(x)||x<1)||new Set(ids).size!==ids.length)return res.status(400).json({error:"Team IDs must be unique valid IDs."}); await client.query("BEGIN"); const valid=await client.query("SELECT id FROM ft_tournament_teams WHERE tournament_id=$1 AND id=ANY($2::bigint[]) AND status='approved'",[id,ids]); if(valid.rowCount!==ids.length){await client.query("ROLLBACK");return res.status(400).json({error:"Every selected team must be approved and belong to this tournament."});} for(let i=0;i<ids.length;i++){const x=typeof teams[i]==="object"?teams[i]:{}; await client.query(`INSERT INTO ft_tournament_knockout(tournament_id,round_number,round_name,team_id,position,score,qualified) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(tournament_id,round_number,team_id) DO UPDATE SET round_name=EXCLUDED.round_name,position=EXCLUDED.position,score=EXCLUDED.score,qualified=EXCLUDED.qualified,updated_at=NOW()`,[id,round,`Round ${round}`,ids[i],Number.parseInt(x.position,10)||i+1,Number(x.score)||0,Boolean(x.qualified)]);} await client.query("COMMIT"); const out=await pool.query("SELECT id::text AS id,round_number,round_name,team_id::text AS team_id,position,score::float8 AS score,qualified FROM ft_tournament_knockout WHERE tournament_id=$1 AND round_number=$2 ORDER BY position",[id,round]); res.json({message:"Knockout round saved.",rounds:out.rows}); }
  catch(e){await client.query("ROLLBACK").catch(()=>{});next(e);} finally{client.release();}
});

// Compatibility aliases for the earlier Tournament Admin HTML route names.
app.get("/api/tournament/admin/tournaments/:id/teams", requireAuth, requireAdmin, async (req,res,next) => {
  try { const id=Number.parseInt(req.params.id,10); if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:"Invalid tournament ID."}); const r=await pool.query(`SELECT tm.id::text AS id,tm.tournament_id::text AS tournament_id,tm.captain_user_id,u.username,tm.team_name,tm.players,tm.status,tm.admin_note,tm.created_at FROM ft_tournament_teams tm LEFT JOIN users u ON u.id::text=tm.captain_user_id WHERE tm.tournament_id=$1 ORDER BY tm.created_at DESC`,[id]); res.json({teams:r.rows}); } catch(e){next(e);}
});
app.post("/api/tournament/admin/tournaments/:id/teams", requireAuth, requireAdmin, async (req,res,next) => {
  try { const id=Number.parseInt(req.params.id,10); const userId=cleanText(req.body.user_id,100); const teamName=cleanText(req.body.team_name,100); const players=req.body.players; if(!Number.isSafeInteger(id)||id<1||!userId||!teamName||!Array.isArray(players))return res.status(400).json({error:"Tournament, captain user, team name and players are required."}); const t=await pool.query("SELECT tournament_type,mode FROM ft_tournaments WHERE id=$1",[id]); if(!t.rowCount)return res.status(404).json({error:"Tournament not found."}); const expected=teamPlayerCount(t.rows[0].mode,normalizeTournamentType(t.rows[0].tournament_type)); const problem=validatePlayers(players,expected); if(problem)return res.status(400).json({error:problem}); const u=await pool.query("SELECT id FROM users WHERE id::text=$1 AND account_status='active'",[userId]); if(!u.rowCount)return res.status(404).json({error:"Captain user not found."}); const normalized=players.map(p=>({name:cleanText(p.name||p.free_fire_name,80),uid:cleanText(p.uid||p.free_fire_uid,20)})); const r=await pool.query(`INSERT INTO ft_tournament_teams(tournament_id,captain_user_id,team_name,players,status) VALUES($1,$2,$3,$4::jsonb,'approved') RETURNING id::text AS id,tournament_id::text AS tournament_id,team_name,players,status,created_at`,[id,userId,teamName,JSON.stringify(normalized)]); await pool.query(`INSERT INTO ft_tournament_registrations(tournament_id,user_id,status) VALUES($1,$2,'registered') ON CONFLICT(tournament_id,user_id) DO UPDATE SET status='registered'`,[id,userId]); res.status(201).json({team:r.rows[0]}); } catch(e){if(e.code==='23505')return res.status(409).json({error:"Team already exists for this user."});next(e);}
});
app.get("/api/tournament/admin/tournaments/:id/knockout", requireAuth, requireAdmin, async (req,res,next) => {
  try { const id=Number.parseInt(req.params.id,10); if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:"Invalid tournament ID."}); const r=await pool.query(`SELECT k.id::text AS id,k.round_number,k.round_name,k.team_id::text AS team_id,k.position,k.score::float8 AS score,k.qualified,tm.team_name,tm.players FROM ft_tournament_knockout k JOIN ft_tournament_teams tm ON tm.id=k.team_id WHERE k.tournament_id=$1 ORDER BY k.round_number,k.position`,[id]); res.json({rounds:r.rows,expected_counts:CUP_ROUND_COUNTS}); } catch(e){next(e);}
});
app.post("/api/tournament/admin/tournaments/:id/knockout", requireAuth, requireAdmin, (req,res,next) => { req.url = `/api/admin/tournament/tournaments/${req.params.id}/knockout`; next(); });
app.post("/api/tournament/tournaments/:id/register", requireAuth, (req,res,next) => { req.body.tournament_id=req.params.id; req.url="/api/tournament/teams/register"; next(); });
app.patch("/api/admin/tournament/tournaments/:id/teams/:teamId", requireAuth, requireAdmin, async (req,res,next) => {
  try { const id=Number.parseInt(req.params.teamId,10),status=cleanText(req.body.status||req.body.action,20).toLowerCase(),note=cleanText(req.body.admin_note,500); const mapped=({approve:"approved",reject:"rejected",disqualify:"disqualified",approved:"approved",rejected:"rejected",disqualified:"disqualified"})[status]; if(!Number.isSafeInteger(id)||id<1||!mapped)return res.status(400).json({error:"Invalid team review."}); const r=await pool.query(`UPDATE ft_tournament_teams SET status=$1,admin_note=$2,updated_at=NOW() WHERE id=$3 AND tournament_id=$4 RETURNING id::text AS id,captain_user_id,team_name,players,status,admin_note`,[mapped,note,id,Number.parseInt(req.params.id,10)]); if(!r.rowCount)return res.status(404).json({error:"Team not found."}); await pool.query(`INSERT INTO ft_notifications(recipient_id,actor_id,type,message) VALUES($1,$2,'tournament',$3)`,[r.rows[0].captain_user_id,String(req.user.id),`Your team ${r.rows[0].team_name} registration was ${mapped}. ${note}`]); res.json({team:r.rows[0]}); } catch(e){next(e);}
});

// Team registration listing for user-facing tournament detail pages.
app.get("/api/tournament/tournaments/:id/teams", async (req,res,next)=>{
  try { const id=Number.parseInt(req.params.id,10); if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:"Invalid tournament ID."}); const r=await pool.query(`SELECT id::text AS id,team_name,players,status,created_at FROM ft_tournament_teams WHERE tournament_id=$1 AND status='approved' ORDER BY created_at`,[id]); res.json({teams:r.rows}); }
  catch(e){next(e);}
});
};
