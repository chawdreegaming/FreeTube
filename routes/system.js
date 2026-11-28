"use strict";

// Root and health-check endpoints extracted verbatim from the original routes/index.js.
module.exports = function registerSystemRoutes(app, deps) {
  const { pool, cloudinaryConfigured } = deps;

app.get("/", (req, res) => {
  res.json({ name: "FreeTube Backend API", status: "running", version: "3.1.0" });
});

app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    databaseConfigured: Boolean(pool),
    cloudinaryConfigured
  });
});

app.get("/api/health/database", async (req, res, next) => {
  if (!pool) return res.status(503).json({ status: "not_configured" });
  try {
    await pool.query("SELECT 1");
    res.json({ status: "connected" });
  } catch (e) {
    next(e);
  }
});
};
