"use strict";

// Notification inbox and read-status routes extracted from the original routes/index.js.
module.exports = function registerNotificationRoutes(app, deps) {
  const { pool, requireAuth } = deps;

  app.get("/api/notifications", requireAuth, async (req, res, next) => {
    try {
      const id = String(req.user.id);
      const result = await pool.query(
        `SELECT
           n.*,
           u.username AS actor_username,
           p.display_name AS actor_display_name,
           p.avatar_url AS actor_avatar_url
         FROM ft_notifications n
         LEFT JOIN users u ON u.id::text=n.actor_id
         LEFT JOIN ft_profiles p ON p.user_id=n.actor_id
         WHERE n.recipient_id=$1
         ORDER BY n.id DESC
         LIMIT 100`,
        [id]
      );

      const unread = await pool.query(
        "SELECT COUNT(*) FROM ft_notifications WHERE recipient_id=$1 AND read_at IS NULL",
        [id]
      );

      res.json({
        notifications: result.rows,
        unread_count: Number(unread.rows[0].count)
      });
    } catch (e) {
      next(e);
    }
  });

  app.patch("/api/notifications/:id/read", requireAuth, async (req, res, next) => {
    try {
      const id = Number.parseInt(req.params.id, 10);
      if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({ error: "Invalid notification ID." });
      }

      const result = await pool.query(
        `UPDATE ft_notifications SET read_at=NOW()
         WHERE id=$1 AND recipient_id=$2 RETURNING id,read_at`,
        [id, String(req.user.id)]
      );

      if (!result.rowCount) {
        return res.status(404).json({ error: "Notification not found." });
      }
      res.json({ notification: result.rows[0] });
    } catch (e) {
      next(e);
    }
  });

  app.patch("/api/notifications/read-all", requireAuth, async (req, res, next) => {
    try {
      const result = await pool.query(
        `UPDATE ft_notifications SET read_at=NOW()
         WHERE recipient_id=$1 AND read_at IS NULL`,
        [String(req.user.id)]
      );
      res.json({
        message: "Notifications marked as read.",
        updated: result.rowCount
      });
    } catch (e) {
      next(e);
    }
  });
};
