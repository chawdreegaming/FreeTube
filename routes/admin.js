"use strict";

/**
 * Admin, moderator, notice and video-moderation routes.
 * Extracted without changing the original route handlers.
 */
module.exports = function registerAdminRoutes(app, deps) {
  const {
    pool, cleanText, requireAuth, requireAdmin, requireModeratorPermission,
    deleteSinglePost, notifyUser
  } = deps;

// ADMIN: dashboard
// Moderator management: only a full Admin can grant, edit or revoke access.
app.get("/api/admin/moderators", requireAuth, requireAdmin, async (req,res,next) => {
  try {
    const result = await pool.query(
      `SELECT m.user_id,u.username,u.email,m.permissions,m.active,
              m.granted_by,m.created_at,m.updated_at,
              grantor.username AS granted_by_username
       FROM ft_moderators m
       LEFT JOIN users u ON u.id::text=m.user_id
       LEFT JOIN users grantor ON grantor.id::text=m.granted_by
       ORDER BY m.created_at DESC`
    );
    res.json({ moderators: result.rows });
  } catch (e) { next(e); }
});

app.post("/api/admin/moderators", requireAuth, requireAdmin, async (req,res,next) => {
  try {
    const username = cleanText(req.body.username,50).replace(/^@/,"");
    const supplied = Array.isArray(req.body.permissions) ? req.body.permissions : ["moderation"];
    const allowed = ["moderation","reports"];
    const permissions = {};
    for (const key of allowed) permissions[key] = supplied.includes(key);
    if (!username) return res.status(400).json({error:"Enter the user's username."});
    if (!permissions.moderation && !permissions.reports) {
      return res.status(400).json({error:"Select at least one moderator permission."});
    }
    const found = await pool.query(
      `SELECT id::text AS id,username,email,role,account_status
       FROM users WHERE LOWER(username)=LOWER($1) LIMIT 1`,
      [username]
    );
    if (!found.rowCount) return res.status(404).json({error:"No user found with that username."});
    const user = found.rows[0];
    if (String(user.role).toLowerCase()==="admin") {
      return res.status(400).json({error:"An Admin does not need a Moderator grant."});
    }
    if (String(user.account_status).toLowerCase()!=="active") {
      return res.status(400).json({error:"This user account is not active."});
    }
    const result = await pool.query(
      `INSERT INTO ft_moderators(user_id,username,permissions,active,granted_by)
       VALUES($1,$2,$3::jsonb,TRUE,$4)
       ON CONFLICT(user_id) DO UPDATE SET username=EXCLUDED.username,
         permissions=EXCLUDED.permissions,active=TRUE,granted_by=EXCLUDED.granted_by,
         updated_at=NOW()
       RETURNING user_id,username,permissions,active,granted_by,created_at,updated_at`,
      [user.id,user.username,JSON.stringify(permissions),String(req.user.id)]
    );
    res.status(201).json({message:"Moderator access saved.",moderator:{...result.rows[0],email:user.email}});
  } catch(e) { next(e); }
});

app.patch("/api/admin/moderators/:userId", requireAuth, requireAdmin, async (req,res,next) => {
  try {
    const userId=cleanText(req.params.userId,100);
    if (req.body.active===false) {
      const r=await pool.query(
        `UPDATE ft_moderators SET active=FALSE,updated_at=NOW()
         WHERE user_id=$1 RETURNING user_id,username,permissions,active`,
        [userId]
      );
      if(!r.rowCount) return res.status(404).json({error:"Moderator not found."});
      return res.json({message:"Moderator access suspended.",moderator:r.rows[0]});
    }
    if (Array.isArray(req.body.permissions)) {
      const allowed=["moderation","reports"], permissions={};
      for(const key of allowed) permissions[key]=req.body.permissions.includes(key);
      if(!permissions.moderation&&!permissions.reports) return res.status(400).json({error:"Select at least one permission, or remove the moderator."});
      const r=await pool.query(
        `UPDATE ft_moderators SET permissions=$2::jsonb,active=TRUE,updated_at=NOW()
         WHERE user_id=$1 RETURNING user_id,username,permissions,active`,
        [userId,JSON.stringify(permissions)]
      );
      if(!r.rowCount) return res.status(404).json({error:"Moderator not found."});
      return res.json({message:"Moderator permissions updated.",moderator:r.rows[0]});
    }
    return res.status(400).json({error:"Provide active:false or a permissions array."});
  } catch(e) { next(e); }
});

app.delete("/api/admin/moderators/:userId", requireAuth, requireAdmin, async(req,res,next) => {
  try {
    const r=await pool.query(
      "DELETE FROM ft_moderators WHERE user_id=$1 RETURNING user_id,username",
      [cleanText(req.params.userId,100)]
    );
    if(!r.rowCount) return res.status(404).json({error:"Moderator not found."});
    res.json({message:"Moderator access removed.",moderator:r.rows[0]});
  } catch(e) { next(e); }
});

app.get("/api/admin/dashboard", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const result = await pool.query(`
      SELECT
        (SELECT COUNT(*)::int FROM users) AS total_users,
        (SELECT COUNT(*)::int FROM users WHERE account_status='active') AS active_users,
        (SELECT COUNT(*)::int FROM users WHERE account_status<>'active') AS blocked_users,
        (SELECT COUNT(*)::int FROM ft_posts) AS total_posts,
        (SELECT COUNT(*)::int FROM ft_post_reports WHERE status='pending') AS pending_reports
    `);
    res.json({ stats: result.rows[0] });
  } catch (e) {
    next(e);
  }
});

// ADMIN: search and list users
app.get("/api/admin/users", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const q = cleanText(req.query.q || "", 80).toLowerCase();
    const status = cleanText(req.query.status || "all", 20);
    if (!["all", "active", "blocked"].includes(status)) {
      return res.status(400).json({ error: "Invalid user status filter." });
    }

    const result = await pool.query(
      `SELECT u.id::text AS id,u.username,u.email,u.role,u.account_status,u.created_at,
              p.display_name,p.avatar_url,
              (SELECT COUNT(*)::int FROM ft_posts fp WHERE fp.user_id=u.id::text) AS posts_count
       FROM users u LEFT JOIN ft_profiles p ON p.user_id=u.id::text
       WHERE ($1='' OR LOWER(u.username) LIKE '%'||$1||'%'
                    OR LOWER(u.email) LIKE '%'||$1||'%')
         AND ($2='all'
              OR ($2='active' AND u.account_status='active')
              OR ($2='blocked' AND u.account_status<>'active'))
       ORDER BY u.created_at DESC NULLS LAST LIMIT 200`,
      [q, status]
    );
    res.json({ users: result.rows });
  } catch (e) {
    next(e);
  }
});

// ADMIN: ban or unban a normal user
app.patch("/api/admin/users/:id/status", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const targetId = cleanText(req.params.id, 100);
    const action = cleanText(req.body.action, 20).toLowerCase();

    if (!targetId || !["ban", "unban"].includes(action)) {
      return res.status(400).json({ error: "Provide a valid user ID and ban/unban action." });
    }
    if (targetId === String(req.user.id)) {
      return res.status(400).json({ error: "You cannot ban your own admin account." });
    }

    const target = await pool.query(
      "SELECT id,role FROM users WHERE id::text=$1 LIMIT 1",
      [targetId]
    );
    if (!target.rowCount) return res.status(404).json({ error: "User not found." });
    if (String(target.rows[0].role).toLowerCase() === "admin") {
      return res.status(403).json({ error: "Admin accounts cannot be banned here." });
    }

    const status = action === "ban" ? "banned" : "active";
    const updated = await pool.query(
      `UPDATE users SET account_status=$1
       WHERE id::text=$2
       RETURNING id,username,email,role,account_status,created_at`,
      [status, targetId]
    );

    res.json({
      message: action === "ban" ? "User banned." : "User unbanned.",
      user: updated.rows[0]
    });
  } catch (e) {
    next(e);
  }
});

// ADMIN: pending video posts only. Photos and already-reviewed posts are excluded.
app.get("/api/admin/posts", requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT p.id::text AS id,p.user_id,p.content,p.media_url,p.media_type,
              p.media_public_id,p.moderation_status,p.created_at,
              u.username,pr.display_name,
              (SELECT COUNT(*)::int FROM ft_post_reactions l WHERE l.post_id=p.id) AS like_count,
              (SELECT COUNT(*)::int FROM ft_comments c WHERE c.post_id=p.id) AS comment_count
       FROM ft_posts p LEFT JOIN users u ON u.id::text=p.user_id
       LEFT JOIN ft_profiles pr ON pr.user_id=p.user_id
       WHERE p.moderation_status='pending' AND LOWER(COALESCE(p.media_type,''))='video'
       ORDER BY p.created_at ASC LIMIT 200`
    );
    res.json({ posts: result.rows });
  } catch (e) {
    next(e);
  }
});

// ADMIN: review reported posts
app.get("/api/admin/reports", requireAuth, requireModeratorPermission("reports"), async (req, res, next) => {
  try {
    const status = cleanText(req.query.status || "pending", 20);
    if (!["pending", "reviewed", "dismissed", "all"].includes(status)) {
      return res.status(400).json({ error: "Invalid report status." });
    }

    const result = await pool.query(
      `SELECT r.id AS report_id,r.post_id,r.reporter_id,r.reason,r.status,
              r.created_at AS reported_at,p.user_id AS post_owner_id,
              p.content,p.media_url,p.media_type,p.media_public_id,
              reporter.username AS reporter_username,
              author.username AS author_username
       FROM ft_post_reports r JOIN ft_posts p ON p.id=r.post_id
       LEFT JOIN users reporter ON reporter.id::text=r.reporter_id
       LEFT JOIN users author ON author.id::text=p.user_id
       WHERE ($1='all' OR r.status=$1)
       ORDER BY CASE WHEN r.status='pending' THEN 0 ELSE 1 END,
                r.created_at DESC LIMIT 200`,
      [status]
    );

    res.json({ reports: result.rows });
  } catch (e) {
    next(e);
  }
});

app.patch("/api/admin/reports/:id", requireAuth, requireModeratorPermission("reports"), async (req, res, next) => {
  try {
    const id = Number.parseInt(req.params.id, 10);
    const action = cleanText(req.body.action, 30).toLowerCase();
    if (!Number.isSafeInteger(id) || id <= 0 || !["approve", "dismiss", "delete_post"].includes(action)) {
      return res.status(400).json({ error: "Action must be approve, dismiss or delete_post." });
    }

    if (action === "delete_post") {
      const report = await pool.query(
        "SELECT post_id FROM ft_post_reports WHERE id=$1 LIMIT 1", [id]
      );
      if (!report.rowCount) return res.status(404).json({ error: "Report not found." });
      const postId = Number(report.rows[0].post_id);
      const deleted = await deleteSinglePost(postId);
      if (!deleted.found) return res.status(404).json({ error: "Reported post no longer exists." });
      return res.json({
        message: "Reported post and its related database records were deleted.",
        report_id: id, post_id: String(postId), media_deleted: deleted.mediaDeleted,
        warning: deleted.mediaDeleted ? null : "The post was deleted, but its Cloudinary media could not be confirmed deleted."
      });
    }

    const status = action === "approve" ? "reviewed" : "dismissed";
    const result = await pool.query(
      `UPDATE ft_post_reports SET status=$1 WHERE id=$2
       RETURNING id,post_id,status`,
      [status, id]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Report not found." });
    res.json({ message: "Report updated.", report: result.rows[0] });
  } catch (e) {
    next(e);
  }
});

// Admin notices are broadcast to every active user as in-app notifications.
app.post("/api/admin/notices", requireAuth, requireAdmin, async(req,res,next)=>{try{const title=cleanText(req.body.title,160),body=cleanText(req.body.body,3000);if(!title||!body)return res.status(400).json({error:'Title and notice text are required.'});const n=await pool.query("INSERT INTO ft_admin_notices(admin_id,title,body) VALUES($1,$2,$3) RETURNING *",[String(req.user.id),title,body]);await pool.query(`INSERT INTO ft_notifications(recipient_id,actor_id,type,message) SELECT id::text,$1,'admin_notice',$2 FROM users WHERE account_status='active'`,[String(req.user.id),`${title}: ${body}`]);res.status(201).json({notice:n.rows[0],notified:true});}catch(e){next(e);}});
app.get("/api/admin/notices", requireAuth, requireAdmin, async(req,res,next)=>{try{const r=await pool.query("SELECT * FROM ft_admin_notices ORDER BY created_at DESC LIMIT 100");res.json({notices:r.rows});}catch(e){next(e);}});

// Fail-closed moderation helper endpoints. No claim of AI protection until provider/add-on is configured.
app.get("/api/admin/moderation/pending", requireAuth, requireModeratorPermission("moderation"), async(req,res,next)=>{try{const r=await pool.query(`SELECT p.id::text AS id,p.user_id,p.content,p.media_url,p.media_type,p.media_public_id,p.created_at,u.username FROM ft_posts p LEFT JOIN users u ON u.id::text=p.user_id WHERE p.moderation_status='pending' AND LOWER(COALESCE(p.media_type,''))='video' ORDER BY p.created_at ASC LIMIT 200`);res.json({posts:r.rows});}catch(e){next(e);}});
app.patch("/api/admin/moderation/posts/:id", requireAuth, requireModeratorPermission("moderation"), async(req,res,next)=>{
  try {
    const id=Number.parseInt(req.params.id,10), action=cleanText(req.body.action,20).toLowerCase();
    if(!Number.isSafeInteger(id)||!["approve","reject"].includes(action)) return res.status(400).json({error:"Action must be approve or reject."});
    const pending=await pool.query("SELECT id,user_id FROM ft_posts WHERE id=$1 AND moderation_status='pending' AND LOWER(COALESCE(media_type,''))='video'",[id]);
    if(!pending.rowCount) return res.status(404).json({error:"Pending video post not found."});

    if(action === "reject") {
      const deleted=await deleteSinglePost(id);
      if(!deleted.found) return res.status(404).json({error:"Pending video post not found."});
      // Notify the owner after deletion. This notification intentionally has no post_id.
      await pool.query("INSERT INTO ft_notifications(recipient_id,actor_id,type,message) VALUES($1,$2,'moderation',$3)",[String(pending.rows[0].user_id),String(req.user.id),"Your video post was rejected and deleted by an administrator."]);
      return res.json({message:"Video rejected and only that video post was deleted.",post_id:String(id),media_deleted:deleted.mediaDeleted,warning:deleted.mediaDeleted?null:"Post deleted, but Cloudinary media cleanup could not be confirmed."});
    }

    const r=await pool.query("UPDATE ft_posts SET moderation_status='approved',moderation_result=$1::jsonb WHERE id=$2 AND moderation_status='pending' AND LOWER(COALESCE(media_type,''))='video' RETURNING id::text AS id,user_id,moderation_status",[JSON.stringify({reviewed_by:String(req.user.id),reviewed_at:new Date().toISOString(),method:"manual_admin_review"}),id]);
    if(!r.rowCount) return res.status(404).json({error:"Pending video post not found."});
    await notifyUser(r.rows[0].user_id,req.user.id,"moderation","Your video post was approved and is now public.",id);
    res.json({post:r.rows[0]});
  } catch(e) { next(e); }
});

};
