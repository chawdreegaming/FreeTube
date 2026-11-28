"use strict";

/**
 * Moderator work routes for BOYS VS GIRLS.
 * Report review and video moderation handlers are preserved from admin.js.
 * Moderator access is enforced by requireModeratorPermission().
 */
module.exports = function registerModeratorRoutes(app, deps) {
  const { pool, cleanText, requireAuth, requireModeratorPermission, deleteSinglePost, notifyUser } = deps;

// ADMIN / AUTHORIZED MODERATOR: review complete report details.
app.get("/api/admin/reports", requireAuth, requireModeratorPermission("reports"), async (req, res, next) => {
  try {
    const status = cleanText(req.query.status || "pending", 20).toLowerCase();
    if (!["pending", "reviewed", "dismissed", "all"].includes(status)) {
      return res.status(400).json({ error: "Invalid report status." });
    }

    const result = await pool.query(
      `SELECT r.id AS report_id,r.post_id,r.reporter_id,r.reason,
              COALESCE(r.reason_category,r.reason) AS reason_category,
              r.details,r.status,r.created_at AS reported_at,
              r.reviewed_by,r.reviewed_at,r.resolution,r.moderator_note,
              p.user_id AS post_owner_id,p.content AS post_content,
              p.media_url AS post_media_url,p.media_type AS post_media_type,
              p.created_at AS post_created_at,
              reporter.username AS reporter_username,
              reporter.email AS reporter_email,
              reporter_profile.display_name AS reporter_display_name,
              reporter_profile.avatar_url AS reporter_avatar_url,
              author.username AS author_username,
              author_profile.display_name AS author_display_name,
              author_profile.avatar_url AS author_avatar_url,
              reviewer.username AS reviewed_by_username
       FROM ft_post_reports r
       LEFT JOIN ft_posts p ON p.id=r.post_id
       LEFT JOIN users reporter ON reporter.id::text=r.reporter_id
       LEFT JOIN ft_profiles reporter_profile ON reporter_profile.user_id=r.reporter_id
       LEFT JOIN users author ON author.id::text=p.user_id
       LEFT JOIN ft_profiles author_profile ON author_profile.user_id=p.user_id
       LEFT JOIN users reviewer ON reviewer.id::text=r.reviewed_by
       WHERE ($1='all' OR r.status=$1)
       ORDER BY CASE WHEN r.status='pending' THEN 0 ELSE 1 END,
                r.created_at DESC LIMIT 200`,
      [status]
    );
    res.json({ reports: result.rows });
  } catch (e) { next(e); }
});

// Only an Admin or a moderator with the reports permission can decide a report.
app.patch("/api/admin/reports/:id", requireAuth, requireModeratorPermission("reports"), async (req, res, next) => {
  try {
    const id = Number.parseInt(req.params.id, 10);
    const action = cleanText(req.body.action, 30).toLowerCase();
    const moderatorNote = cleanText(req.body.moderator_note || req.body.note || "", 2000);
    if (!Number.isSafeInteger(id) || id <= 0 || !["dismiss", "delete_post", "keep_under_review", "escalate"].includes(action)) {
      return res.status(400).json({ error: "Action must be dismiss, delete_post, keep_under_review or escalate." });
    }

    const existing = await pool.query(
      `SELECT r.id,r.post_id,r.status,r.reporter_id,r.reason,
              r.reason_category,r.details,r.created_at,p.user_id AS post_owner_id,
              p.content,p.media_url,p.media_type
       FROM ft_post_reports r LEFT JOIN ft_posts p ON p.id=r.post_id
       WHERE r.id=$1 LIMIT 1`, [id]
    );
    if (!existing.rowCount) return res.status(404).json({ error: "Report not found." });
    const postId = Number(existing.rows[0].post_id);

    if (action === "delete_post") {
      const deleted = await deleteSinglePost(postId);
      if (!deleted.found) return res.status(404).json({ error: "Reported post no longer exists." });
      // Report row is cascade-deleted with the post; preserve the decision and report snapshot
      // separately for the Admin audit trail.
      await pool.query(
        `INSERT INTO ft_post_report_actions
         (report_id,post_id,action,reviewed_by,moderator_note,report_snapshot)
         VALUES($1,$2,$3,$4,$5,$6::jsonb)`,
        [id, postId, action, String(req.user.id), moderatorNote || null, JSON.stringify(existing.rows[0])]
      );
      return res.json({
        message: "Reported post and its related database records were deleted.",
        report_id: id, post_id: String(postId), action,
        reviewed_by: String(req.user.id), moderator_note: moderatorNote,
        media_deleted: deleted.mediaDeleted,
        warning: deleted.mediaDeleted ? null : "The post was deleted, but its Cloudinary media could not be confirmed deleted."
      });
    }

    const status = action === "dismiss" ? "dismissed" : "pending";
    const resolution = action === "keep_under_review" ? "keep_under_review" : "escalated";
    const result = await pool.query(
      `UPDATE ft_post_reports
       SET status=$1,reviewed_by=$2,reviewed_at=NOW(),resolution=$3,moderator_note=$4
       WHERE id=$5
       RETURNING id,post_id,status,reviewed_by,reviewed_at,resolution,moderator_note`,
      [status, String(req.user.id), resolution, moderatorNote || null, id]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Report not found." });
    res.json({ message: "Report decision saved.", report: result.rows[0] });
  } catch (e) { next(e); }
});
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
