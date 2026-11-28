"use strict";

// Post feed, publishing, editing, deletion, views, reactions, comments and reports.
// Extracted from the original routes/index.js without changing route handlers.
module.exports = function registerPostRoutes(app, deps) {
  const { pool, cleanText, requireAuth, cloudinary, cloudinaryConfigured } = deps;

  function notifyUser(recipientId, actorId, type, message, postId = null) {
    return pool.query(
      `INSERT INTO ft_notifications(recipient_id,actor_id,type,message,post_id) VALUES($1,$2,$3,$4,$5)`,
      [String(recipientId), String(actorId), type, message, postId]
    );
  }

  // Delete exactly one post, its dependent database rows, and only its own Cloudinary asset.
  // The database transaction commits before Cloudinary cleanup; cleanup failures are reported
  // without risking deletion of any other media asset.
  async function deleteSinglePost(postId) {
    const client = await pool.connect();
    let post = null;
    try {
      await client.query("BEGIN");
      const locked = await client.query(
        `SELECT id,user_id,media_public_id,media_type
         FROM ft_posts WHERE id=$1 FOR UPDATE`,
        [postId]
      );
      if (!locked.rowCount) {
        await client.query("ROLLBACK");
        return { found: false };
      }
      post = locked.rows[0];

      // Notifications do not have an ON DELETE CASCADE constraint. Remove only
      // notifications explicitly linked to this exact post ID.
      await client.query("DELETE FROM ft_notifications WHERE post_id=$1", [postId]);

      // Likes, reactions, comments, views and reports use ON DELETE CASCADE.
      await client.query("DELETE FROM ft_posts WHERE id=$1", [postId]);
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }

    let mediaDeleted = true;
    if (post.media_public_id) {
      if (!cloudinaryConfigured) {
        mediaDeleted = false;
      } else {
        try {
          const resourceType = String(post.media_type || "").toLowerCase() === "video" ? "video" : "image";
          await cloudinary.uploader.destroy(post.media_public_id, {
            resource_type: resourceType,
            invalidate: true
          });
        } catch (error) {
          mediaDeleted = false;
          console.error("Post media cleanup failed for post", String(postId), error.message);
        }
      }
    }
    return { found: true, mediaDeleted };
  }

  app.get("/api/posts", requireAuth, async (req, res, next) => {
    try {
      const result = await pool.query(
        `WITH feed_items AS (
           SELECT p.id AS post_id,p.created_at AS feed_created_at,
                  NULL::bigint AS share_id,NULL::text AS shared_by_id,
                  NULL::text AS shared_by_username,NULL::text AS shared_by_name,
                  ''::text AS share_caption,FALSE AS is_shared
           FROM ft_posts p
           JOIN users owner ON owner.id::text=p.user_id
           WHERE owner.account_status='active' AND p.moderation_status='approved'
           UNION ALL
           SELECT p.id,s.created_at,s.id,s.user_id,sh.username,
                  COALESCE(shp.display_name,sh.username),s.caption,TRUE
           FROM ft_post_shares s
           JOIN ft_posts p ON p.id=s.post_id
           JOIN users sh ON sh.id::text=s.user_id AND sh.account_status='active'
           JOIN users owner ON owner.id::text=p.user_id AND owner.account_status='active'
           LEFT JOIN ft_profiles shp ON shp.user_id=s.user_id
           WHERE p.moderation_status='approved'
         )
         SELECT p.id::text AS id,p.user_id,p.content,p.media_url,p.media_type,
                p.created_at,u.username,pr.display_name,pr.avatar_url,
                CASE WHEN pr.blue_badge_status='verified'
                       AND pr.blue_badge_expires_at IS NOT NULL
                       AND pr.blue_badge_expires_at > NOW()
                     THEN 'verified' ELSE 'none' END AS blue_badge_status,
                fi.is_shared,fi.share_id::text AS share_id,fi.shared_by_id,
                fi.shared_by_username,fi.shared_by_name,fi.share_caption,
                fi.feed_created_at,
                (SELECT COUNT(*) FROM ft_post_shares sc WHERE sc.post_id=p.id) AS share_count,
                (SELECT COUNT(*) FROM ft_post_reactions r WHERE r.post_id=p.id) AS reaction_count,
                (SELECT COALESCE(jsonb_object_agg(rc.reaction,rc.cnt),'{}'::jsonb)
                   FROM (SELECT reaction,COUNT(*)::int AS cnt FROM ft_post_reactions
                         WHERE post_id=p.id GROUP BY reaction) rc) AS reaction_counts,
                (SELECT COUNT(*) FROM ft_post_reactions r WHERE r.post_id=p.id) AS like_count,
                (SELECT COUNT(*) FROM ft_comments c WHERE c.post_id=p.id) AS comment_count,
                (SELECT COUNT(*) FROM ft_post_views v WHERE v.post_id=p.id) AS view_count,
                EXISTS(SELECT 1 FROM ft_post_reactions r
                       WHERE r.post_id=p.id AND r.user_id=$1) AS liked
         FROM feed_items fi
         JOIN ft_posts p ON p.id=fi.post_id
         JOIN users u ON u.id::text=p.user_id
         LEFT JOIN ft_profiles pr ON pr.user_id=p.user_id
         ORDER BY fi.feed_created_at DESC LIMIT 100`,
        [String(req.user.id)]
      );
      res.json({ posts: result.rows });
    } catch (e) {
      next(e);
    }
  });

  // Share any approved photo, video or text post to the current user's profile.
  // The share stores only a reference to the original post, never a media copy.
  app.post("/api/posts/:id/share", requireAuth, async (req,res,next) => {
    const id=Number.parseInt(req.params.id,10);
    const caption=cleanText(req.body.caption,2000);
    if(!Number.isSafeInteger(id)||id<=0) return res.status(400).json({error:"Invalid post ID."});
    try {
      const post=await pool.query(
        `SELECT p.id,p.user_id FROM ft_posts p JOIN users u ON u.id::text=p.user_id
         WHERE p.id=$1 AND p.moderation_status='approved' AND u.account_status='active'`,[id]
      );
      if(!post.rowCount) return res.status(404).json({error:"Post not found or not available."});
      if(String(post.rows[0].user_id)===String(req.user.id)) {
        return res.status(400).json({error:"You cannot share your own post to your profile."});
      }
      const shared=await pool.query(
        `INSERT INTO ft_post_shares(post_id,user_id,caption)
         VALUES($1,$2,$3)
         ON CONFLICT(post_id,user_id) DO UPDATE SET caption=EXCLUDED.caption,created_at=NOW()
         RETURNING id::text AS share_id,post_id::text AS post_id,user_id,caption,created_at`,
        [id,String(req.user.id),caption]
      );
      await notifyUser(post.rows[0].user_id,req.user.id,'share',`${req.user.username} shared your post.`,id);
      const count=await pool.query("SELECT COUNT(*)::int AS share_count FROM ft_post_shares WHERE post_id=$1",[id]);
      res.status(201).json({message:"Post shared to your profile.",share:shared.rows[0],share_count:count.rows[0].share_count});
    } catch(e){next(e);}
  });

  app.delete("/api/posts/:id/share", requireAuth, async (req,res,next) => {
    const id=Number.parseInt(req.params.id,10);
    if(!Number.isSafeInteger(id)||id<=0) return res.status(400).json({error:"Invalid post ID."});
    try {
      const removed=await pool.query(
        "DELETE FROM ft_post_shares WHERE post_id=$1 AND user_id=$2 RETURNING id",
        [id,String(req.user.id)]
      );
      if(!removed.rowCount) return res.status(404).json({error:"Your share was not found."});
      const count=await pool.query("SELECT COUNT(*)::int AS share_count FROM ft_post_shares WHERE post_id=$1",[id]);
      res.json({message:"Share removed from your profile.",share_count:count.rows[0].share_count});
    } catch(e){next(e);}
  });

  app.post("/api/posts", requireAuth, async (req, res, next) => {
    try {
      const content = cleanText(req.body.content, 5000);
      const mediaUrl = cleanText(req.body.media_url, 2000);
      const mediaType = cleanText(req.body.media_type, 20);
      const publicId = cleanText(req.body.media_public_id, 500);

      if (!content && !mediaUrl) {
        return res.status(400).json({ error: "Write something or upload media." });
      }
      if (mediaUrl && !mediaUrl.startsWith("https://res.cloudinary.com/")) {
        return res.status(400).json({ error: "Media URL must be a Cloudinary HTTPS URL." });
      }
      if (mediaUrl && !["image", "video"].includes(mediaType)) {
        return res.status(400).json({ error: "Invalid media type." });
      }

      // Only video posts require admin approval. Photos and text-only posts publish immediately.
      const moderationStatus = mediaUrl && mediaType === "video" ? "pending" : "approved";
      const result = await pool.query(
        `INSERT INTO ft_posts(user_id,content,media_url,media_type,media_public_id,moderation_status)
         VALUES($1,$2,$3,$4,$5,$6) RETURNING *`,
        [String(req.user.id),content,mediaUrl || null,mediaType || null,publicId || null,moderationStatus]
      );
      if (moderationStatus === "pending") {
        await pool.query(
          `INSERT INTO ft_notifications(recipient_id,actor_id,type,post_id,message)
           SELECT id::text,$1,'moderation_pending',$2,$3 FROM users WHERE LOWER(role)='admin'`,
          [String(req.user.id),result.rows[0].id,`A video post from ${req.user.username} is waiting for moderation.`]
        );
      }
      res.status(201).json({
        message: moderationStatus === "pending" ? "Post submitted and is awaiting moderation." : "Post published.",
        post: result.rows[0]
      });
    } catch (e) {
      next(e);
    }
  });

  app.put("/api/posts/:id", requireAuth, async (req, res, next) => {
    try {
      const id = Number.parseInt(req.params.id, 10);
      const content = cleanText(req.body.content, 5000);
      if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({ error: "Invalid post ID." });
      }

      const existing = await pool.query(
        "SELECT id,media_url FROM ft_posts WHERE id=$1 AND user_id=$2",
        [id, String(req.user.id)]
      );

      if (!existing.rowCount) {
        const anyPost = await pool.query("SELECT id FROM ft_posts WHERE id=$1", [id]);
        return res.status(anyPost.rowCount ? 403 : 404).json({
          error: anyPost.rowCount ? "You can only edit your own posts." : "Post not found."
        });
      }

      if (!content && !existing.rows[0].media_url) {
        return res.status(400).json({ error: "A post cannot be empty." });
      }

      const result = await pool.query(
        "UPDATE ft_posts SET content=$1 WHERE id=$2 RETURNING *",
        [content, id]
      );

      res.json({ message: "Post updated.", post: result.rows[0] });
    } catch (e) {
      next(e);
    }
  });

  // Delete exactly one post, its dependent database rows, and only its own Cloudinary asset.
  // The database transaction commits before Cloudinary cleanup; cleanup failures are reported
  // without risking deletion of any other media asset.
  async function deleteSinglePost(postId) {
    const client = await pool.connect();
    let post = null;
    try {
      await client.query("BEGIN");
      const locked = await client.query(
        `SELECT id,user_id,media_public_id,media_type
         FROM ft_posts WHERE id=$1 FOR UPDATE`,
        [postId]
      );
      if (!locked.rowCount) {
        await client.query("ROLLBACK");
        return { found: false };
      }
      post = locked.rows[0];

      // Notifications do not have an ON DELETE CASCADE constraint. Remove only
      // notifications explicitly linked to this exact post ID.
      await client.query("DELETE FROM ft_notifications WHERE post_id=$1", [postId]);

      // Likes, reactions, comments, views and reports use ON DELETE CASCADE.
      await client.query("DELETE FROM ft_posts WHERE id=$1", [postId]);
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }

    let mediaDeleted = true;
    if (post.media_public_id) {
      if (!cloudinaryConfigured) {
        mediaDeleted = false;
      } else {
        try {
          const resourceType = String(post.media_type || "").toLowerCase() === "video" ? "video" : "image";
          await cloudinary.uploader.destroy(post.media_public_id, {
            resource_type: resourceType,
            invalidate: true
          });
        } catch (error) {
          mediaDeleted = false;
          console.error("Post media cleanup failed for post", String(postId), error.message);
        }
      }
    }
    return { found: true, mediaDeleted };
  }

  app.delete("/api/posts/:id", requireAuth, async (req, res, next) => {
    try {
      const id = Number.parseInt(req.params.id, 10);
      if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({ error: "Invalid post ID." });
      }

      const admin = String(req.user.role).toLowerCase() === "admin";
      const owner = await pool.query("SELECT user_id FROM ft_posts WHERE id=$1", [id]);
      if (!owner.rowCount) return res.status(404).json({ error: "Post not found." });
      if (!admin && String(owner.rows[0].user_id) !== String(req.user.id)) {
        return res.status(403).json({ error: "You can only delete your own posts." });
      }

      const result = await deleteSinglePost(id);
      if (!result.found) return res.status(404).json({ error: "Post not found." });
      res.json({
        message: "Post deleted.",
        id: String(id),
        media_deleted: result.mediaDeleted,
        warning: result.mediaDeleted ? null : "The post was deleted, but its Cloudinary media could not be confirmed deleted."
      });
    } catch (e) {
      next(e);
    }
  });

  app.post("/api/posts/:id/view", requireAuth, async (req, res, next) => {
    try {
      const id = Number.parseInt(req.params.id, 10);
      if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({ error: "Invalid post ID." });
      }

      const inserted = await pool.query(
        `INSERT INTO ft_post_views(post_id,user_id,view_day)
         SELECT id,$2,CURRENT_DATE FROM ft_posts WHERE id=$1
         ON CONFLICT(post_id,user_id,view_day) DO NOTHING
         RETURNING post_id`,
        [id, String(req.user.id)]
      );

      const exists = await pool.query("SELECT id FROM ft_posts WHERE id=$1", [id]);
      if (!exists.rowCount) return res.status(404).json({ error: "Post not found." });

      const count = await pool.query(
        "SELECT COUNT(*) FROM ft_post_views WHERE post_id=$1", [id]
      );

      res.json({
        post_id: String(id),
        viewed_today: inserted.rowCount > 0,
        view_count: Number(count.rows[0].count)
      });
    } catch (e) {
      next(e);
    }
  });

  // Backward-compatible route: the old Like action now means Love reaction.
  // New clients should use POST /api/posts/:id/reaction with love|haha|sad|angry.
  app.post("/api/posts/:id/like", requireAuth, async (req, res, next) => {
    const id = Number.parseInt(req.params.id, 10);
    if (!Number.isSafeInteger(id) || id <= 0) return res.status(400).json({ error: "Invalid post ID." });
    try {
      const post = await pool.query("SELECT id,user_id FROM ft_posts WHERE id=$1 AND moderation_status='approved'", [id]);
      if (!post.rowCount) return res.status(404).json({ error: "Post not found." });
      const userId = String(req.user.id);
      const existing = await pool.query("SELECT reaction FROM ft_post_reactions WHERE post_id=$1 AND user_id=$2", [id,userId]);
      let reaction = "love";
      if (existing.rowCount && existing.rows[0].reaction === "love") {
        await pool.query("DELETE FROM ft_post_reactions WHERE post_id=$1 AND user_id=$2", [id,userId]);
        reaction = null;
      } else {
        await pool.query(`INSERT INTO ft_post_reactions(post_id,user_id,reaction) VALUES($1,$2,'love')
          ON CONFLICT(post_id,user_id) DO UPDATE SET reaction='love',created_at=NOW()`, [id,userId]);
        if (String(post.rows[0].user_id) !== userId) await notifyUser(post.rows[0].user_id,userId,'reaction',`${req.user.username} loved your post.`,id);
      }
      const counts = await pool.query("SELECT reaction,COUNT(*)::int AS count FROM ft_post_reactions WHERE post_id=$1 GROUP BY reaction", [id]);
      const reactionCounts = Object.fromEntries(counts.rows.map(x=>[x.reaction,x.count]));
      res.json({ liked: reaction === "love", reaction, like_count: counts.rows.reduce((n,x)=>n+x.count,0), reaction_count: counts.rows.reduce((n,x)=>n+x.count,0), reaction_counts: reactionCounts });
    } catch (e) { next(e); }
  });

  app.get("/api/posts/:id/comments", async (req, res, next) => {
    if (!authReady(res)) return;
    try {
      const id = Number.parseInt(req.params.id, 10);
      if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({ error: "Invalid post ID." });
      }

      const result = await pool.query(
        `SELECT c.id,c.post_id,c.user_id,c.content,c.created_at,
                u.username,p.display_name,p.avatar_url,
                CASE WHEN p.blue_badge_status='verified'
                       AND p.blue_badge_expires_at IS NOT NULL
                       AND p.blue_badge_expires_at > NOW()
                     THEN 'verified' ELSE 'none' END AS blue_badge_status
         FROM ft_comments c JOIN users u ON u.id::text=c.user_id
         LEFT JOIN ft_profiles p ON p.user_id=c.user_id
         WHERE c.post_id=$1 ORDER BY c.id ASC LIMIT 100`,
        [id]
      );
      res.json({ comments: result.rows });
    } catch (e) {
      next(e);
    }
  });

  app.post("/api/posts/:id/comments", requireAuth, async (req, res, next) => {
    try {
      const id = Number.parseInt(req.params.id, 10);
      const content = cleanText(req.body.content, 2000);
      if (!Number.isSafeInteger(id) || id <= 0 || !content) {
        return res.status(400).json({ error: "A valid post and comment are required." });
      }

      const post = await pool.query("SELECT user_id FROM ft_posts WHERE id=$1", [id]);
      if (!post.rowCount) return res.status(404).json({ error: "Post not found." });

      const result = await pool.query(
        `INSERT INTO ft_comments(post_id,user_id,content)
         VALUES($1,$2,$3) RETURNING *`,
        [id, String(req.user.id), content]
      );

      if (String(post.rows[0].user_id) !== String(req.user.id)) {
        await pool.query(
          `INSERT INTO ft_notifications(recipient_id,actor_id,type,post_id,message)
           VALUES($1,$2,'comment',$3,$4)`,
          [
            String(post.rows[0].user_id),
            String(req.user.id),
            id,
            `${req.user.username} commented on your post.`
          ]
        );
      }

      res.status(201).json({
        message: "Comment added.",
        comment: { ...result.rows[0], username: req.user.username }
      });
    } catch (e) {
      next(e);
    }
  });


  app.post("/api/posts/:id/report", requireAuth, async (req, res, next) => {
    try {
      const id = Number.parseInt(req.params.id, 10);
      const allowedReasons = [
        "spam", "harassment", "hate_speech", "nudity", "violence",
        "false_information", "impersonation", "copyright", "other"
      ];
      const category = cleanText(req.body.category || req.body.reason, 80).toLowerCase();
      const details = cleanText(req.body.details || req.body.description || "", 2000);
      if (!Number.isSafeInteger(id) || id <= 0 || !allowedReasons.includes(category)) {
        return res.status(400).json({
          error: "Choose a valid report category.",
          allowed_reasons: allowedReasons
        });
      }

      const post = await pool.query(
        `SELECT id,user_id,content,media_url,media_type,created_at
         FROM ft_posts WHERE id=$1`, [id]
      );
      if (!post.rowCount) return res.status(404).json({ error: "Post not found." });
      if (String(post.rows[0].user_id) === String(req.user.id)) {
        return res.status(400).json({ error: "You cannot report your own post." });
      }

      try {
        const inserted = await pool.query(
          `INSERT INTO ft_post_reports(post_id,reporter_id,reason,reason_category,details)
           VALUES($1,$2,$3,$4,$5)
           RETURNING id,post_id,reporter_id,reason,reason_category,details,status,created_at`,
          [id, String(req.user.id), category, category, details || null]
        );
        res.status(201).json({
          message: "Report submitted to Admin and authorized Moderators for review.",
          report: inserted.rows[0]
        });
      } catch (e) {
        if (e.code === "23505") {
          return res.status(409).json({ error: "You have already reported this post." });
        }
        throw e;
      }
    } catch (e) {
      next(e);
    }
  });

  app.post("/api/posts/:id/reaction", requireAuth, async(req,res,next)=>{
    const id=Number.parseInt(req.params.id,10), reaction=cleanText(req.body.reaction,16).toLowerCase();
    if(!Number.isSafeInteger(id)||id<=0||!['love','haha','sad','angry'].includes(reaction)) return res.status(400).json({error:"Choose love, haha, sad or angry."});
    try{
      const post=await pool.query("SELECT id,user_id FROM ft_posts WHERE id=$1 AND moderation_status='approved'",[id]);
      if(!post.rowCount)return res.status(404).json({error:"Post not found."});
      const old=await pool.query("SELECT reaction FROM ft_post_reactions WHERE post_id=$1 AND user_id=$2",[id,String(req.user.id)]);
      let mine=null;
      if(old.rowCount && old.rows[0].reaction===reaction){await pool.query("DELETE FROM ft_post_reactions WHERE post_id=$1 AND user_id=$2",[id,String(req.user.id)]);}
      else {await pool.query(`INSERT INTO ft_post_reactions(post_id,user_id,reaction) VALUES($1,$2,$3)
        ON CONFLICT(post_id,user_id) DO UPDATE SET reaction=EXCLUDED.reaction,created_at=NOW()`,[id,String(req.user.id),reaction]);mine=reaction;
        if(String(post.rows[0].user_id)!==String(req.user.id)) await notifyUser(post.rows[0].user_id,req.user.id,'reaction',`${req.user.username} reacted ${reaction} to your post.`,id);
      }
      const counts=await pool.query("SELECT reaction,COUNT(*)::int AS count FROM ft_post_reactions WHERE post_id=$1 GROUP BY reaction",[id]);
      res.json({reaction:mine,reaction_counts:Object.fromEntries(counts.rows.map(x=>[x.reaction,x.count])),reaction_count:counts.rows.reduce((n,x)=>n+x.count,0)});
    }catch(e){next(e);}
  });

  return { deleteSinglePost };
};
