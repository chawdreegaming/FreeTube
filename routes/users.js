"use strict";

// User, profile, follow and media routes extracted without changing route logic.
module.exports = function registerUserRoutes(app, deps) {
  const { pool, cleanText, requireAuth, authReady, cloudinaryConfigured, upload, checkFileSignature, sendCloudinaryUpload } = deps;

  function notifyUser(recipientId, actorId, type, message, postId = null) {
    return pool.query(
      `INSERT INTO ft_notifications(recipient_id,actor_id,type,message,post_id) VALUES($1,$2,$3,$4,$5)`,
      [String(recipientId), String(actorId), type, message, postId]
    );
  }

  app.get("/api/users/search", requireAuth, async (req, res, next) => {
    try {
      const q = cleanText(req.query.q, 50);
      if (q.length < 2) return res.json({ users: [] });
  
      const result = await pool.query(
        `SELECT u.id::text AS id,u.username,p.display_name,p.avatar_url
         FROM users u LEFT JOIN ft_profiles p ON p.user_id=u.id::text
         WHERE u.account_status='active'
           AND u.id::text<>$1
           AND LOWER(u.username) LIKE LOWER($2)
         ORDER BY u.username LIMIT 20`,
        [String(req.user.id), `%${q}%`]
      );
  
      res.json({ users: result.rows });
    } catch (e) {
      next(e);
    }
  });

  app.get("/api/profile/:username", async (req, res, next) => {
    if (!authReady(res)) return;
  
    try {
      const result = await pool.query(
        `SELECT u.id::text AS id,u.username,u.email,
                p.display_name,p.bio,p.avatar_url,p.cover_url,p.location,p.hometown,
                p.birthday,p.work,p.education,CASE WHEN p.blue_badge_status='verified' AND p.blue_badge_expires_at IS NOT NULL AND p.blue_badge_expires_at<=NOW() THEN 'expired' ELSE p.blue_badge_status END AS blue_badge_status,p.blue_badge_expires_at,p.blue_badge_duration_months,p.updated_at,u.created_at AS account_created_at
         FROM users u LEFT JOIN ft_profiles p ON p.user_id=u.id::text
         WHERE LOWER(u.username)=LOWER($1)
           AND u.account_status='active'
         LIMIT 1`,
        [cleanText(req.params.username, 50)]
      );
  
      if (!result.rowCount) {
        return res.status(404).json({ error: "User not found." });
      }
  
      const profile = result.rows[0];
      const stats = await pool.query(
        `SELECT
         ((SELECT COUNT(*) FROM ft_posts WHERE user_id=$1) + (SELECT COUNT(*) FROM ft_post_shares WHERE user_id=$1)) AS posts,
         (SELECT COUNT(*) FROM ft_likes l JOIN ft_posts p ON p.id=l.post_id
           WHERE p.user_id=$1) AS likes,
         (SELECT COUNT(*) FROM (SELECT follower_id AS uid FROM ft_follows WHERE following_id=$1 UNION SELECT user_id AS uid FROM ft_friends WHERE friend_id=$1) x) AS followers,
         (SELECT COUNT(*) FROM (SELECT following_id AS uid FROM ft_follows WHERE follower_id=$1 UNION SELECT friend_id AS uid FROM ft_friends WHERE user_id=$1) x) AS following`,
        [String(profile.id)]
      );
  
      res.json({ profile, stats: stats.rows[0] });
    } catch (e) {
      next(e);
    }
  });

  app.get("/api/profile/id/:userId", requireAuth, async(req,res,next)=>{
    try {
      const id=cleanText(req.params.userId,100);
      const result=await pool.query(`SELECT u.id::text AS id,u.username,u.email,
        p.display_name,p.bio,p.avatar_url,p.cover_url,p.location,p.hometown,p.birthday,p.work,p.education,CASE WHEN p.blue_badge_status='verified' AND p.blue_badge_expires_at IS NOT NULL AND p.blue_badge_expires_at<=NOW() THEN 'expired' ELSE p.blue_badge_status END AS blue_badge_status,p.blue_badge_expires_at,p.blue_badge_duration_months,p.updated_at,
        u.created_at AS account_created_at
        FROM users u LEFT JOIN ft_profiles p ON p.user_id=u.id::text
        WHERE u.id::text=$1 AND u.account_status='active' LIMIT 1`,[id]);
      if(!result.rowCount) return res.status(404).json({error:"User not found."});
      const profile=result.rows[0];
      const stats=await pool.query(`SELECT
        ((SELECT COUNT(*) FROM ft_posts WHERE user_id=$1) + (SELECT COUNT(*) FROM ft_post_shares WHERE user_id=$1)) AS posts,
        (SELECT COUNT(*) FROM ft_likes l JOIN ft_posts p ON p.id=l.post_id WHERE p.user_id=$1) AS likes,
        (SELECT COUNT(*) FROM (SELECT follower_id AS uid FROM ft_follows WHERE following_id=$1 UNION SELECT user_id AS uid FROM ft_friends WHERE friend_id=$1) x) AS followers,
        (SELECT COUNT(*) FROM (SELECT following_id AS uid FROM ft_follows WHERE follower_id=$1 UNION SELECT friend_id AS uid FROM ft_friends WHERE user_id=$1) x) AS following`,[id]);
      res.json({profile,stats:stats.rows[0]});
    } catch(e){next(e);}
  });

  app.put("/api/profile", requireAuth, async (req, res, next) => {
    try {
      const displayName = cleanText(req.body.display_name, 80);
      const bio = cleanText(req.body.bio, 500);
      const avatarUrl = cleanText(req.body.avatar_url, 2000);
      const coverUrl = cleanText(req.body.cover_url, 2000);
      const location = cleanText(req.body.location, 120);
      const hometown = cleanText(req.body.hometown, 120);
      const birthday = cleanText(req.body.birthday, 10);
      const work = cleanText(req.body.work, 160);
      const education = cleanText(req.body.education, 160);
  
      await pool.query(
        `INSERT INTO ft_profiles(user_id,display_name,bio,avatar_url,cover_url,location,hometown,birthday,work,education,updated_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NOW())
         ON CONFLICT(user_id) DO UPDATE SET
           display_name=EXCLUDED.display_name,
           bio=EXCLUDED.bio,
           avatar_url=COALESCE(EXCLUDED.avatar_url,ft_profiles.avatar_url),
           cover_url=COALESCE(EXCLUDED.cover_url,ft_profiles.cover_url),
           location=EXCLUDED.location,hometown=EXCLUDED.hometown,birthday=EXCLUDED.birthday,
           work=EXCLUDED.work,education=EXCLUDED.education,updated_at=NOW()`,
        [String(req.user.id),displayName || req.user.username,bio,avatarUrl || null,coverUrl || null,
         location || null,hometown || null,(birthday && /^\d{4}-\d{2}-\d{2}$/.test(birthday)) ? birthday : null,work || null,education || null]
      );
  
      res.json({ message: "Profile updated." });
    } catch (e) {
      next(e);
    }
  });

  app.post("/api/media/upload", requireAuth, (req, res, next) => {
    if (!cloudinaryConfigured) {
      return res.status(503).json({ error: "Cloudinary is not configured." });
    }
  
    upload.single("file")(req, res, async error => {
      if (error) return next(error);
      try {
        if (!req.file) {
          return res.status(400).json({ error: "Select an image or video." });
        }
        if (!checkFileSignature(req.file.buffer, req.file.mimetype)) {
          return res.status(400).json({ error: "The file content does not match its type." });
        }
  
        const media = await sendCloudinaryUpload(
          req.file.buffer, req.file.mimetype
        );
  
        res.status(201).json({ media });
      } catch (e) {
        next(e);
      }
    });
  });

  app.post("/api/users/:userId/follow", requireAuth, async (req, res, next) => {
    try {
      const targetId = cleanText(req.params.userId, 100);
      const myId = String(req.user.id);
      if (!targetId || targetId === myId) {
        return res.status(400).json({ error: "You cannot follow yourself." });
      }
  
      const target = await pool.query(
        "SELECT id FROM users WHERE id::text=$1 AND account_status='active'",
        [targetId]
      );
      if (!target.rowCount) return res.status(404).json({ error: "User not found." });
  
      const existing = await pool.query(
        "SELECT 1 FROM ft_follows WHERE follower_id=$1 AND following_id=$2",
        [myId, targetId]
      );
  
      if (existing.rowCount) {
        await pool.query(
          "DELETE FROM ft_follows WHERE follower_id=$1 AND following_id=$2",
          [myId, targetId]
        );
        return res.json({ following: false, message: "Unfollowed successfully." });
      }
  
      await pool.query(
        `INSERT INTO ft_follows(follower_id,following_id)
         VALUES($1,$2) ON CONFLICT DO NOTHING`,
        [myId, targetId]
      );
  
      await pool.query(
        `INSERT INTO ft_notifications(recipient_id,actor_id,type,message)
         VALUES($1,$2,'follow',$3)`,
        [targetId, myId, `${req.user.username} followed you.`]
      );
  
      res.json({ following: true, message: "Followed successfully." });
    } catch (e) {
      next(e);
    }
  });

  app.get("/api/users/:userId/followers", async (req, res, next) => {
    if (!authReady(res)) return;
    try {
      const id = cleanText(req.params.userId, 100);
      const result = await pool.query(
        `WITH relations AS (
           SELECT follower_id AS person_id, created_at FROM ft_follows WHERE following_id=$1
           UNION ALL
           SELECT user_id AS person_id, created_at FROM ft_friends WHERE friend_id=$1
         ), unique_relations AS (
           SELECT person_id, MAX(created_at) AS relation_at FROM relations GROUP BY person_id
         )
         SELECT u.id::text AS id,u.username,p.display_name,p.avatar_url
         FROM unique_relations r JOIN users u ON u.id::text=r.person_id
         LEFT JOIN ft_profiles p ON p.user_id=u.id::text
         WHERE u.account_status='active'
         ORDER BY r.relation_at DESC LIMIT 100`, 
        [id]
      );
      res.json({ users: result.rows });
    } catch (e) {
      next(e);
    }
  });

  app.get("/api/users/:userId/following", async (req, res, next) => {
    if (!authReady(res)) return;
    try {
      const id = cleanText(req.params.userId, 100);
      const result = await pool.query(
        `WITH relations AS (
           SELECT following_id AS person_id, created_at FROM ft_follows WHERE follower_id=$1
           UNION ALL
           SELECT friend_id AS person_id, created_at FROM ft_friends WHERE user_id=$1
         ), unique_relations AS (
           SELECT person_id, MAX(created_at) AS relation_at FROM relations GROUP BY person_id
         )
         SELECT u.id::text AS id,u.username,p.display_name,p.avatar_url
         FROM unique_relations r JOIN users u ON u.id::text=r.person_id
         LEFT JOIN ft_profiles p ON p.user_id=u.id::text
         WHERE u.account_status='active'
         ORDER BY r.relation_at DESC LIMIT 100`, 
        [id]
      );
      res.json({ users: result.rows });
    } catch (e) {
      next(e);
    }
  });

  app.patch("/api/account/username", requireAuth, async (req,res,next) => {
    try {
      const username = cleanText(req.body.username,50).toLowerCase();
      if (!/^[a-z0-9_]{3,50}$/.test(username)) return res.status(400).json({error:"Username must be 3-50 characters using English letters, numbers or underscores."});
      const r = await pool.query("UPDATE users SET username=$1 WHERE id=$2 RETURNING id::text AS id,username",[username,String(req.user.id)]);
      res.json({message:"Username updated.",user:r.rows[0]});
    } catch(e) { if(e.code === "23505") return res.status(409).json({error:"Username is already taken."}); next(e); }
  });

  app.get("/api/users/:userId/posts", requireAuth, async (req,res,next) => {
    try {
      const uid=cleanText(req.params.userId,100);
      const r=await pool.query(`
        WITH profile_items AS (
          SELECT p.id AS post_id,p.created_at AS feed_created_at,
                 NULL::bigint AS share_id,''::text AS share_caption,FALSE AS is_shared
          FROM ft_posts p WHERE p.user_id=$1 AND p.moderation_status='approved'
          UNION ALL
          SELECT p.id,s.created_at,s.id,s.caption,TRUE
          FROM ft_post_shares s JOIN ft_posts p ON p.id=s.post_id
          WHERE s.user_id=$1 AND p.moderation_status='approved'
        )
        SELECT p.id::text AS id,p.user_id,p.content,p.media_url,p.media_type,p.created_at,
          u.username,pr.display_name,pr.avatar_url,
          pi.is_shared,pi.share_id::text AS share_id,pi.share_caption,pi.feed_created_at,
          (SELECT COALESCE(jsonb_agg(jsonb_build_object('reaction',z.reaction,'count',z.cnt)),'[]'::jsonb)
             FROM (SELECT reaction,COUNT(*)::int AS cnt FROM ft_post_reactions WHERE post_id=p.id GROUP BY reaction) z) AS reaction_counts,
          (SELECT COUNT(*) FROM ft_post_shares x WHERE x.post_id=p.id) AS share_count,
          (SELECT COUNT(*) FROM ft_post_reactions x WHERE x.post_id=p.id) AS reaction_count,
          (SELECT COUNT(*) FROM ft_post_reactions x WHERE x.post_id=p.id) AS like_count,
          (SELECT COUNT(*) FROM ft_comments x WHERE x.post_id=p.id) AS comment_count,
          (SELECT COUNT(*) FROM ft_post_views x WHERE x.post_id=p.id) AS view_count
        FROM profile_items pi
        JOIN ft_posts p ON p.id=pi.post_id
        JOIN users u ON u.id::text=p.user_id AND u.account_status='active'
        LEFT JOIN ft_profiles pr ON pr.user_id=p.user_id
        ORDER BY pi.feed_created_at DESC LIMIT 100`,[uid]);
      res.json({posts:r.rows});
    } catch(e){next(e);}
  });

};
