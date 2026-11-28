"use strict";

// Message routes extracted from the original routes/index.js.
// Existing API paths, SQL, authentication and 72-hour cleanup behavior are preserved.
module.exports = function registerMessageRoutes(app, deps) {
  const { pool, cloudinary, cloudinaryConfigured, cleanText, requireAuth } = deps;

app.get("/api/messages/:userId", requireAuth, async (req, res, next) => {
  try {
    await purgeExpiredMessages();
    const me = String(req.user.id);
    const other = cleanText(req.params.userId, 100);
    if (!other || other === me) {
      return res.status(400).json({ error: "Invalid conversation user." });
    }

    const account = await pool.query(
      "SELECT id FROM users WHERE id::text=$1 AND account_status='active'",
      [other]
    );
    if (!account.rowCount) return res.status(404).json({ error: "User not found." });

    await pool.query(
      `UPDATE ft_messages SET read_at=NOW()
       WHERE sender_id=$1 AND recipient_id=$2 AND read_at IS NULL`,
      [other, me]
    );

    const result = await pool.query(
      `SELECT id,sender_id,recipient_id,content,media_url,media_type,created_at,read_at
       FROM ft_messages
       WHERE created_at > NOW() - INTERVAL '72 hours'
         AND ((sender_id=$1 AND recipient_id=$2)
          OR (sender_id=$2 AND recipient_id=$1))
       ORDER BY id DESC LIMIT 100`,
      [me, other]
    );

    res.json({ messages: result.rows.reverse() });
  } catch (e) {
    next(e);
  }
});

app.post("/api/messages", requireAuth, async (req, res, next) => {
  try {
    await purgeExpiredMessages();
    const recipientId = cleanText(req.body.recipient_id, 100);
    const content = cleanText(req.body.content, 5000);
    const senderId = String(req.user.id);

    if (!recipientId || recipientId === senderId || !content) {
      return res.status(400).json({ error: "A valid recipient and message are required." });
    }

    const recipient = await pool.query(
      "SELECT id FROM users WHERE id::text=$1 AND account_status='active'",
      [recipientId]
    );
    if (!recipient.rowCount) return res.status(404).json({ error: "Recipient not found." });

    const result = await pool.query(
      `INSERT INTO ft_messages(sender_id,recipient_id,content)
       VALUES($1,$2,$3) RETURNING *`,
      [senderId, recipientId, content]
    );

    await pool.query(
      `INSERT INTO ft_notifications(recipient_id,actor_id,type,message)
       VALUES($1,$2,'message',$3)`,
      [recipientId, senderId, `New message from ${req.user.username}.`]
    );

    res.status(201).json({ message: "Message sent.", item: result.rows[0] });
  } catch (e) {
    next(e);
  }
});

app.get("/api/messages", requireAuth, async (req, res, next) => {
  try {
    await purgeExpiredMessages();
    const me = String(req.user.id);
    const result = await pool.query(
      `WITH cm AS (
         SELECT *,CASE WHEN sender_id=$1 THEN recipient_id ELSE sender_id END AS other_id
         FROM ft_messages WHERE created_at > NOW() - INTERVAL '72 hours'
           AND (sender_id=$1 OR recipient_id=$1)
       ), latest AS (
         SELECT DISTINCT ON(other_id) other_id,id,sender_id,recipient_id,content,media_url,media_type,created_at
         FROM cm ORDER BY other_id,id DESC
       )
       SELECT l.*,u.username,p.display_name,p.avatar_url,
         (SELECT COUNT(*) FROM ft_messages m
          WHERE m.sender_id=l.other_id AND m.recipient_id=$1 AND m.read_at IS NULL)
          AS unread_count
       FROM latest l JOIN users u ON u.id::text=l.other_id
       LEFT JOIN ft_profiles p ON p.user_id=l.other_id
       ORDER BY l.id DESC`,
      [me]
    );

    res.json({ conversations: result.rows });
  } catch (e) {
    next(e);
  }
});

app.post("/api/messages/media", requireAuth, async(req,res,next)=>{try{await purgeExpiredMessages();const recipientId=cleanText(req.body.recipient_id,100),url=cleanText(req.body.media_url,2000),type=cleanText(req.body.media_type,20),publicId=cleanText(req.body.media_public_id,500),content=cleanText(req.body.content,5000);if(!recipientId||recipientId===String(req.user.id)||!url.startsWith('https://res.cloudinary.com/')||!['image','video'].includes(type)||!publicId)return res.status(400).json({error:'Valid recipient, Cloudinary image/video URL and media_public_id are required.'});const recipient=await pool.query("SELECT id FROM users WHERE id::text=$1 AND account_status='active'",[recipientId]);if(!recipient.rowCount)return res.status(404).json({error:'Recipient not found.'});const r=await pool.query("INSERT INTO ft_messages(sender_id,recipient_id,content,media_url,media_type,media_public_id) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,sender_id,recipient_id,content,media_url,media_type,created_at,read_at",[String(req.user.id),recipientId,content,url,type,publicId]);await notifyUser(recipientId,req.user.id,'message',`New message from ${req.user.username}.`);res.status(201).json({item:r.rows[0],expires_at:new Date(Date.now()+72*60*60*1000).toISOString()});}catch(e){next(e);}});

async function purgeExpiredMessages(){
  if(!pool)return;
  const expired=await pool.query(`SELECT id,media_public_id,media_type FROM ft_messages
    WHERE created_at <= NOW() - INTERVAL '72 hours'`);
  if(cloudinaryConfigured){
    for(const row of expired.rows){
      if(!row.media_public_id)continue;
      try{
        await cloudinary.uploader.destroy(row.media_public_id,{resource_type:row.media_type==='video'?'video':'image',invalidate:true});
      }catch(e){console.error('Expired message media cleanup failed:',e.message);}
    }
  }
  await pool.query("DELETE FROM ft_messages WHERE created_at <= NOW() - INTERVAL '72 hours'");
  // Remove old message-only notifications as well, so they do not leave a stale inbox trace.
  await pool.query("DELETE FROM ft_notifications WHERE type='message' AND created_at <= NOW() - INTERVAL '72 hours'");
}

  return { purgeExpiredMessages };
};
