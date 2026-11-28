"use strict";

/*
 * Friend request and friend list routes.
 * Extracted from the original routes/index.js without changing route logic.
 * Dependencies: pool, cleanText, requireAuth, notifyUser.
 */
module.exports = function registerFriendsRoutes(app, deps) {
  const { pool, cleanText, requireAuth, notifyUser } = deps;

  // Friend request and friend list APIs.
  app.post("/api/friends/request", requireAuth, async(req,res,next)=>{
    try{const target=cleanText(req.body.user_id,100),me=String(req.user.id);if(!target||target===me)return res.status(400).json({error:"Choose another user."});
      const u=await pool.query("SELECT id FROM users WHERE id::text=$1 AND account_status='active'",[target]);if(!u.rowCount)return res.status(404).json({error:"User not found."});
      const reciprocal=await pool.query("SELECT id FROM ft_friend_requests WHERE sender_id=$1 AND recipient_id=$2 AND status='pending'",[target,me]);
      if(reciprocal.rowCount){await pool.query("UPDATE ft_friend_requests SET status='accepted',updated_at=NOW() WHERE sender_id=$1 AND recipient_id=$2",[target,me]);await pool.query("INSERT INTO ft_friends(user_id,friend_id) VALUES($1,$2),($2,$1) ON CONFLICT DO NOTHING",[me,target]);await notifyUser(target,me,'friend',`${req.user.username} accepted your friend request.`);return res.json({status:'accepted'});}
      const r=await pool.query(`INSERT INTO ft_friend_requests(sender_id,recipient_id) VALUES($1,$2) ON CONFLICT(sender_id,recipient_id) DO UPDATE SET status='pending',updated_at=NOW() RETURNING id,status`,[me,target]);await notifyUser(target,me,'friend_request',`${req.user.username} sent you a friend request.`);res.status(201).json({request:r.rows[0]});
    }catch(e){next(e);}
  });
  app.get("/api/friends/requests", requireAuth, async(req,res,next)=>{
    try {
      const me=String(req.user.id);
      const r=await pool.query(`SELECT f.id::text AS id,f.sender_id,f.recipient_id,f.status,
        u.username,p.display_name,p.avatar_url,f.created_at
        FROM ft_friend_requests f JOIN users u ON u.id::text=f.sender_id
        LEFT JOIN ft_profiles p ON p.user_id=f.sender_id
        WHERE f.recipient_id=$1 AND f.status='pending'
        ORDER BY f.created_at DESC`,[me]);
      res.json({requests:r.rows,incoming:r.rows});
    } catch(e){next(e);}
  });

  app.get("/api/friends/requests/sent", requireAuth, async(req,res,next)=>{
    try {
      const me=String(req.user.id);
      const r=await pool.query(`SELECT f.id::text AS id,f.sender_id,f.recipient_id,f.status,
        u.username,p.display_name,p.avatar_url,f.created_at
        FROM ft_friend_requests f JOIN users u ON u.id::text=f.recipient_id
        LEFT JOIN ft_profiles p ON p.user_id=f.recipient_id
        WHERE f.sender_id=$1 AND f.status='pending'
        ORDER BY f.created_at DESC`,[me]);
      res.json({requests:r.rows,sent:r.rows});
    } catch(e){next(e);}
  });

  app.delete("/api/friends/requests/:id", requireAuth, async(req,res,next)=>{
    try {
      const id=Number.parseInt(req.params.id,10);
      if(!Number.isSafeInteger(id)) return res.status(400).json({error:"Invalid request ID."});
      const r=await pool.query(`UPDATE ft_friend_requests SET status='cancelled',updated_at=NOW()
        WHERE id=$1 AND sender_id=$2 AND status='pending' RETURNING id`,[id,String(req.user.id)]);
      if(!r.rowCount) return res.status(404).json({error:"Pending sent request not found."});
      res.json({status:"cancelled",message:"Friend request cancelled."});
    } catch(e){next(e);}
  });

  app.patch("/api/friends/requests/:id", requireAuth, async(req,res,next)=>{try{const id=Number.parseInt(req.params.id,10),action=req.body.action;if(!Number.isSafeInteger(id)||!['accept','decline'].includes(action))return res.status(400).json({error:'Action must be accept or decline.'});const status=action==='accept'?'accepted':'declined';const r=await pool.query(`UPDATE ft_friend_requests SET status=$1,updated_at=NOW() WHERE id=$2 AND recipient_id=$3 AND status='pending' RETURNING sender_id,recipient_id`,[status,id,String(req.user.id)]);if(!r.rowCount)return res.status(404).json({error:'Pending request not found.'});if(action==='accept')await pool.query("INSERT INTO ft_friends(user_id,friend_id) VALUES($1,$2),($2,$1) ON CONFLICT DO NOTHING",[String(req.user.id),r.rows[0].sender_id]);await notifyUser(r.rows[0].sender_id,req.user.id,'friend',action==='accept'?'Your friend request was accepted.':'Your friend request was declined.');res.json({status});}catch(e){next(e);}});
  app.get("/api/friends", requireAuth, async(req,res,next)=>{try{const r=await pool.query(`SELECT u.id::text AS id,u.username,p.display_name,p.avatar_url,f.created_at AS friends_since FROM ft_friends f JOIN users u ON u.id::text=f.friend_id LEFT JOIN ft_profiles p ON p.user_id=f.friend_id WHERE f.user_id=$1 AND u.account_status='active' ORDER BY f.created_at DESC`,[String(req.user.id)]);res.json({friends:r.rows});}catch(e){next(e);}});
  app.delete("/api/friends/:userId", requireAuth, async(req,res,next)=>{try{const other=cleanText(req.params.userId,100),me=String(req.user.id);await pool.query("DELETE FROM ft_friends WHERE (user_id=$1 AND friend_id=$2) OR (user_id=$2 AND friend_id=$1)",[me,other]);res.json({message:'Friend removed.'});}catch(e){next(e);}});
};
