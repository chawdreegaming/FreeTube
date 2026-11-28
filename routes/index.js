"use strict";

/*
 * Route aggregator for Boys vs Girls / FreeTube API.
 * Each feature's handlers live in its own module. Shared helpers are passed
 * through deps so the original server.js integration remains compatible.
 */

const registerSystemRoutes = require("./system");
const registerAuthRoutes = require("./auth");
const registerUserRoutes = require("./users");
const registerPostRoutes = require("./posts");
const registerMessageRoutes = require("./messages");
const registerNotificationRoutes = require("./notifications");
const registerFriendsRoutes = require("./friends");
const registerAdminRoutes = require("./admin");
const registerPaymentRoutes = require("./payments");
const registerTournamentRoutes = require("./tournament");

module.exports = function registerRoutes(app, deps) {
  const { pool } = deps;

  // Shared notification helper used by friend and admin routes.
  const notifyUser = (recipientId, actorId, type, message, postId = null) =>
    pool.query(
      `INSERT INTO ft_notifications(recipient_id,actor_id,type,message,post_id)
       VALUES($1,$2,$3,$4,$5)`,
      [String(recipientId), String(actorId), type, message, postId]
    );

  // Register routes in a deliberate order and expose shared post cleanup.
  registerSystemRoutes(app, deps);
  registerAuthRoutes(app, deps);
  registerUserRoutes(app, deps);
  const postHelpers = registerPostRoutes(app, deps) || {};
  const messageHelpers = registerMessageRoutes(app, deps) || {};
  registerNotificationRoutes(app, deps);
  registerFriendsRoutes(app, { ...deps, notifyUser });
  registerAdminRoutes(app, {
    ...deps,
    notifyUser,
    deleteSinglePost: postHelpers.deleteSinglePost
  });
  registerPaymentRoutes(app, deps);
  registerTournamentRoutes(app, deps);

  if (typeof messageHelpers.purgeExpiredMessages !== "function") {
    throw new Error("Message routes did not provide purgeExpiredMessages().");
  }
  if (typeof postHelpers.deleteSinglePost !== "function") {
    throw new Error("Post routes did not provide deleteSinglePost().");
  }

  return { purgeExpiredMessages: messageHelpers.purgeExpiredMessages };
};
