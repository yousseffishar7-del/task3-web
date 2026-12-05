/*
 * models/chatSessionModel.js
 * ------------------------------------------------------------
 * SQL queries for chat sessions and their one-time keys.
 *
 * A chat session starts the first time a logged in user sends a message
 * after logging in. It ends when they log out. Each session has its OWN
 * key, stored WRAPPED (encrypted with the master key).
 */

const db = require("../db/db");

/*
 * Save a new chat session. The start time is filled in by the database
 * (DEFAULT NOW()). Returns the new session id (a number).
 */
async function createChatSession(userId, wrappedKey) {
  const result = await db.query(
    `INSERT INTO chat_sessions (user_id, wrapped_key)
     VALUES ($1, $2)
     RETURNING id`,
    [userId, wrappedKey]
  );
  return result.rows[0].id;
}

/*
 * Record when a session ended. "ended_at IS NULL" makes sure an end time
 * that was already saved is never overwritten.
 */
async function endChatSession(sessionId) {
  await db.query(
    `UPDATE chat_sessions
     SET    ended_at = NOW()
     WHERE  id = $1 AND ended_at IS NULL`,
    [sessionId]
  );
}

module.exports = { createChatSession, endChatSession };
