/*
 * models/messageModel.js
 * ------------------------------------------------------------
 * SQL queries for the chat history.
 *
 * Messages are stored ENCRYPTED. These functions only move the encrypted
 * text in and out of the database. Encrypting and decrypting is done in the
 * route (routes/messages.js) with utils/crypto.js.
 */

const db = require("../db/db");

/*
 * Save one message. We do not send a time: the DATABASE sets sent_at, so a
 * user cannot fake when a message was written.
 * Returns { id, sentAt }.
 */
async function saveMessage({ chatSessionId, senderId, encryptedText }) {
  const result = await db.query(
    `INSERT INTO messages (chat_session_id, sender_id, encrypted_text)
     VALUES ($1, $2, $3)
     RETURNING id, sent_at AS "sentAt"`,
    [chatSessionId, senderId, encryptedText]
  );
  return result.rows[0];
}

/*
 * Messages newer than afterId, oldest first, at most "limit" rows.
 * Two JOINs add the sender's username and the wrapped key of the chat
 * session, which the route needs to decrypt the text.
 * Soft-deleted messages are skipped.
 */
async function getMessages({ afterId, limit }) {
  const result = await db.query(
    `SELECT m.id,
            m.sent_at        AS "sentAt",
            u.username       AS sender,
            m.encrypted_text AS "encryptedText",
            c.wrapped_key    AS "wrappedKey"
     FROM   messages m
     JOIN   users u         ON u.id = m.sender_id
     JOIN   chat_sessions c ON c.id = m.chat_session_id
     WHERE  m.id > $1 AND m.deleted_at IS NULL
     ORDER  BY m.id ASC
     LIMIT  $2`,
    [afterId, limit]
  );
  return result.rows;
}

/*
 * SOFT DELETE: the row stays in the database, but gets a deletion time and
 * is never shown again. This keeps evidence if somebody must be reported.
 * rowCount is the number of changed rows: 0 means "no such message" (or it
 * was already deleted).
 */
async function deleteMessage(messageId) {
  const result = await db.query(
    `UPDATE messages
     SET    deleted_at = NOW()
     WHERE  id = $1 AND deleted_at IS NULL`,
    [messageId]
  );
  return result.rowCount > 0;
}

module.exports = { saveMessage, getMessages, deleteMessage };
