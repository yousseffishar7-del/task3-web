/*
 * utils/crypto.js
 * ============================================================
 * Every chat session is encrypted with a unique one-time session key.
 * ============================================================
 *
 * Words you need:
 *   - Key: a secret random value used to lock (encrypt) and unlock (decrypt) data.
 *   - Session key: a NEW key created for ONE chat session only (one-time).
 *     Every message in that session is encrypted with it.
 *   - Master key: one long-term key kept in .env (MASTER_KEY). It is used to
 *     encrypt ("wrap") each session key before the session key is saved in
 *     the database. This is called ENVELOPE ENCRYPTION.
 *     Why? The chat history must stay readable, so session keys must be
 *     stored. Storing them in plain form would let anyone who steals the
 *     database read every message.
 *   - AES-256-GCM: the algorithm we use. 256 = key size in bits (32 bytes).
 *     GCM also creates an AUTH TAG that detects if the data was changed.
 *   - IV (initialisation vector): 12 random bytes, NEW for every encryption.
 *     Never reuse an IV with the same key.
 *
 * Storage format (used everywhere, also by the client/server engine):
 *
 *     "<iv as hex>:<auth tag as hex>:<ciphertext as hex>"
 *
 *   Example: "9f1c...e2:4a7b...10:c3d9...88"
 *
 * The tests in tests/crypto.test.js check your functions. Run them with:
 *     npm test
 */

const crypto = require("crypto");

const ALGORITHM = "aes-256-gcm";
const KEY_BYTES = 32; // 256-bit key
const IV_BYTES = 12;  // recommended IV size for GCM
const TAG_BYTES = 16; // full-length authentication tag

// Reads and checks MASTER_KEY from .env
function getMasterKey() {
  const hex = process.env.MASTER_KEY || "";
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error("MASTER_KEY in .env must be exactly 64 hex characters");
  }
  return Buffer.from(hex, "hex");
}

/*
 * Make a NEW random key for one chat session.
 * crypto.randomBytes is cryptographically secure. Math.random() is
 * predictable and must never be used for keys.
 */
function generateSessionKey() {
  return crypto.randomBytes(KEY_BYTES);
}

/*
 * Encrypt a string with AES-256-GCM.
 * Returns "iv:tag:ciphertext" (all hex).
 */
function encryptText(plainText, key) {
  // A fresh IV every time, so the same text never encrypts the same way.
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });

  const ciphertext = Buffer.concat([cipher.update(plainText, "utf8"), cipher.final()]);

  // The tag only exists after final(). It is a "seal" over the ciphertext.
  const tag = cipher.getAuthTag();

  return [iv, tag, ciphertext].map((part) => part.toString("hex")).join(":");
}

/*
 * Decrypt "iv:tag:ciphertext".
 * THROWS if the format is wrong, the key is wrong or the data was changed.
 */
function decryptText(packed, key) {
  const parts = String(packed).split(":");
  if (parts.length !== 3) {
    throw new Error("encrypted text must have the form iv:tag:ciphertext");
  }
  const [iv, tag, ciphertext] = parts.map((part) => Buffer.from(part, "hex"));

  // Refuse shortened values. A short tag would be much easier to forge.
  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new Error("encrypted text has a wrong IV or tag length");
  }

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  decipher.setAuthTag(tag);

  // final() checks the tag and throws if anything was tampered with.
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}

/*
 * ENVELOPE ENCRYPTION: lock the session key with the master key, so it is
 * safe to save in the database.
 */
function wrapKey(sessionKey) {
  return encryptText(sessionKey.toString("hex"), getMasterKey());
}

/*
 * The opposite of wrapKey. Returns the session key as a 32-byte Buffer.
 */
function unwrapKey(wrappedKey) {
  return Buffer.from(decryptText(wrappedKey, getMasterKey()), "hex");
}

module.exports = {
  getMasterKey,
  generateSessionKey,
  encryptText,
  decryptText,
  wrapKey,
  unwrapKey
};
