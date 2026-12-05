/*
 * routes/auth.js
 * ------------------------------------------------------------
 * Signup, login, logout, "who am I" and the user list for the sidebar.
 *
 *   POST /api/auth/password-strength   how strong is this password?
 *   POST /api/auth/signup              create an account
 *   POST /api/auth/login               log in (starts a login session)
 *   POST /api/auth/logout              log out
 *   GET  /api/auth/me                  who am I and what may I do?
 *   GET  /api/auth/users               usernames and roles (chat sidebar)
 *
 * Words you need:
 *   - Hash: a one-way "fingerprint" of the password. You cannot turn it back
 *     into the password. At login you hash what the user typed and compare.
 *   - Salt: random data mixed into the password before hashing, so two users
 *     with the same password get different hashes. bcrypt adds it for you
 *     and stores it inside the hash.
 *   - Cost (salt rounds): how slow bcrypt is on purpose. Slow = hard to
 *     brute force. We use 12.
 */

const express = require("express");
const router = express.Router();
const bcrypt = require("bcrypt");

const userModel = require("../models/userModel");
const chatSessionModel = require("../models/chatSessionModel");
const { requireLogin, requirePermission } = require("../middleware/auth");
const { checkPasswordStrength } = require("../utils/passwordStrength");

const BCRYPT_COST = 12;
const USERNAME_RULE = /^[A-Za-z0-9_]{3,20}$/; // letters, digits and _ only
const MAX_PASSWORD_INPUT = 200;                // refuse huge input early
const LOGIN_ERROR = "invalid username or password";
const PG_UNIQUE_VIOLATION = "23505";           // PostgreSQL "duplicate value" code

const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);

/*
 * A hash of a made-up password. When a username does not exist we still
 * compare against it, so both kinds of wrong login take the same time.
 * Otherwise an attacker could measure the time to find real usernames.
 * It is created at the first login and then reused.
 */
let dummyHashPromise = null;
function getDummyHash() {
  if (!dummyHashPromise) dummyHashPromise = bcrypt.hash("not-a-real-password", BCRYPT_COST);
  return dummyHashPromise;
}

// Both values must be non-empty strings of a sensible length.
function hasCredentials(username, password) {
  return (
    typeof username === "string" && username.trim() !== "" && username.length <= 50 &&
    typeof password === "string" && password !== "" && password.length <= MAX_PASSWORD_INPUT
  );
}

/*
 * POST /api/auth/password-strength     body: { password, username? }
 * 200 -> { score, strength, feedback }     400 -> invalid input
 */
router.post("/password-strength", (req, res) => {
  const { password, username } = req.body || {};
  if (typeof password !== "string" || password.length > MAX_PASSWORD_INPUT) {
    return res.status(400).json({ error: "password is required" });
  }
  res.status(200).json(checkPasswordStrength(password, username));
});

/*
 * POST /api/auth/signup     body: { username, password }
 * 201 -> { id, username, role }
 * 400 -> invalid input or weak password     409 -> username already taken
 */
router.post("/signup", wrap(async (req, res) => {
  const body = req.body || {};
  const { password } = body;

  // 1. Validate the input.
  if (!hasCredentials(body.username, password)) {
    return res.status(400).json({ error: "username and password are required" });
  }
  const username = body.username.trim();
  if (!USERNAME_RULE.test(username)) {
    return res.status(400).json({ error: "username must be 3 to 20 letters, digits or _" });
  }

  // 2. Reject weak passwords.
  const result = checkPasswordStrength(password, username);
  if (result.strength === "weak") {
    return res.status(400).json({ error: "password is too weak", feedback: result.feedback });
  }

  // 3. The username must be free.
  if (await userModel.findUserByUsername(username)) {
    return res.status(409).json({ error: "username is already taken" });
  }

  // 4. Hash the password. The plain password is never saved or logged.
  const passwordHash = await bcrypt.hash(password, BCRYPT_COST);

  // 5. Save the user. If two people take the same name at the same moment,
  //    the UNIQUE rule in the database catches the second one.
  let user;
  try {
    user = await userModel.createUser(username, passwordHash);
  } catch (err) {
    if (err.code === PG_UNIQUE_VIOLATION) {
      return res.status(409).json({ error: "username is already taken" });
    }
    throw err;
  }

  // 6. Answer without the password and without the hash.
  res.status(201).json({ id: user.id, username: user.username, role: user.role });
}));

/*
 * POST /api/auth/login      body: { username, password }
 * 200 -> { id, username, role } and the session cookie "sid"
 * 400 -> invalid input     401 -> wrong username or password
 */
router.post("/login", wrap(async (req, res, next) => {
  const { username, password } = req.body || {};

  // 1. Validate the input.
  if (!hasCredentials(username, password)) {
    return res.status(400).json({ error: "username and password are required" });
  }

  // 2. Find the user and compare the password with the stored hash.
  const user = await userModel.findUserByUsername(username.trim());
  const hash = user ? user.passwordHash : await getDummyHash();
  const passwordMatches = await bcrypt.compare(password, hash);

  // 3. One single message, so nobody learns which part was wrong.
  if (!user || !passwordMatches) {
    return res.status(401).json({ error: LOGIN_ERROR });
  }

  // 4. If this browser still had an open chat session, close it first.
  if (req.session.chatSessionId) {
    await chatSessionModel.endChatSession(req.session.chatSessionId);
  }

  // 5. Start a NEW login session. This stops "session fixation": an attacker
  //    who planted an old session id cannot use it after the login.
  req.session.regenerate((err) => {
    if (err) return next(err);
    const { id, role } = user;
    req.session.user = { id, username: user.username, role };
    res.status(200).json({ id, username: user.username, role });
  });
}));

/*
 * POST /api/auth/logout
 * Ends the chat session (its one-time key is never used again) and
 * destroys the login session.
 */
router.post("/logout", requireLogin, wrap(async (req, res) => {
  if (req.session.chatSessionId) {
    await chatSessionModel.endChatSession(req.session.chatSessionId);
  }
  req.session.destroy(() => {
    res.clearCookie("sid");
    res.status(200).json({ message: "logged out" });
  });
}));

/*
 * GET /api/auth/me
 * Tells the frontend who is logged in and what they are allowed to do, so
 * it can show or hide buttons. The SERVER still checks every request:
 * hiding a button is NOT security.
 * 200 -> { id, username, role, permissions: [...] }     401 -> not logged in
 */
router.get("/me", requireLogin, wrap(async (req, res) => {
  const user = req.session.user;
  const permissions = await userModel.getUserPermissions(user.id);
  res.status(200).json({ ...user, permissions });
}));

/*
 * GET /api/auth/users      (optional extra, used by the chat sidebar)
 * Only names and roles are sent: no ids, no dates and never a hash.
 * 200 -> { users: [{ username, role }] }
 */
router.get("/users", requireLogin, requirePermission("read_messages"), wrap(async (req, res) => {
  const users = await userModel.listUsers();
  res.status(200).json({ users: users.map(({ username, role }) => ({ username, role })) });
}));

module.exports = router;
