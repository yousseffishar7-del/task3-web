/*
 * scripts/check-endpoints.js
 * ------------------------------------------------------------
 * Tests the real endpoints as each role and prints a table for the report.
 *
 *   Terminal 1:  npm start
 *   Terminal 2:  npm run check
 *
 * It creates three test accounts in YOUR database (names start with "t_"),
 * gives them the roles user, moderator and admin, and sends real requests.
 * The accounts get a new random password nobody knows, and are set back to
 * the role "user" at the end.
 */

require("dotenv").config();

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const db = require("../backend/db/db");
const userModel = require("../backend/models/userModel");

const certs = path.join(__dirname, "..", "certs");
const useHttps = fs.existsSync(path.join(certs, "key.pem")) && fs.existsSync(path.join(certs, "cert.pem"));
const BASE = `${useHttps ? "https" : "http"}://localhost:${process.env.PORT || 3000}`;

// The self-signed certificate is accepted for this local test script only.
if (useHttps) process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

const results = [];

// Send one request. "cookie" is the login session of one test account.
async function call(method, url, { cookie, body } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (cookie) headers.Cookie = cookie;
  const response = await fetch(BASE + url, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await response.json().catch(() => ({}));
  const setCookie = response.headers.get("set-cookie");
  return { status: response.status, data, cookie: setCookie ? setCookie.split(";")[0] : null };
}

function record(test, who, expected, actual) {
  results.push({ Test: test, "Logged in as": who, Expected: expected, Actual: actual, Pass: expected === actual ? "Yes" : "NO" });
}

async function makeAccount(suffix, role) {
  const username = `t_${role}_${suffix}`.slice(0, 20);
  const password = `Aa1!${crypto.randomBytes(12).toString("hex")}`;
  const signup = await call("POST", "/api/auth/signup", { body: { username, password } });
  if (signup.status !== 201) throw new Error(`signup failed: ${JSON.stringify(signup.data)}`);
  if (role !== "user") await userModel.updateUserRole(signup.data.id, role);
  const login = await call("POST", "/api/auth/login", { body: { username, password } });
  if (login.status !== 200) throw new Error(`login failed: ${JSON.stringify(login.data)}`);
  return { id: signup.data.id, username, password, cookie: login.cookie };
}

async function main() {
  const suffix = crypto.randomBytes(3).toString("hex");
  const accounts = [];
  try {
    const user = await makeAccount(suffix, "user");
    accounts.push(user);
    const mod = await makeAccount(suffix, "moderator");
    accounts.push(mod);
    const admin = await makeAccount(suffix, "admin");
    accounts.push(admin);

    let r = await call("GET", "/api/messages");
    record("GET /api/messages", "Nobody", 401, r.status);

    r = await call("POST", "/api/auth/signup", { body: { username: user.username, password: user.password + "x" } });
    // the password contains no username, so only the duplicate name can fail
    record("Sign up with a taken username", "Nobody", 409, r.status);

    r = await call("POST", "/api/auth/signup", { body: { username: `t_weak_${suffix}`, password: "abc" } });
    record("Sign up with a weak password", "Nobody", 400, r.status);

    r = await call("POST", "/api/auth/login", { body: { username: user.username, password: "wrong" } });
    record("Login with a wrong password", "Nobody", 401, r.status);

    r = await call("POST", "/api/messages", { cookie: user.cookie, body: { text: "endpoint test" } });
    record("POST /api/messages", "user", 201, r.status);
    const messageId = r.data.message && r.data.message.id;

    // Change the stored ciphertext, like editing it by hand in pgAdmin.
    const before = (await db.query("SELECT encrypted_text FROM messages WHERE id = $1", [messageId])).rows[0].encrypted_text;
    const changed = before.slice(0, -1) + (before.endsWith("0") ? "1" : "0");
    await db.query("UPDATE messages SET encrypted_text = $1 WHERE id = $2", [changed, messageId]);
    r = await call("GET", `/api/messages?after=${messageId - 1}`, { cookie: user.cookie });
    const found = (r.data.messages || []).find((m) => m.id === messageId);
    record("Message changed in the database is flagged (1 = yes)", "user", 1, found && found.tampered ? 1 : 0);
    await db.query("UPDATE messages SET encrypted_text = $1 WHERE id = $2", [before, messageId]);

    r = await call("DELETE", `/api/messages/${messageId}`, { cookie: user.cookie });
    record("DELETE /api/messages/:id", "user", 403, r.status);

    r = await call("DELETE", `/api/messages/${messageId}`, { cookie: mod.cookie });
    record("DELETE /api/messages/:id", "moderator", 200, r.status);

    r = await call("DELETE", `/api/messages/${messageId}`, { cookie: mod.cookie });
    record("DELETE the same message again", "moderator", 404, r.status);

    r = await call("DELETE", "/api/messages/abc", { cookie: mod.cookie });
    record("DELETE with an invalid id", "moderator", 400, r.status);

    r = await call("GET", "/api/admin/users", { cookie: mod.cookie });
    record("GET /api/admin/users", "moderator", 403, r.status);

    r = await call("GET", "/api/admin/users", { cookie: admin.cookie });
    record("GET /api/admin/users", "admin", 200, r.status);

    r = await call("PATCH", `/api/admin/users/${admin.id}/role`, { cookie: admin.cookie, body: { role: "user" } });
    record("PATCH own role", "admin", 400, r.status);

    r = await call("PATCH", `/api/admin/users/${user.id}/role`, { cookie: admin.cookie, body: { role: "king" } });
    record("PATCH an unknown role", "admin", 400, r.status);

    r = await call("PATCH", `/api/admin/users/${user.id}/role`, { cookie: admin.cookie, body: { role: "moderator" } });
    record("PATCH another user's role", "admin", 200, r.status);

    r = await call("POST", "/api/auth/logout", { cookie: user.cookie });
    record("POST /api/auth/logout", "user", 200, r.status);

    r = await call("GET", "/api/auth/me", { cookie: user.cookie });
    record("GET /api/auth/me after logout", "Nobody", 401, r.status);
  } finally {
    for (const account of accounts) {
      if (account.cookie) await call("POST", "/api/auth/logout", { cookie: account.cookie }).catch(() => {});
      await userModel.updateUserRole(account.id, "user");
    }
    await db.pool.end();
  }

  console.table(results);
  const failed = results.filter((row) => row.Pass !== "Yes").length;
  console.log(`${results.length - failed} of ${results.length} checks passed`);
  process.exitCode = failed ? 1 : 0;
}

main().catch((err) => {
  console.error("Check failed:", err.message);
  console.error("Is the server running (npm start), with schema.sql and seed.sql applied?");
  process.exitCode = 1;
});
