/*
 * db/db.js
 * ------------------------------------------------------------
 * GIVEN: the connection between the backend and PostgreSQL.
 *
 * In Stage 2 this file was only a guide in comments. Now it is active.
 * It reads the settings from your .env file (DB_HOST, DB_PORT, DB_NAME,
 * DB_USER, DB_PASSWORD), so you do not need to change this file.
 *
 * Words you need:
 *   - Pool: a small group of open connections that the server reuses.
 *     Opening a new connection for every request would be slow.
 *   - Parameterized query: SQL text with placeholders $1, $2 ... and the
 *     values sent separately. This is how we stop SQL injection.
 *
 * How to use it in your models (backend/models/*.js):
 *
 *   const db = require("../db/db");
 *   const result = await db.query(
 *     "SELECT id, username FROM users WHERE username = $1",
 *     [username]
 *   );
 *   result.rows      // an array of row objects
 *   result.rows[0]   // the first row, or undefined if there is none
 *
 * NEVER build SQL by joining strings with user input:
 *   db.query("SELECT * FROM users WHERE username = '" + username + "'");  // SQL injection!
 */

const { Pool } = require("pg");

const pool = new Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT) || 5432,
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD
});

// Run one SQL statement. Always pass user values in the params array.
function query(text, params) {
  return pool.query(text, params);
}

// Called once when the server starts, so you know straight away if the
// database settings are wrong.
async function testConnection() {
  try {
    const result = await pool.query("SELECT NOW() AS now");
    console.log("Connected to PostgreSQL at", result.rows[0].now);
  } catch (err) {
    console.error("Database connection failed:", err.message);
    console.error("Check: PostgreSQL is running, the database exists, and your .env values are correct.");
  }
}

module.exports = { query, testConnection, pool };
