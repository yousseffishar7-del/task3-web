/*
 * models/userModel.js
 * ------------------------------------------------------------
 * Every SQL query about users, roles and permissions.
 *
 * What is a "model"? A file that contains ONLY the database code for one
 * part of the app. Routes call these functions and never write SQL
 * themselves. This keeps the code organised and easier to test.
 *
 * SECURITY: every value from the user is sent separately from the SQL text
 * ($1, $2 ...). This is a "parameterized query" and it stops SQL injection.
 *
 * "AS" renames a column. Names with capital letters need double quotes,
 * otherwise PostgreSQL turns them into lower case.
 */

const db = require("../db/db");

/*
 * Find one user by name (capital letters are ignored).
 * Returns { id, username, passwordHash, role } or null.
 * The JOIN turns the stored role_id into the role NAME.
 */
async function findUserByUsername(username) {
  const result = await db.query(
    `SELECT u.id,
            u.username,
            u.password_hash AS "passwordHash",
            r.name          AS role
     FROM   users u
     JOIN   roles r ON r.id = u.role_id
     WHERE  LOWER(u.username) = LOWER($1)`,
    [username]
  );
  return result.rows[0] || null;
}

/*
 * Insert a new user with the lowest role, 'user'.
 * The second argument is the bcrypt HASH, never the plain password.
 * Returns { id, username, role }.
 */
async function createUser(username, passwordHash) {
  const result = await db.query(
    `INSERT INTO users (username, password_hash, role_id)
     VALUES ($1, $2, (SELECT id FROM roles WHERE name = 'user'))
     RETURNING id, username, 'user' AS role`,
    [username, passwordHash]
  );
  return result.rows[0];
}

/*
 * All permission names of one user, for example
 * ["read_messages", "send_message"].
 * Path through the tables: users -> role_permissions -> permissions.
 */
async function getUserPermissions(userId) {
  const result = await db.query(
    `SELECT p.name
     FROM   users u
     JOIN   role_permissions rp ON rp.role_id = u.role_id
     JOIN   permissions p       ON p.id = rp.permission_id
     WHERE  u.id = $1
     ORDER  BY p.name`,
    [userId]
  );
  return result.rows.map((row) => row.name);
}

/*
 * All users for the admin panel and the chat sidebar.
 * The password hash is deliberately NOT selected.
 * Returns [{ id, username, role, createdAt }].
 */
async function listUsers() {
  const result = await db.query(
    `SELECT u.id,
            u.username,
            r.name       AS role,
            u.created_at AS "createdAt"
     FROM   users u
     JOIN   roles r ON r.id = u.role_id
     ORDER  BY u.username`
  );
  return result.rows;
}

/*
 * Give a user another role.
 * "FROM roles r" looks up the id of the new role by its name. If the user
 * or the role does not exist, no row is updated and we return null.
 */
async function updateUserRole(userId, roleName) {
  const result = await db.query(
    `UPDATE users u
     SET    role_id = r.id
     FROM   roles r
     WHERE  u.id = $1 AND r.name = $2
     RETURNING u.id, u.username, r.name AS role`,
    [userId, roleName]
  );
  return result.rows[0] || null;
}

module.exports = {
  findUserByUsername,
  createUser,
  getUserPermissions,
  listUsers,
  updateUserRole
};
