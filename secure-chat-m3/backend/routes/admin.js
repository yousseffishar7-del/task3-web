/*
 * routes/admin.js
 * ------------------------------------------------------------
 * Admin endpoints. Only roles with the "manage_users" permission can use
 * them. router.use(...) below protects EVERY route in this file, so the
 * middleware does not need to be repeated on each one.
 *
 *   GET   /api/admin/users              list all users
 *   PATCH /api/admin/users/:id/role     change a user's role
 */

const express = require("express");
const router = express.Router();

const { requireLogin, requirePermission } = require("../middleware/auth");
const userModel = require("../models/userModel");
const { parseId } = require("../utils/validate");

const ROLES = ["user", "moderator", "admin"];

const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);

// 401 if not logged in, 403 if logged in without manage_users.
router.use(requireLogin, requirePermission("manage_users"));

/*
 * GET /api/admin/users
 * 200 -> { users: [{ id, username, role, createdAt }] }
 */
router.get("/users", wrap(async (req, res) => {
  res.status(200).json({ users: await userModel.listUsers() });
}));

/*
 * PATCH /api/admin/users/:id/role     body: { "role": "moderator" }
 * 200 -> { user }
 * 400 -> bad id, unknown role or own account     404 -> no such user
 */
router.patch("/users/:id/role", wrap(async (req, res) => {
  const id = parseId(req.params.id);
  if (id === null) {
    return res.status(400).json({ error: "id must be a positive whole number" });
  }

  const { role } = req.body || {};
  if (!ROLES.includes(role)) {
    return res.status(400).json({ error: `role must be one of: ${ROLES.join(", ")}` });
  }

  // An admin must not change their own role, otherwise the last admin
  // could lock everyone out of the admin panel.
  if (req.session.user.id === id) {
    return res.status(400).json({ error: "you cannot change your own role" });
  }

  const user = await userModel.updateUserRole(id, role);
  if (!user) {
    return res.status(404).json({ error: "user not found" });
  }

  res.status(200).json({ user });
}));

module.exports = router;
