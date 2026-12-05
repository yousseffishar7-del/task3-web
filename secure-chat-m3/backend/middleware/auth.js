/*
 * middleware/auth.js
 * ------------------------------------------------------------
 * Middleware = a function that runs BEFORE a route handler. It can let the
 * request continue (next()) or stop it with an error response.
 *
 *   router.delete("/:id", requireLogin, requirePermission("delete_any_message"), handler)
 *                         \__________/  \_____________________________________/
 *                          1. logged in?        2. allowed to do this?
 *
 * Authentication = WHO are you?  (requireLogin, given)
 * Authorization  = WHAT are you allowed to do?  (requirePermission, your work)
 *
 * RBAC (Role-Based Access Control): users get a ROLE, roles get PERMISSIONS,
 * and every protected route asks for ONE permission name.
 */

const userModel = require("../models/userModel");

/*
 * GIVEN: requireLogin
 * Lets the request continue only if the user logged in (your login route
 * must save req.session.user = { id, username, role }).
 * Otherwise answers 401 Unauthorized.
 */
function requireLogin(req, res, next) {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ error: "please log in first" });
  }
  next();
}

/*
 * hasPermission: is "required" in the user's list of permission names?
 * It is a "pure" function (no database), so it is easy to unit test.
 * Anything that is not an array gives false: when in doubt, deny.
 * (The Array.isArray check also matters for strings, because
 * "send_message".includes("send") would wrongly be true.)
 */
function hasPermission(userPermissions, required) {
  return Array.isArray(userPermissions) && userPermissions.includes(required);
}

/*
 * requirePermission: builds a middleware that protects one action.
 *
 * The permissions are read FROM THE DATABASE on every request. So when an
 * admin lowers someone's role, it works immediately, even if that person is
 * still logged in. Nothing the browser says about its role is trusted.
 *
 * Fail closed: if the database query fails, we go to the error handler and
 * the action is NOT performed.
 */
function requirePermission(permission) {
  return async (req, res, next) => {
    try {
      const permissions = await userModel.getUserPermissions(req.session.user.id);
      if (!hasPermission(permissions, permission)) {
        return res.status(403).json({ error: "you do not have permission to do this" });
      }
      next();
    } catch (err) {
      next(err); // send errors to the error handler in server.js
    }
  };
}

module.exports = { requireLogin, hasPermission, requirePermission };
