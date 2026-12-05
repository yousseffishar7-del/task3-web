/*
 * tests/rbac.test.js
 * ------------------------------------------------------------
 * Unit tests for hasPermission (middleware/auth.js).
 * Run all tests:   npm test
 *
 * To test the full 401 / 403 behaviour of the endpoints, start the server
 * and run:   npm run check      (see scripts/check-endpoints.js)
 */

const test = require("node:test");
const assert = require("node:assert/strict");

const { hasPermission } = require("../backend/middleware/auth");

const USER = ["read_messages", "send_message"];
const MODERATOR = ["read_messages", "send_message", "delete_any_message"];
const ADMIN = ["read_messages", "send_message", "delete_any_message", "manage_users"];

test("a normal user can send messages", () => {
  assert.equal(hasPermission(USER, "send_message"), true);
});

test("a normal user can read messages", () => {
  assert.equal(hasPermission(USER, "read_messages"), true);
});

test("a normal user cannot delete messages", () => {
  assert.equal(hasPermission(USER, "delete_any_message"), false);
});

test("a normal user cannot manage users", () => {
  assert.equal(hasPermission(USER, "manage_users"), false);
});

test("a moderator can delete messages", () => {
  assert.equal(hasPermission(MODERATOR, "delete_any_message"), true);
});

test("a moderator cannot manage users", () => {
  assert.equal(hasPermission(MODERATOR, "manage_users"), false);
});

test("an admin can manage users", () => {
  assert.equal(hasPermission(ADMIN, "manage_users"), true);
});

test("an empty list gives no permission", () => {
  assert.equal(hasPermission([], "read_messages"), false);
});

test("a missing list returns false without crashing", () => {
  assert.equal(hasPermission(undefined, "read_messages"), false);
  assert.equal(hasPermission(null, "read_messages"), false);
});

test("a string instead of a list returns false", () => {
  assert.equal(hasPermission("read_messages", "read_messages"), false);
});
