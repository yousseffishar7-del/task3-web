/*
 * tests/passwordStrength.test.js
 * ------------------------------------------------------------
 * Unit tests for checkPasswordStrength (utils/passwordStrength.js).
 * Run all tests:   npm test
 */

const test = require("node:test");
const assert = require("node:assert/strict");

const { checkPasswordStrength } = require("../backend/utils/passwordStrength");

test("a short password is weak", () => {
  assert.equal(checkPasswordStrength("abc").strength, "weak");
});

test("a password with four rules is medium", () => {
  assert.equal(checkPasswordStrength("Abcdef12").strength, "medium");
});

test("all five rules but shorter than 12 characters is medium", () => {
  assert.equal(checkPasswordStrength("Ab1!efgh").strength, "medium");
});

test("a long password with all rules is strong", () => {
  const result = checkPasswordStrength("Str0ng!Pass#2026");
  assert.equal(result.strength, "strong");
  assert.equal(result.score, 5);
  assert.deepEqual(result.feedback, []);
});

test("feedback lists what is missing", () => {
  const { feedback } = checkPasswordStrength("abcdefgh");
  assert.ok(feedback.includes("Add an uppercase letter"));
  assert.ok(feedback.includes("Add a digit"));
});

test("a very common password is weak", () => {
  assert.equal(checkPasswordStrength("Password123!").strength, "weak");
});

test("a password containing the username is weak", () => {
  assert.equal(checkPasswordStrength("Omar#2026xyz", "omar").strength, "weak");
});

test("an empty password is weak", () => {
  assert.equal(checkPasswordStrength("").strength, "weak");
});

test("only spaces is weak", () => {
  assert.equal(checkPasswordStrength("            ").strength, "weak");
});

test("a password longer than bcrypt's 72 bytes is weak", () => {
  assert.equal(checkPasswordStrength("Aa1!".repeat(500)).strength, "weak");
});

test("missing input does not crash", () => {
  assert.equal(checkPasswordStrength(undefined).strength, "weak");
});
