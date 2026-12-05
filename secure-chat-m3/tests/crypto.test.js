/*
 * tests/crypto.test.js
 * ------------------------------------------------------------
 * GIVEN: unit tests for utils/crypto.js. They FAIL until you implement the
 * functions. When they all pass, your encryption works.
 *
 * Run all tests:   npm test
 *
 * Each test(...) has a name and checks results with assert:
 *   assert.equal(a, b)        a must equal b
 *   assert.notEqual(a, b)     a must NOT equal b
 *   assert.throws(() => ...)  the code must throw an error
 * Use the same style for your own tests (put the results in your report's
 * table of unit tests).
 */

const test = require("node:test");
const assert = require("node:assert/strict");

// A fixed test master key (NOT your real one).
process.env.MASTER_KEY = "0".repeat(64);

const {
  generateSessionKey,
  encryptText,
  decryptText,
  wrapKey,
  unwrapKey
} = require("../backend/utils/crypto");

test("generateSessionKey returns 32 random bytes", () => {
  const k1 = generateSessionKey();
  const k2 = generateSessionKey();
  assert.ok(Buffer.isBuffer(k1));
  assert.equal(k1.length, 32);
  assert.notEqual(k1.toString("hex"), k2.toString("hex"), "two keys must be different");
});

test("encrypt then decrypt gives back the original text", () => {
  const key = generateSessionKey();
  const packed = encryptText("Hello, Secure Chat! مرحبا", key);
  assert.equal(decryptText(packed, key), "Hello, Secure Chat! مرحبا");
});

test("encrypted text uses the iv:tag:ciphertext hex format", () => {
  const packed = encryptText("abc", generateSessionKey());
  const parts = packed.split(":");
  assert.equal(parts.length, 3);
  assert.equal(parts[0].length, 24, "IV must be 12 bytes = 24 hex characters");
  assert.equal(parts[1].length, 32, "auth tag must be 16 bytes = 32 hex characters");
  for (const part of parts) assert.match(part, /^[0-9a-f]+$/);
});

test("the same text encrypts differently every time (new IV)", () => {
  const key = generateSessionKey();
  assert.notEqual(encryptText("same", key), encryptText("same", key));
});

test("decrypting with the wrong key throws", () => {
  const packed = encryptText("secret", generateSessionKey());
  assert.throws(() => decryptText(packed, generateSessionKey()));
});

test("a changed (tampered) message is detected", () => {
  const key = generateSessionKey();
  const [iv, tag, ct] = encryptText("pay 100", key).split(":");
  const changedFirst = ct[0] === "0" ? "1" : "0";
  const tampered = [iv, tag, changedFirst + ct.slice(1)].join(":");
  assert.throws(() => decryptText(tampered, key));
});

test("wrapKey hides the key and unwrapKey gets it back", () => {
  const key = generateSessionKey();
  const wrapped = wrapKey(key);
  assert.ok(!wrapped.includes(key.toString("hex")), "the wrapped key must not contain the plain key");
  assert.equal(unwrapKey(wrapped).toString("hex"), key.toString("hex"));
});
