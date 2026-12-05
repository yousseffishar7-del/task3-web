/*
 * utils/passwordStrength.js
 * ------------------------------------------------------------
 * The BACKEND password strength checker.
 *
 * The frontend has its own copy of these rules (frontend/js/signup.js) to
 * give instant feedback while typing. This one is the one that really
 * matters, because the backend cannot trust anything the browser sends.
 *
 * Five rules, one point each:
 *   1. at least 8 characters
 *   2. a lowercase letter
 *   3. an uppercase letter
 *   4. a digit
 *   5. a special character
 *
 * Result:
 *   weak    too short, too long, very common, contains the username,
 *           or fewer than 4 points                      (signup refused)
 *   medium  4 or 5 points
 *   strong  all 5 points AND at least 12 characters
 */

const MIN_LENGTH = 8;
const STRONG_LENGTH = 12;
const MAX_BYTES = 72; // bcrypt silently ignores everything after 72 bytes

// A few passwords that attackers always try first.
const COMMON_PASSWORDS = [
  "password", "password1", "password123", "password1!", "password123!",
  "12345678", "123456789", "qwerty123", "qwerty123!", "admin123",
  "admin123!", "welcome1", "welcome1!", "iloveyou1", "p@ssw0rd", "p@ssword1"
];

function checkPasswordStrength(password, username = "") {
  // Never crash on strange input (undefined, a number, an object ...).
  const value = typeof password === "string" ? password : "";

  const rules = [
    { ok: value.length >= MIN_LENGTH, message: `Use at least ${MIN_LENGTH} characters` },
    { ok: /[a-z]/.test(value), message: "Add a lowercase letter" },
    { ok: /[A-Z]/.test(value), message: "Add an uppercase letter" },
    { ok: /[0-9]/.test(value), message: "Add a digit" },
    // A special character is anything that is not a letter, digit or space.
    { ok: /[^A-Za-z0-9\s]/.test(value), message: "Add a special character (for example ! @ # $)" }
  ];

  const score = rules.filter((rule) => rule.ok).length;
  const feedback = rules.filter((rule) => !rule.ok).map((rule) => rule.message);

  // Problems that make a password weak no matter how many points it has.
  let blocked = value.length < MIN_LENGTH;

  if (Buffer.byteLength(value, "utf8") > MAX_BYTES) {
    blocked = true;
    feedback.push(`Use at most ${MAX_BYTES} bytes (about ${MAX_BYTES} English characters)`);
  }
  if (COMMON_PASSWORDS.includes(value.toLowerCase())) {
    blocked = true;
    feedback.push("This password is too common");
  }
  const name = typeof username === "string" ? username.trim().toLowerCase() : "";
  if (name.length >= 3 && value.toLowerCase().includes(name)) {
    blocked = true;
    feedback.push("Do not use your username in the password");
  }

  let strength = "medium";
  if (blocked || score < 4) {
    strength = "weak";
  } else if (score === 5 && value.length >= STRONG_LENGTH) {
    strength = "strong";
  } else if (score === 5) {
    feedback.push(`Use ${STRONG_LENGTH} or more characters to make it strong`);
  }

  return { score, strength, feedback };
}

module.exports = { checkPasswordStrength };
