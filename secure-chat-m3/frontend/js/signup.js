/*
 * signup.js
 * ------------------------------------------------------------
 * PART A: live password strength meter while typing.
 * PART B: send the signup form to the backend.
 *
 * Why check the password on BOTH sides?
 *   - Frontend check: fast feedback for the user (better experience).
 *   - Backend check: real security, because anyone can skip the browser
 *     and send requests directly (Postman, curl, a script ...).
 */

const signupForm = document.getElementById("signup-form");
const usernameInput = document.getElementById("username");
const passwordInput = document.getElementById("password");
const confirmInput = document.getElementById("confirm-password");
const showPassword = document.getElementById("show-password");
const strengthMeter = document.getElementById("strength-meter");
const strengthFill = document.getElementById("strength-bar-fill");
const strengthText = document.getElementById("strength-text");
const strengthFeedback = document.getElementById("strength-feedback");
const formMessage = document.getElementById("form-message");
const submitButton = signupForm.querySelector("button[type=submit]");

const USERNAME_RULE = /^[A-Za-z0-9_]{3,20}$/;

// Keep this list and these rules the SAME as backend/utils/passwordStrength.js
const COMMON_PASSWORDS = [
  "password", "password1", "password123", "password1!", "password123!",
  "12345678", "123456789", "qwerty123", "qwerty123!", "admin123",
  "admin123!", "welcome1", "welcome1!", "iloveyou1", "p@ssw0rd", "p@ssword1"
];

function showMessage(text, type) {
  formMessage.textContent = text;
  formMessage.className = "form-message " + type;
}

/* ---------- PART A: strength checker ---------- */

function checkStrength(password, username) {
  const rules = [
    { ok: password.length >= 8, message: "Use at least 8 characters" },
    { ok: /[a-z]/.test(password), message: "Add a lowercase letter" },
    { ok: /[A-Z]/.test(password), message: "Add an uppercase letter" },
    { ok: /[0-9]/.test(password), message: "Add a digit" },
    { ok: /[^A-Za-z0-9\s]/.test(password), message: "Add a special character (for example ! @ # $)" }
  ];
  const score = rules.filter((rule) => rule.ok).length;
  const feedback = rules.filter((rule) => !rule.ok).map((rule) => rule.message);

  let blocked = password.length < 8;
  if (new TextEncoder().encode(password).length > 72) {
    blocked = true;
    feedback.push("Use at most 72 bytes (about 72 English characters)");
  }
  if (COMMON_PASSWORDS.includes(password.toLowerCase())) {
    blocked = true;
    feedback.push("This password is too common");
  }
  const name = username.trim().toLowerCase();
  if (name.length >= 3 && password.toLowerCase().includes(name)) {
    blocked = true;
    feedback.push("Do not use your username in the password");
  }

  let strength = "medium";
  if (blocked || score < 4) {
    strength = "weak";
  } else if (score === 5 && password.length >= 12) {
    strength = "strong";
  } else if (score === 5) {
    feedback.push("Use 12 or more characters to make it strong");
  }
  return { score, strength, feedback };
}

// Redraw the meter: bar width, colour class, label and list of tips.
function updateMeter() {
  const password = passwordInput.value;
  strengthFeedback.replaceChildren(); // empty the list

  if (password === "") {
    strengthFill.style.width = "0%";
    strengthMeter.className = "strength-meter";
    strengthText.textContent = "Strength: -";
    return;
  }

  const result = checkStrength(password, usernameInput.value);
  const widths = { weak: 33, medium: 66, strong: 100 };
  const labels = { weak: "Weak", medium: "Medium", strong: "Strong" };

  strengthFill.style.width = widths[result.strength] + "%";
  strengthMeter.className = "strength-meter " + result.strength;
  strengthText.textContent = "Strength: " + labels[result.strength];

  result.feedback.forEach((tip) => {
    const item = document.createElement("li");
    item.textContent = tip; // textContent, never innerHTML
    strengthFeedback.appendChild(item);
  });
}

passwordInput.addEventListener("input", updateMeter);
usernameInput.addEventListener("input", updateMeter); // the "contains username" rule

showPassword.addEventListener("change", () => {
  const type = showPassword.checked ? "text" : "password";
  passwordInput.type = type;
  confirmInput.type = type;
});

[usernameInput, passwordInput, confirmInput].forEach((input) => {
  input.addEventListener("input", () => input.classList.remove("invalid"));
});

/* ---------- PART B: submit the form ---------- */

// Show an error and mark the field that caused it.
function fail(input, text) {
  input.classList.add("invalid");
  input.focus();
  showMessage(text, "error");
}

signupForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  showMessage("", "");

  const username = usernameInput.value.trim();
  const password = passwordInput.value;

  if (!USERNAME_RULE.test(username)) {
    return fail(usernameInput, "Username must be 3 to 20 letters, digits or _");
  }
  if (checkStrength(password, username).strength === "weak") {
    return fail(passwordInput, "Please choose a stronger password");
  }
  if (password !== confirmInput.value) {
    return fail(confirmInput, "The two passwords do not match");
  }

  submitButton.disabled = true;
  try {
    const response = await fetch("/api/auth/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password })
    });
    const data = await response.json().catch(() => ({}));

    if (response.status === 201) {
      showMessage("Account created! Taking you to the login page...", "success");
      setTimeout(() => { window.location.href = "index.html"; }, 1500);
      return; // the button stays disabled while we redirect
    }
    // 409 = the username is already taken
    if (response.status === 409) usernameInput.classList.add("invalid");
    showMessage(data.error || "Signup failed", "error");
    submitButton.disabled = false;
  } catch (err) {
    showMessage("Cannot reach the server", "error");
    submitButton.disabled = false;
  }
});
