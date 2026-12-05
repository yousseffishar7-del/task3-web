/*
 * login.js
 * ------------------------------------------------------------
 * Makes the login form talk to the backend.
 *
 * There is NO localStorage here: after a successful login the server sends
 * a session cookie, and the browser sends it back automatically.
 */

const loginForm = document.getElementById("login-form");
const formMessage = document.getElementById("form-message");
const usernameInput = document.getElementById("username");
const passwordInput = document.getElementById("password");
const showPassword = document.getElementById("show-password");
const submitButton = loginForm.querySelector("button[type=submit]");

// Helper: show a message under the form. type is "error" or "success".
function showMessage(text, type) {
  formMessage.textContent = text;
  formMessage.className = "form-message " + type;
}

// "Show password" checkbox: switch between hidden dots and plain text.
showPassword.addEventListener("change", () => {
  passwordInput.type = showPassword.checked ? "text" : "password";
});

// Remove the red border as soon as the user starts typing again.
[usernameInput, passwordInput].forEach((input) => {
  input.addEventListener("input", () => input.classList.remove("invalid"));
});

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault(); // do not reload the page
  showMessage("", "");

  const username = usernameInput.value.trim();
  // The password is NOT trimmed: spaces can be part of a password.
  const password = passwordInput.value;

  // Quick checks in the browser. The server checks again.
  usernameInput.classList.toggle("invalid", username === "");
  passwordInput.classList.toggle("invalid", password === "");
  if (username === "" || password === "") {
    showMessage("Please enter your username and password", "error");
    return;
  }

  submitButton.disabled = true; // prevents double clicks
  try {
    const response = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password })
    });
    const data = await response.json().catch(() => ({}));

    if (response.ok) {
      window.location.href = "chat.html";
      return;
    }
    showMessage(data.error || "Login failed", "error");
  } catch (err) {
    showMessage("Cannot reach the server", "error");
  } finally {
    submitButton.disabled = false;
  }
});
