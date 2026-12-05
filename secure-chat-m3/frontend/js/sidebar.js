/*
 * sidebar.js
 * ------------------------------------------------------------
 * Extra features of the chat page, kept apart from chat.js:
 *   1. fill the "Users" list in the sidebar
 *   2. open and close the sidebar on small screens
 */

const userList = document.getElementById("user-list");
const sidebar = document.querySelector(".sidebar");
const menuButton = document.getElementById("menu-btn");

// How often the list is refreshed (new users, changed roles).
const USERS_REFRESH_MS = 15000;

async function loadUsers() {
  try {
    const response = await fetch("/api/auth/users");
    if (!response.ok) return; // chat.js already handles login problems
    const data = await response.json();

    const items = data.users.map((user) => {
      const item = document.createElement("li");
      item.className = "user-item";

      const name = document.createElement("span");
      name.textContent = user.username; // textContent prevents XSS

      const badge = document.createElement("span");
      badge.className = "role-badge role-" + user.role;
      badge.textContent = user.role;

      item.append(name, badge);
      return item;
    });
    userList.replaceChildren(...items);
  } catch (err) {
    // The server is unreachable: keep the old list and try again later.
  }
}

menuButton.addEventListener("click", () => {
  const open = sidebar.classList.toggle("open");
  menuButton.setAttribute("aria-expanded", String(open));
});

loadUsers();
setInterval(loadUsers, USERS_REFRESH_MS);
