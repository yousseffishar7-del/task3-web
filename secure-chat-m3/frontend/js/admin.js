/*
 * admin.js
 * ------------------------------------------------------------
 * The admin panel: shows all users and lets an admin change their roles.
 *
 * The real protection is on the SERVER (/api/admin needs manage_users).
 * This file only displays what the server allows.
 *
 * SECURITY: every element is built with createElement and filled with
 * textContent (never innerHTML), so a username cannot inject code (XSS).
 */

const ROLES = ["user", "moderator", "admin"];

const usersBody = document.getElementById("users-body");
const adminMessage = document.getElementById("admin-message");

let me = null; // the logged in admin

function showMessage(text, type) {
  adminMessage.textContent = text;
  adminMessage.className = "form-message " + type;
}

// Helper around fetch(): returns the JSON body and throws on errors.
async function api(url, options = {}) {
  const response = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options
  });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) {
    window.location.href = "index.html"; // not logged in
    throw new Error("please log in");
  }
  if (!response.ok) {
    const error = new Error(data.error || `request failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  return data;
}

function makeCell(text) {
  const cell = document.createElement("td");
  cell.textContent = text;
  return cell;
}

function makeBadge(role) {
  const badge = document.createElement("span");
  badge.className = "role-badge role-" + role;
  badge.textContent = role;
  return badge;
}

// Build one table row for one user.
function makeRow(user) {
  const row = document.createElement("tr");

  const roleCell = document.createElement("td");
  let badge = makeBadge(user.role);
  roleCell.appendChild(badge);

  const joined = new Date(user.createdAt).toLocaleDateString("en-GB");

  const select = document.createElement("select");
  select.className = "role-select";
  select.setAttribute("aria-label", "New role for " + user.username);
  ROLES.forEach((role) => {
    const option = document.createElement("option");
    option.value = role;
    option.textContent = role;
    option.selected = role === user.role;
    select.appendChild(option);
  });

  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn btn-small";
  button.textContent = "Save";

  // You cannot change your own role (the server refuses it too).
  const isMe = user.id === me.id;
  select.disabled = isMe;
  button.disabled = isMe;
  if (isMe) button.textContent = "You";

  button.addEventListener("click", async () => {
    button.disabled = true;
    row.classList.add("saving");
    try {
      const data = await api(`/api/admin/users/${user.id}/role`, {
        method: "PATCH",
        body: JSON.stringify({ role: select.value })
      });
      // Update the badge with the role the server saved.
      const newBadge = makeBadge(data.user.role);
      badge.replaceWith(newBadge);
      badge = newBadge;
      user.role = data.user.role;
      showMessage(`${data.user.username} is now ${data.user.role}`, "success");
    } catch (err) {
      select.value = user.role; // put the old choice back
      showMessage(err.message, "error");
    } finally {
      button.disabled = false;
      row.classList.remove("saving");
    }
  });

  const actionCell = document.createElement("td");
  actionCell.className = "role-actions";
  actionCell.append(select, button);

  row.append(makeCell(user.username), roleCell, makeCell(joined), actionCell);
  return row;
}

async function loadUsers() {
  try {
    me = await api("/api/auth/me");
    const data = await api("/api/admin/users");
    usersBody.replaceChildren(...data.users.map(makeRow));
    showMessage("", "");
  } catch (err) {
    showMessage(err.status === 403 ? "Admins only" : err.message, "error");
  }
}

loadUsers();
