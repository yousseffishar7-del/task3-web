# Secure Chat: Milestone 3 (Web + Socket Engine)

KH4021SCN Introduction to Programming. A secure chat application with a
PostgreSQL database, bcrypt password hashes, login sessions, Role-Based
Access Control (RBAC), a one-time AES-256-GCM key for every chat session,
and a multi-threaded TLS socket server that shares the same database.

## Run the web app

Needs Node.js 18 or newer and PostgreSQL with pgAdmin 4.

1. `npm install`
2. Copy `.env.example` to `.env` and fill in every value. Run this twice, once
   for `SESSION_SECRET` and once for `MASTER_KEY`:
   `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
3. In pgAdmin: create the database `secure_chat`, run `backend/db/schema.sql`,
   then `backend/db/seed.sql`.
4. Create the certificate (needed for HTTPS and for the socket server), in Git Bash:
   `openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/key.pem -out certs/cert.pem -days 365 -subj "/CN=localhost"`
5. `npm start` and open https://localhost:3000 (accept the browser warning).
6. Sign up, then make yourself admin in pgAdmin and log in again:

       UPDATE users SET role_id = (SELECT id FROM roles WHERE name = 'admin')
       WHERE username = 'your_username';

## Run the socket engine

Needs Python 3.10 or newer.

1. `pip install -r engine/requirements.txt`
2. Terminal A: `python engine/server.py`
3. Terminal B (and C, D ...): `python engine/client.py`

Log in with an account you made on the website. Messages travel both ways
between the web chat and the socket clients.

## Tests

- `npm test` runs the unit tests (encryption, RBAC, password strength).
- `npm run check` (while `npm start` is running) tests the endpoints as each
  role and prints a table.

## Folders

| Folder | Contents |
|---|---|
| `backend/` | server, routes, middleware, models, utilities, SQL files |
| `frontend/` | HTML pages, CSS and browser JavaScript |
| `engine/` | multi-threaded socket server and client (Python) |
| `tests/`, `scripts/` | unit tests and endpoint checks |
| `docs/` | integration guide and report notes |
