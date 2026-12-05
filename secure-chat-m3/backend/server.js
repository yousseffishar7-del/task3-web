/*
 * server.js
 * ------------------------------------------------------------
 * GIVEN: entry point of the backend.   Run:  npm start
 *
 * What this file does:
 *   1. loads secrets from .env
 *   2. checks the required settings exist
 *   3. sets up LOGIN SESSIONS (a signed cookie called "sid")
 *   4. serves the frontend and connects the API routes
 *   5. starts HTTPS if you created a certificate, otherwise HTTP
 */

require("dotenv").config(); // must be the FIRST line that runs

const fs = require("fs");
const path = require("path");
const http = require("http");
const https = require("https");
const express = require("express");
const session = require("express-session");

const db = require("./db/db");
const authRoutes = require("./routes/auth");
const messagesRoutes = require("./routes/messages");
const adminRoutes = require("./routes/admin");

// ---------- 1. Check required settings ----------
for (const name of ["DB_NAME", "DB_USER", "DB_PASSWORD", "SESSION_SECRET", "MASTER_KEY"]) {
  if (!process.env[name]) {
    console.error(`Missing ${name} in .env (copy .env.example to .env and fill it in)`);
    process.exit(1);
  }
}

// ---------- 2. HTTPS certificate (optional, see the instructions) ----------
const certDir = path.join(__dirname, "..", "certs");
const keyFile = path.join(certDir, "key.pem");
const certFile = path.join(certDir, "cert.pem");
const useHttps = fs.existsSync(keyFile) && fs.existsSync(certFile);

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: "10kb" }));

// ---------- 3. Login sessions ----------
// The browser only receives a random session id inside a SIGNED cookie.
// The user data (id, username, role) stays on the server.
app.use(
  session({
    name: "sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,          // JavaScript in the page cannot read the cookie (stops XSS stealing it)
      sameSite: "strict",      // the cookie is not sent from other websites (helps stop CSRF)
      secure: useHttps,        // only sent over HTTPS when HTTPS is on
      maxAge: 1000 * 60 * 60   // 1 hour
    }
    // Note: sessions are kept in server memory, so restarting the server
    // logs everyone out. That is fine for this coursework.
  })
);

// ---------- 4. Frontend and API ----------
app.use(express.static(path.join(__dirname, "..", "frontend")));

app.use("/api/auth", authRoutes);
app.use("/api/messages", messagesRoutes);
app.use("/api/admin", adminRoutes);

app.use("/api", (req, res) => {
  res.status(404).json({ error: "endpoint not found" });
});

// Error handler: logs details on the server, sends a short message to the client.
app.use((err, req, res, next) => {
  if (err.type === "entity.parse.failed") {
    return res.status(400).json({ error: "invalid JSON body" });
  }
  if (err.status === 501) {
    return res.status(501).json({ error: err.message }); // a TODO function is still empty
  }
  console.error(err);
  res.status(500).json({ error: "internal server error" });
});

// ---------- 5. Start ----------
const server = useHttps
  ? https.createServer({ key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) }, app)
  : http.createServer(app);

server.listen(PORT, () => {
  console.log(`Server running at ${useHttps ? "https" : "http"}://localhost:${PORT}`);
  if (!useHttps) console.log("Tip: add certs/key.pem and certs/cert.pem to turn on HTTPS.");
  db.testConnection();
});
