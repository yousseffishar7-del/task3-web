-- ============================================================
-- schema.sql  -  the database of the Secure Chat app
-- ============================================================
-- Run it in pgAdmin 4:
--   1. Create a database called secure_chat.
--   2. Select it and open Tools -> Query Tool.
--   3. Open this file and press Execute (F5).
--   4. Then run seed.sql the same way.
--
-- Relationships (see docs/REPORT_NOTES.md for the ER diagram):
--   roles  1 --- many  users
--   roles  many --- many  permissions      (through role_permissions)
--   users  1 --- many  chat_sessions
--   users  1 --- many  messages
--   chat_sessions  1 --- many  messages
--
-- "IF NOT EXISTS" means you can run this file again without an error
-- and without losing data.
-- ============================================================

-- The three privilege levels. CHECK refuses any other role name.
CREATE TABLE IF NOT EXISTS roles (
  id    SERIAL PRIMARY KEY,
  name  VARCHAR(20) NOT NULL UNIQUE
        CHECK (name IN ('user', 'moderator', 'admin'))
);

-- Single actions that can be allowed, for example 'send_message'.
CREATE TABLE IF NOT EXISTS permissions (
  id    SERIAL PRIMARY KEY,
  name  VARCHAR(50) NOT NULL UNIQUE
);

-- Junction table (many-to-many): which role has which permission.
-- The composite primary key stops the same link being added twice.
CREATE TABLE IF NOT EXISTS role_permissions (
  role_id        INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id  INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

-- Registered users. Only the bcrypt HASH is stored, never the password.
CREATE TABLE IF NOT EXISTS users (
  id             SERIAL PRIMARY KEY,
  username       VARCHAR(20) NOT NULL UNIQUE,
  password_hash  VARCHAR(100) NOT NULL,
  role_id        INTEGER NOT NULL REFERENCES roles(id),
  created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- "Omar" and "omar" must not be two different accounts.
CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_idx
  ON users (LOWER(username));

-- One row per chat session. wrapped_key is the session's one-time key,
-- ENCRYPTED with the master key. The plain key is never stored.
-- ended_at stays empty (NULL) while the session is still open.
CREATE TABLE IF NOT EXISTS chat_sessions (
  id           SERIAL PRIMARY KEY,
  user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  wrapped_key  TEXT NOT NULL,
  started_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  ended_at     TIMESTAMPTZ
);

-- The complete chat history. The text is stored ENCRYPTED as
-- "iv:tag:ciphertext". sent_at is set by the database clock.
-- deleted_at is used for "soft delete": a deleted message is hidden from
-- the chat but kept as evidence for the administrators.
CREATE TABLE IF NOT EXISTS messages (
  id               SERIAL PRIMARY KEY,
  chat_session_id  INTEGER NOT NULL REFERENCES chat_sessions(id) ON DELETE CASCADE,
  sender_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  encrypted_text   TEXT NOT NULL,
  sent_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at       TIMESTAMPTZ
);
