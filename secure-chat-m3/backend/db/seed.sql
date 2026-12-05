-- ============================================================
-- seed.sql  -  the starting data (run AFTER schema.sql)
-- ============================================================
-- "ON CONFLICT DO NOTHING" means you can safely run this file again.
--
-- Users are NOT inserted here, because passwords must be hashed by the
-- backend. Sign up on the website, then make yourself admin in pgAdmin:
--
--   UPDATE users
--   SET    role_id = (SELECT id FROM roles WHERE name = 'admin')
--   WHERE  username = 'your_username';
--
-- Then log out and log in again.
-- ============================================================

-- 1. The three roles (privilege levels).
INSERT INTO roles (name) VALUES
  ('user'),
  ('moderator'),
  ('admin')
ON CONFLICT DO NOTHING;

-- 2. The four permissions (the code uses these exact names).
INSERT INTO permissions (name) VALUES
  ('read_messages'),
  ('send_message'),
  ('delete_any_message'),
  ('manage_users')
ON CONFLICT DO NOTHING;

-- 3. Link roles to permissions, following the RBAC table:
--      user       -> read, send
--      moderator  -> read, send, delete
--      admin      -> read, send, delete, manage users
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM   roles r
JOIN   permissions p
  ON   (r.name = 'user'      AND p.name IN ('read_messages', 'send_message'))
  OR   (r.name = 'moderator' AND p.name IN ('read_messages', 'send_message', 'delete_any_message'))
  OR   (r.name = 'admin')
ON CONFLICT DO NOTHING;
