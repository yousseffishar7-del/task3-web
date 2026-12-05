# Notes for the report and the discussion

## ER diagram

Paste into https://mermaid.live to get a picture.

```mermaid
erDiagram
    ROLES ||--o{ USERS : "is held by"
    ROLES ||--o{ ROLE_PERMISSIONS : has
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : "is granted by"
    USERS ||--o{ CHAT_SESSIONS : starts
    USERS ||--o{ MESSAGES : sends
    CHAT_SESSIONS ||--o{ MESSAGES : contains

    ROLES { int id PK
            varchar name UK }
    PERMISSIONS { int id PK
            varchar name UK }
    ROLE_PERMISSIONS { int role_id PK, FK
            int permission_id PK, FK }
    USERS { int id PK
            varchar username UK
            varchar password_hash
            int role_id FK
            timestamptz created_at }
    CHAT_SESSIONS { int id PK
            int user_id FK
            text wrapped_key
            timestamptz started_at
            timestamptz ended_at }
    MESSAGES { int id PK
            int chat_session_id FK
            int sender_id FK
            text encrypted_text
            timestamptz sent_at
            timestamptz deleted_at }
```

## Design choices

| Choice | Reason |
|---|---|
| Soft delete (`deleted_at`) | The message disappears from the chat but evidence is kept. The cost is that the data is still stored. |
| Permissions read on every request | A role change works immediately, even for logged in users. The cost is one extra query. |
| bcrypt, cost 12 | Deliberately slow and salted, so stolen hashes are hard to crack. |
| Same time for unknown user and wrong password | Hides which usernames exist at login. |
| AES-256-GCM | Encrypts and also detects changed data. |
| Envelope encryption | Each session has its own key; only the wrapped key is stored. |
| Socket engine in Python | `threading` gives one thread per client; the given helper uses the same format as Node. |
| TLS on the socket, certificate pinning | Protects passwords and messages in transit; the client trusts only our certificate. |
| Each socket thread polls the database | Only one thread ever uses a socket, so no locks are needed. The cost is up to 2 seconds delay. |

## Limitations (say these honestly)

- A message already on a screen stays there after another person deletes it, until the page is reloaded.
- There is no limit on repeated web login attempts.
- Web login sessions are kept in memory, so a restart logs everyone out. A chat
  session that expires without logout keeps an empty `ended_at`.
- The server holds the master key, so this is not end-to-end encryption.

## Likely discussion questions

1. Why hash passwords instead of encrypting them? A hash cannot be reversed.
2. What is the difference between 401 and 403? Not logged in, and logged in but not allowed.
3. What stops SQL injection? Values are sent separately as `$1`, `$2` (or `%s` in Python).
4. What stops XSS? User text is shown with `textContent`.
5. What happens if `MASTER_KEY` is lost? Old messages can never be decrypted.
6. Where is multi-threading? `engine/server.py`, `threading.Thread` in `main()`.
7. Why `session.regenerate` at login? It stops session fixation.
