# Integrating the Web App with Your Client/Server Engine (Stage 1)

Milestone 3 asks you to **integrate the frontend, backend and client/server engine**.
The simplest design that works in any language is a **shared database**:

```
  Browser  --HTTPS-->  Web backend (Node/Express)  --\
                                                      >--  PostgreSQL (one database)
  Socket client  -->  Socket server (your Stage 1)  --/
```

Both servers read and write the **same tables** and use the **same MASTER_KEY**.
A message sent from a socket client appears in the web chat (the web page polls
every 3 seconds), and a message sent from the web appears for socket clients
when your socket server reads new rows.

## What your socket server must do

1. **Connect to the same database.** Read the same `.env` values
   (Python: `pip install psycopg2-binary python-dotenv`).
2. **Log users in with the same users table.** bcrypt hashes are compatible
   between Node and Python (`pip install bcrypt`, then `bcrypt.checkpw(password, hash)`).
3. **Check permissions with the same RBAC tables** before sending or deleting.
4. **Start a chat session per connection.** Create a new random 32-byte key,
   wrap it with the master key, and insert a row in your chat sessions table.
5. **Save every message encrypted** in the shared format
   `iv:tag:ciphertext` (hex), with the date and time set by the database.
6. **Send new messages to connected clients.** For example, every 2 seconds
   select messages with `id > last_id_sent`, decrypt each with its session key,
   and broadcast them.
7. **Handle many clients at the same time with threads** (one thread per client
   connection). This is where the multi-threading requirement is marked:
   the Node web backend does not use threads per request.

## Python helper for the shared encryption format (GIVEN)

These functions produce and read exactly the same format as
`backend/utils/crypto.js`, so messages encrypted by either side can be decrypted
by the other.

```python
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM   # pip install cryptography

def encrypt_text(plain: str, key: bytes) -> str:
    iv = os.urandom(12)
    data = AESGCM(key).encrypt(iv, plain.encode("utf-8"), None)   # ciphertext + 16-byte tag
    ciphertext, tag = data[:-16], data[-16:]
    return f"{iv.hex()}:{tag.hex()}:{ciphertext.hex()}"

def decrypt_text(packed: str, key: bytes) -> str:
    iv, tag, ciphertext = (bytes.fromhex(part) for part in packed.split(":"))
    return AESGCM(key).decrypt(iv, ciphertext + tag, None).decode("utf-8")

def wrap_key(session_key: bytes, master_key: bytes) -> str:
    return encrypt_text(session_key.hex(), master_key)

def unwrap_key(wrapped: str, master_key: bytes) -> bytes:
    return bytes.fromhex(decrypt_text(wrapped, master_key))

# master_key = bytes.fromhex(os.environ["MASTER_KEY"])
```

## Encrypting the socket connection itself

The database stores messages encrypted, but messages also travel between the
socket client and server. Protect that connection too, and explain your choice
in the report. Options, from simplest:

- Wrap the socket with TLS (Python `ssl` module) using the same certificate as the web app.
- Exchange the one-time session key using public-key cryptography (for example
  RSA or Diffie-Hellman), then encrypt every message with it using `encrypt_text`.

## If your Stage 1 engine is written in Node

You can reuse the same models and `utils/crypto.js` directly in your socket
server (Node `net` module), so steps 2 to 5 are already done by the code you
wrote for the web backend.
