"""
server.py  -  the multi-threaded socket server (client/server engine)
--------------------------------------------------------------------
It shares the SAME PostgreSQL database and the SAME MASTER_KEY as the web
backend, so web users and socket users see the same chat.

  * one THREAD for every connected client (multi-threading requirement)
  * the connection is protected with TLS, using certs/cert.pem and key.pem
  * login against the same users table (bcrypt hashes)
  * permissions checked in the same RBAC tables before every action
  * a new one-time chat session key for every connection
  * messages saved encrypted in the shared iv:tag:ciphertext format

Run (from the project folder):
    pip install -r engine/requirements.txt
    python engine/server.py
"""

import os
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

import bcrypt
import psycopg2
from dotenv import load_dotenv

from shared import LineReader, decrypt_text, encrypt_text, send_json, unwrap_key, wrap_key

PROJECT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_DIR / ".env")          # the same settings file as the web app

HOST = os.environ.get("SOCKET_HOST", "127.0.0.1")
PORT = int(os.environ.get("SOCKET_PORT", "5050"))
CERT_FILE = PROJECT_DIR / "certs" / "cert.pem"
KEY_FILE = PROJECT_DIR / "certs" / "key.pem"

MAX_MESSAGE_LENGTH = 500
HISTORY_SIZE = 50
POLL_SECONDS = 2.0        # how often each thread looks for new messages
MAX_LOGIN_TRIES = 3
LOGIN_TIMEOUT = 60        # seconds allowed to log in


# ---------------------------------------------------------------- database

class Database:
    """
    Every client thread creates its OWN Database object, so two threads never
    share a connection. All queries use %s placeholders (parameterized), so
    SQL injection is not possible.
    """

    def __init__(self):
        self.conn = psycopg2.connect(
            host=os.environ.get("DB_HOST", "localhost"),
            port=int(os.environ.get("DB_PORT", "5432")),
            dbname=os.environ["DB_NAME"],
            user=os.environ["DB_USER"],
            password=os.environ["DB_PASSWORD"],
        )
        self.conn.autocommit = True        # every statement is saved at once

    def query(self, sql, params=()):
        """Run one statement and return its rows (an empty list if none)."""
        with self.conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall() if cur.description else []

    def close(self):
        self.conn.close()

    def find_user(self, username):
        rows = self.query(
            "SELECT u.id, u.username, u.password_hash, r.name "
            "FROM users u JOIN roles r ON r.id = u.role_id "
            "WHERE LOWER(u.username) = LOWER(%s)",
            (username,),
        )
        return rows[0] if rows else None

    def has_permission(self, user_id, permission):
        """Read from the database every time, so role changes apply at once."""
        rows = self.query(
            "SELECT 1 FROM users u "
            "JOIN role_permissions rp ON rp.role_id = u.role_id "
            "JOIN permissions p ON p.id = rp.permission_id "
            "WHERE u.id = %s AND p.name = %s",
            (user_id, permission),
        )
        return bool(rows)

    def create_chat_session(self, user_id, wrapped_key):
        rows = self.query(
            "INSERT INTO chat_sessions (user_id, wrapped_key) VALUES (%s, %s) RETURNING id",
            (user_id, wrapped_key),
        )
        return rows[0][0]

    def end_chat_session(self, session_id):
        self.query(
            "UPDATE chat_sessions SET ended_at = NOW() WHERE id = %s AND ended_at IS NULL",
            (session_id,),
        )

    def save_message(self, session_id, sender_id, encrypted_text):
        self.query(
            "INSERT INTO messages (chat_session_id, sender_id, encrypted_text) "
            "VALUES (%s, %s, %s)",
            (session_id, sender_id, encrypted_text),
        )

    def delete_message(self, message_id):
        rows = self.query(
            "UPDATE messages SET deleted_at = NOW() "
            "WHERE id = %s AND deleted_at IS NULL RETURNING id",
            (message_id,),
        )
        return bool(rows)

    MESSAGE_COLUMNS = (
        "SELECT m.id, u.username, m.encrypted_text, c.wrapped_key, m.sent_at "
        "FROM messages m "
        "JOIN users u ON u.id = m.sender_id "
        "JOIN chat_sessions c ON c.id = m.chat_session_id "
    )

    def recent_messages(self, limit):
        """The newest messages, returned oldest first."""
        rows = self.query(
            self.MESSAGE_COLUMNS + "WHERE m.deleted_at IS NULL ORDER BY m.id DESC LIMIT %s",
            (limit,),
        )
        return list(reversed(rows))

    def messages_after(self, last_id):
        return self.query(
            self.MESSAGE_COLUMNS
            + "WHERE m.id > %s AND m.deleted_at IS NULL ORDER BY m.id ASC LIMIT 100",
            (last_id,),
        )


# ---------------------------------------------------------------- one client

class ClientHandler:
    """Everything for ONE connected client. It runs inside its own thread."""

    def __init__(self, sock, address, master_key):
        self.sock = sock
        self.address = address
        self.master_key = master_key
        self.reader = LineReader(sock)
        self.db = None
        self.user_id = None
        self.username = None
        self.session_id = None
        self.session_key = None
        self.last_id = 0            # newest message already sent to this client
        self.pending = []           # received messages not handled yet

    def send(self, data):
        self.sock.settimeout(10)    # give slow clients time to receive
        send_json(self.sock, data)
        self.sock.settimeout(0.5)   # short timeout again for reading

    def error(self, text):
        self.send({"type": "error", "error": text})

    # ----- login -----

    def login(self):
        """The first messages from a client must be a login. Returns True/False."""
        deadline = time.monotonic() + LOGIN_TIMEOUT
        tries = 0
        while tries < MAX_LOGIN_TRIES and time.monotonic() < deadline:
            if not self.pending:
                self.pending += self.reader.read()
                continue
            data = self.pending.pop(0)
            tries += 1
            username = data.get("username")
            password = data.get("password")
            user = None
            if (data.get("type") == "login" and isinstance(username, str)
                    and isinstance(password, str) and 0 < len(password.encode("utf-8")) <= 72):
                user = self.db.find_user(username.strip())
            if user and bcrypt.checkpw(password.encode("utf-8"), user[2].encode("utf-8")):
                self.user_id, self.username, role = user[0], user[1], user[3]
                self.send({"type": "login_ok", "username": self.username, "role": role})
                return True
            # one generic message: never say which part was wrong
            self.error("invalid username or password")
        return False

    # ----- chat -----

    def start_chat_session(self):
        """A NEW one-time key for this connection. Only the wrapped key is saved."""
        self.session_key = os.urandom(32)
        wrapped = wrap_key(self.session_key, self.master_key)
        self.session_id = self.db.create_chat_session(self.user_id, wrapped)

    def push_messages(self, rows):
        """Decrypt database rows and send them to this client."""
        for message_id, sender, encrypted, wrapped, sent_at in rows:
            try:
                text = decrypt_text(encrypted, unwrap_key(wrapped, self.master_key))
            except Exception:       # changed data or wrong key: never show garbage
                text = None
            self.send({
                "type": "message", "id": message_id, "sender": sender,
                "text": text, "tampered": text is None,
                "sentAt": sent_at.isoformat() if hasattr(sent_at, "isoformat") else str(sent_at),
            })
            self.last_id = max(self.last_id, message_id)

    def handle(self, data):
        """Handle one request. Returns False when the client wants to leave."""
        kind = data.get("type")

        if kind == "logout":
            return False

        if kind == "send":
            text = data.get("text")
            if not isinstance(text, str) or not text.strip():
                self.error("text is required")
            elif len(text) > MAX_MESSAGE_LENGTH:
                self.error(f"text must be at most {MAX_MESSAGE_LENGTH} characters")
            elif not self.db.has_permission(self.user_id, "send_message"):
                self.error("you do not have permission to do this")
            else:
                encrypted = encrypt_text(text.strip(), self.session_key)
                self.db.save_message(self.session_id, self.user_id, encrypted)

        elif kind == "delete":
            message_id = data.get("id")
            if type(message_id) is not int or not 0 < message_id <= 2147483647:
                self.error("id must be a positive whole number")
            elif not self.db.has_permission(self.user_id, "delete_any_message"):
                self.error("you do not have permission to do this")
            elif not self.db.delete_message(message_id):
                self.error("message not found")
            else:
                self.send({"type": "deleted", "id": message_id})

        else:
            self.error("unknown request")
        return True

    def chat(self):
        """Main loop: handle requests and pass on new messages from the database."""
        if self.db.has_permission(self.user_id, "read_messages"):
            self.push_messages(self.db.recent_messages(HISTORY_SIZE))
        next_poll = 0.0
        while True:
            self.pending += self.reader.read()          # waits at most 0.5 s
            while self.pending:
                if not self.handle(self.pending.pop(0)):
                    return
                next_poll = 0.0                          # show the result quickly
            if time.monotonic() >= next_poll:
                if self.db.has_permission(self.user_id, "read_messages"):
                    self.push_messages(self.db.messages_after(self.last_id))
                next_poll = time.monotonic() + POLL_SECONDS

    def run(self):
        try:
            self.sock.settimeout(0.5)
            self.db = Database()
            if self.login():
                print(f"{self.username} logged in from {self.address[0]} "
                      f"on {threading.current_thread().name}")
                self.start_chat_session()
                self.chat()
        except (ConnectionError, ssl.SSLError, ValueError):
            pass                                        # client left or sent bad data
        except Exception as exc:                        # details stay on the server
            print(f"error for {self.address[0]}: {exc!r}", file=sys.stderr)
        finally:
            # always runs: end the chat session so its key is never used again
            if self.db:
                if self.session_id:
                    self.db.end_chat_session(self.session_id)
                self.db.close()
            self.sock.close()
            if self.username:
                print(f"{self.username} disconnected")


# ---------------------------------------------------------------- server

def serve_client(raw_socket, address, context, master_key):
    """Thread entry point: do the TLS handshake, then serve the client."""
    try:
        raw_socket.settimeout(10)                       # for the handshake
        tls_socket = context.wrap_socket(raw_socket, server_side=True)
    except (OSError, ssl.SSLError):
        raw_socket.close()                              # not a TLS client
        return
    ClientHandler(tls_socket, address, master_key).run()


def main():
    key_hex = os.environ.get("MASTER_KEY", "")
    try:
        master_key = bytes.fromhex(key_hex)
    except ValueError:
        master_key = b""
    if len(master_key) != 32:
        sys.exit("MASTER_KEY in .env must be exactly 64 hex characters")
    if not CERT_FILE.exists() or not KEY_FILE.exists():
        # fail closed: never fall back to an unprotected connection
        sys.exit("certs/cert.pem and certs/key.pem are missing (see certs/README.txt)")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERT_FILE, KEY_FILE)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        if os.name != "nt":     # on Windows this option would allow two servers
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen()
        server.settimeout(1.0)  # lets Ctrl+C work on Windows
        print(f"Secure socket server listening on {HOST}:{PORT} (TLS). Ctrl+C stops it.")
        try:
            while True:
                try:
                    client, address = server.accept()
                except TimeoutError:
                    continue
                # one new thread per client
                threading.Thread(
                    target=serve_client,
                    args=(client, address, context, master_key),
                    daemon=True,
                ).start()
        except KeyboardInterrupt:
            print("\nServer stopped.")


if __name__ == "__main__":
    main()
