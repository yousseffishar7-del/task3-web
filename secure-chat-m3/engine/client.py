"""
client.py  -  the terminal chat client
--------------------------------------
Run (from the project folder, while server.py is running):
    python engine/client.py

Commands:
    any text        send a message
    /delete 12      delete message number 12 (moderators and admins)
    /exit           log out

Two threads: one waits for the keyboard, the main one talks to the server.
Only the main thread uses the socket, so the TLS connection is never used by
two threads at the same time.
"""

import getpass
import os
import queue
import socket
import ssl
import sys
import threading
from datetime import datetime
from pathlib import Path

from shared import LineReader, send_json

HOST = os.environ.get("SOCKET_HOST", "127.0.0.1")
PORT = int(os.environ.get("SOCKET_PORT", "5050"))
CERT_FILE = Path(__file__).resolve().parent.parent / "certs" / "cert.pem"


def make_context():
    """
    Trust ONLY our own certificate (this is called certificate pinning).
    Our self-signed certificate has no "subject alternative name", so the
    host name check is off; the certificate itself must still match.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(CERT_FILE)
    return context


def safe(text):
    """Remove control characters so a message cannot mess up the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))


def show(data):
    """Print one message from the server."""
    kind = data.get("type")
    if kind == "message":
        try:
            when = datetime.fromisoformat(data["sentAt"]).astimezone().strftime("%H:%M")
        except (KeyError, ValueError):
            when = "--:--"
        text = "(could not be decrypted: it may have been changed)" \
            if data.get("tampered") else safe(data.get("text"))
        print(f"#{data.get('id')} [{when}] {safe(data.get('sender'))}: {text}")
    elif kind == "deleted":
        print(f"Message #{data.get('id')} deleted.")
    elif kind == "error":
        print("Error:", safe(data.get("error")))


def keyboard(lines):
    """Runs in its own thread, so typing never blocks incoming messages."""
    while True:
        try:
            lines.put(input())
        except (EOFError, KeyboardInterrupt):
            lines.put("/exit")
            return


def wait_for_login(reader):
    """Returns (success, other messages that arrived with the answer)."""
    while True:
        messages = reader.read()
        for index, data in enumerate(messages):
            if data.get("type") == "login_ok":
                print(f"Logged in as {data['username']} ({data['role']}).")
                return True, messages[index + 1:]
            show(data)
            return False, []


def main():
    if not CERT_FILE.exists():
        sys.exit("certs/cert.pem is missing (see certs/README.txt)")

    with socket.create_connection((HOST, PORT), timeout=10) as raw:
        with make_context().wrap_socket(raw, server_hostname="localhost") as sock:
            reader = LineReader(sock)

            # ----- log in (3 tries) -----
            for _ in range(3):
                username = input("Username: ").strip()
                password = getpass.getpass("Password (hidden): ")
                send_json(sock, {"type": "login", "username": username, "password": password})
                ok, early = wait_for_login(reader)
                if ok:
                    break
            else:
                sys.exit("Too many wrong tries.")

            print("Type a message, /delete <number> or /exit")
            for data in early:
                show(data)

            lines = queue.Queue()
            threading.Thread(target=keyboard, args=(lines,), daemon=True).start()
            sock.settimeout(0.3)

            # ----- main loop -----
            while True:
                for data in reader.read():
                    show(data)
                while not lines.empty():
                    line = lines.get().strip()
                    if not line:
                        continue
                    sock.settimeout(10)
                    if line == "/exit":
                        send_json(sock, {"type": "logout"})
                        print("Logged out.")
                        return
                    if line.startswith("/delete"):
                        number = line[len("/delete"):].strip()
                        if number.isdecimal():
                            send_json(sock, {"type": "delete", "id": int(number)})
                        else:
                            print("Use: /delete <message number>")
                    else:
                        send_json(sock, {"type": "send", "text": line})
                    sock.settimeout(0.3)


if __name__ == "__main__":
    try:
        main()
    except (ConnectionError, ssl.SSLError, TimeoutError, OSError) as exc:
        sys.exit(f"Connection problem: {exc}")
    except KeyboardInterrupt:
        print()
