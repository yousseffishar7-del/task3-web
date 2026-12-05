"""
shared.py
---------
Code used by both the socket server and the socket client:
  * the encryption format shared with the web backend (backend/utils/crypto.js)
  * a very small "protocol" for sending messages over the connection

Protocol: every message is one line of JSON that ends with a newline, e.g.
    {"type": "send", "text": "Hello"}
TCP is only a stream of bytes, so the newline tells us where a message ends.
"""

import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Longest line we accept. It protects the server from endless input.
MAX_LINE_BYTES = 16 * 1024


# ---------- Encryption (same "iv:tag:ciphertext" format as Node) ----------

def encrypt_text(plain: str, key: bytes) -> str:
    iv = os.urandom(12)                                   # new random IV every time
    data = AESGCM(key).encrypt(iv, plain.encode("utf-8"), None)
    ciphertext, tag = data[:-16], data[-16:]              # the library appends the tag
    return f"{iv.hex()}:{tag.hex()}:{ciphertext.hex()}"


def decrypt_text(packed: str, key: bytes) -> str:
    iv, tag, ciphertext = (bytes.fromhex(part) for part in packed.split(":"))
    if len(iv) != 12 or len(tag) != 16:
        raise ValueError("wrong IV or tag length")
    # decrypt() raises an error if the data was changed or the key is wrong
    return AESGCM(key).decrypt(iv, ciphertext + tag, None).decode("utf-8")


def wrap_key(session_key: bytes, master_key: bytes) -> str:
    return encrypt_text(session_key.hex(), master_key)


def unwrap_key(wrapped: str, master_key: bytes) -> bytes:
    return bytes.fromhex(decrypt_text(wrapped, master_key))


# ---------- Protocol ----------

def send_json(sock, data: dict) -> None:
    line = json.dumps(data, ensure_ascii=False) + "\n"
    sock.sendall(line.encode("utf-8"))


class LineReader:
    """Collects received bytes and cuts them into complete JSON messages."""

    def __init__(self, sock):
        self.sock = sock
        self.buffer = b""

    def read(self):
        """
        Wait up to the socket timeout for data.
        Returns a list of messages (it can be empty).
        Raises ConnectionError when the other side has closed the connection.
        """
        try:
            chunk = self.sock.recv(4096)
        except TimeoutError:
            return []                       # nothing arrived yet
        if not chunk:
            raise ConnectionError("connection closed")

        self.buffer += chunk
        messages = []
        while b"\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\n", 1)
            if len(line) > MAX_LINE_BYTES:
                raise ConnectionError("line too long")
            data = json.loads(line.decode("utf-8"))   # ValueError if not JSON
            if not isinstance(data, dict):
                raise ValueError("message must be a JSON object")
            messages.append(data)
        if len(self.buffer) > MAX_LINE_BYTES:
            raise ConnectionError("line too long")
        return messages
