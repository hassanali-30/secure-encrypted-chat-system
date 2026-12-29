import base64
import json
import os
import socket
import struct
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, simpledialog
from tkinter.scrolledtext import ScrolledText

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PORT = 4444
NONCE_SIZE = 12
MAX_FRAME_SIZE = 16 * 1024 * 1024
CLIENT_TIMEOUT = 300.0

PHISHING_KEYWORDS = [
    "verify your account", "click this link", "urgent login",
    "password reset", "bank alert", "free money",
]

clients = {}
last_msg_time = {}


def load_session_key() -> bytes:
    encoded = os.environ.get("CHAT_SESSION_KEY", "")
    key = _decode_bytes(encoded, "CHAT_SESSION_KEY")
    if len(key) != 32:
        raise ValueError("CHAT_SESSION_KEY must decode to exactly 32 bytes")
    return key


def load_users():
    try:
        users = json.loads(os.environ.get("CHAT_USERS_JSON", ""))
    except json.JSONDecodeError as exc:
        raise ValueError("CHAT_USERS_JSON must be valid JSON") from exc
    if not isinstance(users, dict) or not users:
        raise ValueError("CHAT_USERS_JSON must define at least one user")
    for username, details in users.items():
        if (not isinstance(username, str) or not username or
                not isinstance(details, dict) or
                not isinstance(details.get("password"), str) or
                not details["password"]):
            raise ValueError("CHAT_USERS_JSON contains an invalid user")
    return users


def encrypt_data(data: bytes) -> bytes:
    """Encrypt and authenticate a frame with a fresh nonce."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(load_session_key()).encrypt(nonce, data, None)


def decrypt_data(data: bytes) -> bytes:
    if len(data) < NONCE_SIZE + 16:
        raise ValueError("encrypted frame is too short")
    nonce, ciphertext = data[:NONCE_SIZE], data[NONCE_SIZE:]
    return AESGCM(load_session_key()).decrypt(nonce, ciphertext, None)


def encrypt_file(data: bytes):
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_SIZE)
    return key, nonce, AESGCM(key).encrypt(nonce, data, None)


def decrypt_file(key: bytes, nonce: bytes, data: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != NONCE_SIZE:
        raise ValueError("invalid file encryption parameters")
    return AESGCM(key).decrypt(nonce, data, None)


def _encode_bytes(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _decode_bytes(value, field: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be base64 text")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{field} is not valid base64") from exc


def encode_message(message_type: str, content) -> bytes:
    """Serialize supported messages without executing received objects."""
    if message_type == "TEXT":
        if not isinstance(content, str):
            raise ValueError("text content must be a string")
        payload = {"type": "TEXT", "content": content}
    elif message_type == "FILE":
        name, key, nonce, encrypted = content
        safe_name = os.path.basename(name)
        if not safe_name:
            raise ValueError("file name must not be empty")
        payload = {
            "type": "FILE",
            "content": {
                "name": safe_name,
                "key": _encode_bytes(key),
                "nonce": _encode_bytes(nonce),
                "data": _encode_bytes(encrypted),
            },
        }
    else:
        raise ValueError("unsupported message type")
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def decode_message(data: bytes):
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid message encoding") from exc
    if not isinstance(payload, dict) or set(payload) != {"type", "content"}:
        raise ValueError("invalid message structure")

    message_type = payload["type"]
    content = payload["content"]
    if message_type == "TEXT":
        if not isinstance(content, str):
            raise ValueError("text content must be a string")
        return "TEXT", content
    if message_type == "FILE":
        if not isinstance(content, dict) or set(content) != {"name", "key", "nonce", "data"}:
            raise ValueError("invalid file message structure")
        name = content["name"]
        if not isinstance(name, str) or not name or os.path.basename(name) != name:
            raise ValueError("invalid file name")
        key = _decode_bytes(content["key"], "key")
        nonce = _decode_bytes(content["nonce"], "nonce")
        encrypted = _decode_bytes(content["data"], "data")
        if len(key) != 32 or len(nonce) != NONCE_SIZE or len(encrypted) < 16:
            raise ValueError("invalid file encryption parameters")
        return "FILE", (name, key, nonce, encrypted)
    raise ValueError("unsupported message type")


def send_secure(sock, data: bytes):
    encrypted = encrypt_data(data)
    if len(encrypted) > MAX_FRAME_SIZE:
        raise ValueError("message exceeds maximum frame size")
    sock.sendall(struct.pack("!I", len(encrypted)) + encrypted)


def recv_exact(sock, size: int):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


def recv_secure(sock):
    raw_len = recv_exact(sock, 4)
    if not raw_len:
        return None
    size = struct.unpack("!I", raw_len)[0]
    if size <= 0 or size > MAX_FRAME_SIZE:
        raise ValueError("invalid message size")
    data = recv_exact(sock, size)
    if data is None:
        return None
    return decrypt_data(data)


def configure_client_socket(conn):
    """Bound idle clients so one stalled connection cannot hold a thread forever."""
    conn.settimeout(CLIENT_TIMEOUT)


def is_spam(user):
    now = time.time()
    last = last_msg_time.get(user, 0)
    last_msg_time[user] = now
    return now - last < 1


def is_phishing(msg):
    return any(keyword in msg.lower() for keyword in PHISHING_KEYWORDS)


def broadcast(payload, sender=None):
    for user, client in list(clients.items()):
        if user != sender:
            try:
                send_secure(client, payload)
            except OSError:
                clients.pop(user, None)


def handle_client(conn):
    user = None
    try:
        raw = recv_secure(conn)
        if not raw:
            return

        command = raw.decode().split("|", 2)
        if len(command) != 3 or command[0] != "LOGIN":
            return
        user, password = command[1], command[2]
        users = load_users()
        if user not in users or users[user]["password"] != password or user in clients:
            send_secure(conn, b"LOGIN_FAIL")
            return

        clients[user] = conn
        send_secure(conn, b"LOGIN_OK")
        broadcast(encode_message("TEXT", f"[SYSTEM] {user} joined"), user)

        while True:
            data = recv_secure(conn)
            if not data:
                break
            message_type, content = decode_message(data)

            if message_type == "TEXT":
                if is_spam(user):
                    send_secure(conn, encode_message("TEXT", "[SYSTEM] Spam detected"))
                    continue
                warning = " ⚠ PHISHING" if is_phishing(content) else ""
                timestamp = datetime.now().strftime("%H:%M:%S")
                avatar = users[user].get("avatar", "")
                final = f"[{timestamp}] {avatar} {user}: {content}{warning}"
                broadcast(encode_message("TEXT", final), user)
            elif message_type == "FILE":
                broadcast(encode_message("FILE", content), user)
    except (OSError, UnicodeError, ValueError, InvalidTag):
        pass
    finally:
        if user in clients and clients[user] is conn:
            clients.pop(user)
            broadcast(encode_message("TEXT", f"[SYSTEM] {user} left"))
        conn.close()


def start_server():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", PORT))
    server.listen()
    print("🟢 Server running on port", PORT, flush=True)
    while True:
        connection, _ = server.accept()
        configure_client_socket(connection)
        threading.Thread(target=handle_client, args=(connection,), daemon=True).start()


def start_client():
    sock = socket.socket()
    win = tk.Tk()
    win.title("Secure Chat")

    server_ip = simpledialog.askstring("Server", "Enter Server IP:", parent=win)
    if not server_ip:
        win.destroy()
        return

    def receive():
        while True:
            try:
                data = recv_secure(sock)
                if not data:
                    break
                message_type, content = decode_message(data)
                if message_type == "FILE":
                    name, key, nonce, encrypted = content
                    path = filedialog.asksaveasfilename(initialfile=name)
                    if path:
                        with open(path, "wb") as file:
                            file.write(decrypt_file(key, nonce, encrypted))
                else:
                    chat.insert(tk.END, content + "\n")
            except (OSError, ValueError, InvalidTag):
                break

    def send_text():
        text = entry.get()
        if text:
            send_secure(sock, encode_message("TEXT", text))
            entry.delete(0, tk.END)

    def send_file():
        path = filedialog.askopenfilename()
        if path:
            with open(path, "rb") as file:
                data = file.read()
            key, nonce, encrypted = encrypt_file(data)
            send_secure(sock, encode_message("FILE", (os.path.basename(path), key, nonce, encrypted)))

    def login():
        try:
            sock.connect((server_ip, PORT))
            send_secure(sock, f"LOGIN|{username.get()}|{password.get()}".encode())
            if recv_secure(sock) != b"LOGIN_OK":
                messagebox.showerror("Error", "Login failed")
                return
        except Exception as exc:
            messagebox.showerror("Error", f"Server unreachable\n{exc}")
            return

        frame_login.pack_forget()
        frame_chat.pack(fill="both", expand=True)
        threading.Thread(target=receive, daemon=True).start()

    frame_login = tk.Frame(win)
    frame_login.pack(pady=20)
    tk.Label(frame_login, text="Username").pack()
    username = tk.Entry(frame_login)
    username.pack()
    tk.Label(frame_login, text="Password").pack()
    password = tk.Entry(frame_login, show="*")
    password.pack()
    tk.Button(frame_login, text="Login", command=login).pack()

    frame_chat = tk.Frame(win)
    chat = ScrolledText(frame_chat)
    chat.pack(fill="both", expand=True)
    entry = tk.Entry(frame_chat)
    entry.pack(fill="x")
    tk.Button(frame_chat, text="Send", command=send_text).pack()
    tk.Button(frame_chat, text="Send File", command=send_file).pack()
    win.mainloop()


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"server", "client"}:
        print("Usage: python project.py server|client")
        return 2
    if sys.argv[1] == "server":
        start_server()
    else:
        start_client()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
