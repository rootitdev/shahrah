"""Loopback-only management UI. Caddy preserves /ai/."""

import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
DIRECTORY = Path("/run/shahrah-ai-directory/users.json")
ORIGIN = os.environ.get("AI_PANEL_ORIGIN", "")
NODE = os.environ.get("AI_NODE_HOST", "")
CRED = Path(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"))
COOKIE = "__Secure-shahrahai"
sessions = {}
attempts = []
lock = threading.Lock()
remote_lock = threading.Lock()


def verify(user, password):
    cfg = json.loads((CRED / "auth").read_text())
    algo, n, salt, expected = cfg["AUTH_HASH"].split("$")
    got = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(n))
    return (
        algo == "pbkdf2_sha256"
        and hmac.compare_digest(got, bytes.fromhex(expected))
        and hmac.compare_digest(user.encode(), cfg["AUTH_USER"].encode())
    )


def remote(command):
    args = [
        "/usr/bin/ssh",
        "-F",
        "/dev/null",
        "-i",
        str(CRED / "key"),
        "-T",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "UserKnownHostsFile=" + str(CRED / "known"),
        "root@" + NODE,
        command,
    ]
    return json.loads(subprocess.check_output(args, timeout=28, stderr=subprocess.DEVNULL))


def payload(directory, state):
    users = []
    seen = set()
    for uid, name, status, key in directory:
        seen.add(uid)
        allowed = uid in state["allowed"]
        same = bool(key and state["live"].get(uid) == key)
        active = allowed and same and uid in state["active"]
        users.append(
            dict(
                id=uid,
                name=name,
                status=status,
                allowed=allowed,
                active=active,
                eligible=status == "active" and same,
            )
        )
    for uid in state["allowed"].keys() - seen:
        users.append(
            dict(
                id=uid,
                name="حساب خارج از فهرست",
                status="unknown",
                allowed=True,
                active=False,
                eligible=False,
            )
        )
    return {"users": users}


def manage(data):
    with remote_lock:
        if time.time() - DIRECTORY.stat().st_mtime > 75:
            return 503, {"error": "فهرست پاسارگارد به‌روز نیست. کمی بعد دوباره تلاش کنید."}
        rows = json.loads(DIRECTORY.read_bytes())
        if data is None:
            return 200, payload(rows, remote("list"))
        uid = data.get("id")
        action = data.get("action")
        if (
            not isinstance(uid, str)
            or not re.fullmatch("[1-9][0-9]{0,17}", uid)
            or action not in ("add", "remove")
        ):
            return 400, {"error": "درخواست نامعتبر است."}
        if action == "add":
            item = next((r for r in rows if r[0] == uid), None)
            if not item or item[2] != "active" or not item[3]:
                return 409, {"error": "حساب فعال و قابل شناسایی نیست."}
            key = item[3]
        else:
            key = remote("list")["allowed"].get(uid)
            if not key:
                return 409, {"error": "دسترسی قبلاً حذف شده است."}
        if not re.fullmatch("[0-9a-f]{64}", key):
            raise ValueError
        state = remote(f"{action} {uid} {key}")
        if "error" in state:
            return 409, {"error": "شناسه حساب تغییر کرده است. فهرست را تازه کنید."}
        return 200, payload(rows, state)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, code, body, cookie=None, mime="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        if cookie is not None:
            self.send_header(
                "Set-Cookie",
                f"{COOKIE}={cookie}; Max-Age={28800 if cookie else 0}; Path=/ai/; HttpOnly; Secure; SameSite=Strict",
            )
        self.end_headers()
        self.wfile.write(body)

    def route_request(self, post):
        if not post and self.path in ("/ai/", "/ai/app.js", "/ai/app.css"):
            name = self.path[4:] or "index.html"
            return self.respond(
                200,
                (BASE / name).read_bytes(),
                mime={
                    "index.html": "text/html",
                    "app.js": "text/javascript",
                    "app.css": "text/css",
                }[name],
            )
        if post:
            if (
                self.headers.get("Origin") != ORIGIN
                or self.headers.get_content_type() != "application/json"
                or self.headers.get("X-Shahrah-AI") != "1"
            ):
                return self.respond(403, {})
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2048:
                return self.respond(400, {})
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                return self.respond(400, {})
        now = time.monotonic()
        cookies = SimpleCookie(self.headers.get("Cookie", ""))
        token = cookies[COOKIE].value if COOKIE in cookies else ""
        with lock:
            for k in list(sessions):
                if sessions[k] <= now:
                    del sessions[k]
            if post and self.path == "/ai/login":
                attempts[:] = [t for t in attempts if now - t < 60]
                if len(attempts) >= 10:
                    return self.respond(429, {"error": "یک دقیقه بعد دوباره تلاش کنید."})
                attempts.append(now)
                if not verify(str(data.get("user", "")).strip(), str(data.get("password", ""))):
                    return self.respond(401, {"error": "نام کاربری یا رمز درست نیست."})
                attempts.pop()
                sessions.pop(token, None)
                token = secrets.token_urlsafe(32)
                sessions[token] = now + 28800
                return self.respond(200, {}, token)
            if token not in sessions:
                return self.respond(401, {})
            if post and self.path == "/ai/logout":
                sessions.pop(token, None)
                return self.respond(200, {}, "")
        if self.path != "/ai/users":
            return self.respond(404, {})
        self.respond(*manage(data if post else None))

    def dispatch(self, post):
        self.connection.settimeout(35)
        try:
            self.route_request(post)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            self.respond(503, {"error": "تأیید وضعیت ممکن نشد. فهرست را تازه کنید."})

    def do_GET(self):
        self.dispatch(False)

    def do_POST(self):
        self.dispatch(True)


if __name__ == "__main__":
    if not re.fullmatch(r"https://[a-zA-Z0-9][a-zA-Z0-9.-]*(?::[0-9]{1,5})?", ORIGIN):
        sys.exit("Set AI_PANEL_ORIGIN to the HTTPS origin without a trailing slash")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", NODE):
        sys.exit("Set AI_NODE_HOST to the SSH host name or IPv4 address")
    ThreadingHTTPServer(("127.0.0.1", 8798), Handler).serve_forever()
