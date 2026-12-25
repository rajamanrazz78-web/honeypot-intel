#!/usr/bin/env python3
"""Tiny low-interaction HTTP honeypot. Standard library only.

Run:  python3 honeypot.py --port 8080
Logs: honeypot.jsonl (one JSON object per line, auto-rotated)
"""
import argparse
import json
import logging
import re
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler

MAX_BODY = 4096
SLOTS = threading.BoundedSemaphore(100)  # cap concurrent connections
log = logging.getLogger("honeypot")

SIGNATURES = {
    "sqli": r"union\s+select|'\s*or\s+'?1'?\s*=\s*'?1|sleep\(\d+\)|information_schema",
    "xss": r"<script|onerror\s*=|javascript:",
    "path_traversal": r"\.\./|/etc/passwd",
    "cmd_injection": r"[;|`]\s*(cat|wget|curl|sh|bash|id|whoami)\b|\$\(",
    "log4shell": r"\$\{jndi:",
    "secret_probe": r"/\.env|/\.git|/\.aws|config\.(php|json|ya?ml)",
    "cms_probe": r"wp-login|wp-admin|xmlrpc\.php|phpmyadmin",
    "scanner_ua": r"sqlmap|nikto|nmap|masscan|zgrab|gobuster|nuclei",
}
RULES = {name: re.compile(rx, re.I) for name, rx in SIGNATURES.items()}

LOGIN_PAGE = """<!doctype html><title>Admin Login</title>
<h2>Administration</h2>{msg}
<form method="post">
<input name="username" placeholder="Username"><br>
<input name="password" type="password" placeholder="Password"><br>
<button>Sign in</button></form>"""

# Entirely fake values: bait only, never put real secrets here.
FAKE_ENV = "APP_ENV=production\nDB_HOST=10.0.0.12\nDB_USER=admin\nDB_PASS=Winter2026!\n"


def classify(text):
    from urllib.parse import unquote_plus
    decoded = unquote_plus(text)
    return [name for name, rx in RULES.items() if rx.search(decoded)]


class Honeypot(BaseHTTPRequestHandler):
    timeout = 10  # drop idle or slow clients

    def version_string(self):
        return "Apache/2.4.41 (Ubuntu)"  # fake banner

    def respond(self):
        try:
            length = max(0, int(self.headers.get("Content-Length", 0)))
        except ValueError:
            length = 0
        try:
            body = self.rfile.read(min(length, MAX_BODY)).decode("utf-8", "replace")
        except OSError:
            body = ""

        headers = dict(self.headers.items())
        blob = "\n".join([self.path, body, *headers.values()])
        log.info(json.dumps({
            "time": datetime.now(timezone.utc).isoformat(),
            "ip": self.client_address[0],
            "port": self.client_address[1],
            "method": self.command,
            "path": self.path[:2048],
            "headers": headers,
            "body": body,
            "tags": classify(blob),
        }))

        path = self.path.split("?")[0].lower()
        status, ctype = 200, "text/html"
        if path == "/":
            page = "<h1>It works!</h1>"
        elif path in ("/admin", "/login", "/wp-login.php", "/phpmyadmin"):
            failed = "<p>Invalid credentials.</p>" if self.command == "POST" else ""
            page = LOGIN_PAGE.format(msg=failed)
        elif path == "/.env":
            page, ctype = FAKE_ENV, "text/plain"
        else:
            status, page = 404, "<h1>Not Found</h1>"

        data = page.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = respond

    def log_message(self, fmt, *args):
        pass  # silence default stderr access log

    def log_error(self, fmt, *args):
        # catches malformed requests and unknown methods
        log.info(json.dumps({
            "time": datetime.now(timezone.utc).isoformat(),
            "ip": self.client_address[0],
            "error": (fmt % args)[:2048],
        }))


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def process_request(self, request, client_address):
        if not SLOTS.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            SLOTS.release()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--log", default="honeypot.jsonl")
    args = ap.parse_args()

    log.setLevel(logging.INFO)
    for handler in (RotatingFileHandler(args.log, maxBytes=5_000_000, backupCount=5),
                    logging.StreamHandler()):
        log.addHandler(handler)

    print(f"Honeypot listening on {args.host}:{args.port}")
    try:
        Server((args.host, args.port), Honeypot).serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
