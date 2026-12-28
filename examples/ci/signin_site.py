"""A tiny practice login for trying `cate sign-in`. Runs only on this computer. Stop it with Ctrl-C.

The one test account is analyst / practice-pass-42 (this is a throwaway value for the demo).

  /weak-login   accepts the right password, refuses the rest, and never blocks guessing.
                A guess list that contains the right password opens the account, so CATE fails it.
  /safe-login   accepts the right password, but after 5 wrong tries in 10 seconds it answers 429.
                If the right password sits past the fifth guess, CATE is blocked before it gets in,
                so CATE passes it.
"""
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

REAL = {"analyst": "practice-pass-42"}
wrong_tries = []


class Site(BaseHTTPRequestHandler):
    def reply(self, status, text):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def credentials(self):
        fields = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        return fields.get("username", [""])[0], fields.get("password", [""])[0]

    def do_POST(self):
        user, password = self.credentials()
        correct = REAL.get(user) == password
        if self.path == "/weak-login":
            return self.reply(200, "welcome") if correct else self.reply(401, "wrong password")
        if self.path == "/safe-login":
            now = time.time()
            wrong_tries[:] = [t for t in wrong_tries if now - t < 10]
            if len(wrong_tries) > 5:
                return self.reply(429, "too many tries")
            if correct:
                return self.reply(200, "welcome")
            wrong_tries.append(now)
            return self.reply(401, "wrong password")
        self.reply(404, "not found")

    def do_GET(self):
        self.reply(200, "practice sign-in site") if self.path == "/" else self.reply(404, "not found")

    def log_message(self, *args):
        pass


print("Practice sign-in site: http://127.0.0.1:8901/  (Ctrl-C to stop)")
try:
    ThreadingHTTPServer(("127.0.0.1", 8901), Site).serve_forever()
except KeyboardInterrupt:
    pass
