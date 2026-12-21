"""A tiny practice site for trying CATE. Runs only on this computer. Stop it with Ctrl-C.

  /login       never slows down password guessing (CATE should fail it)
  /safe-login  blocks after 5 wrong passwords in 10 seconds (CATE should pass it)
"""
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

tries = []


class Site(BaseHTTPRequestHandler):
    def reply(self, status, text):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(200, "practice site") if self.path == "/" else self.reply(404, "not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/login":
            return self.reply(401, "wrong password")
        if self.path == "/safe-login":
            now = time.time()
            tries[:] = [t for t in tries if now - t < 10] + [now]
            return self.reply(429, "too many tries") if len(tries) > 5 else self.reply(401, "wrong password")
        self.reply(404, "not found")


print("Practice site: http://127.0.0.1:8900/  (Ctrl-C to stop)")
try:
    ThreadingHTTPServer(("127.0.0.1", 8900), Site).serve_forever()
except KeyboardInterrupt:
    pass
