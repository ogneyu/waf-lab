# app.py - backend gia lap cho phong thi nghiem WAF
# Khong dung co so du lieu, khong render HTML, khong thuc thi du lieu nguoi dung gui.
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timezone
import json


class Handler(BaseHTTPRequestHandler):
    def _reply(self, payload, code=200):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _log(self, method, path):
        tid = self.headers.get("X-Lab-Test-ID", "-")
        now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        # Dong log nay dung de xac nhan request DA DEN backend
        print(f"{now} BACKEND_SEEN test_id={tid} method={method} path={path}", flush=True)

    def do_GET(self):
        u = urlparse(self.path)
        self._log("GET", u.path)
        if u.path == "/health":
            return self._reply({"status": "ok"})
        self._reply({
            "path": u.path,
            "query": parse_qs(u.query),
            "test_id": self.headers.get("X-Lab-Test-ID", ""),
        })

    def do_POST(self):
        u = urlparse(self.path)
        self._log("POST", u.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        self._reply({
            "path": u.path,
            "received_bytes": length,
            "body_preview": body[:200],
            "test_id": self.headers.get("X-Lab-Test-ID", ""),
        })

    def log_message(self, *args):
        pass  # tat log mac dinh, chi dung dong BACKEND_SEEN o tren


if __name__ == "__main__":
    print("Backend lab dang lang nghe tai cong 8081", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()
