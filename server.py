#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""哨兵本地仪表盘服务:发 index.html + /log.jsonl(最近 200 条,最新在前)。纯本地,零外发。"""
import http.server, socketserver, os

DIR = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.expanduser("~/.claude-sentinel/log.jsonl")
PORT = 7860


class H(http.server.BaseHTTPRequestHandler):
    def _send(self, code, ctype, data):
        b = data if isinstance(data, bytes) else data.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in ("/", "/index.html"):
            try:
                with open(os.path.join(DIR, "index.html"), "rb") as f:
                    self._send(200, "text/html; charset=utf-8", f.read())
            except Exception as e:
                self._send(500, "text/plain; charset=utf-8", str(e))
        elif p == "/log.jsonl":
            lines = []
            if os.path.exists(LOG):
                with open(LOG, encoding="utf-8") as f:
                    lines = f.readlines()
            self._send(200, "application/x-ndjson; charset=utf-8",
                       "".join(lines[-200:][::-1]))
        else:
            self._send(404, "text/plain; charset=utf-8", "not found")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", PORT), H) as httpd:
        print(f"哨兵仪表盘: http://127.0.0.1:{PORT}")
        httpd.serve_forever()
