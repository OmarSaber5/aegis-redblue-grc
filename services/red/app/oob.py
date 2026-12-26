"""
Out-of-band (OOB) callback listener for BLIND vulnerability confirmation
(M04-02). Interactsh-style but local-only. The verifier plants a unique token
in a payload; if the target calls back to our listener with that token, the
blind vuln (e.g. blind SSRF) is deterministically PROVEN — not hypothesized.
"""
from __future__ import annotations

import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer


class _Handler(BaseHTTPRequestHandler):
    hits: set[str] = set()

    def do_GET(self) -> None:  # noqa: N802
        token = self.path.strip("/").split("/")[0]
        if token:
            _Handler.hits.add(token)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_a) -> None:  # silence
        return


class OobListener:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.server = HTTPServer((host, port), _Handler)
        self.host, self.port = self.server.server_address
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def new_token(self) -> str:
        return uuid.uuid4().hex[:16]

    def callback_url(self, token: str) -> str:
        return f"http://{self.host}:{self.port}/{token}"

    def was_hit(self, token: str) -> bool:
        return token in _Handler.hits

    def stop(self) -> None:
        self.server.shutdown()
