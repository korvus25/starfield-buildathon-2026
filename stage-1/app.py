"""Stage 1 HTTP service for a shared, in-memory counter."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import urlparse


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json_object(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or self.headers.get("Transfer-Encoding") is not None:
            self.close_connection = True
            return None

        raw = self.rfile.read(length)
        if len(raw) != length:
            self.close_connection = True
            return None
        if not raw:
            return {}

        try:
            payload = json.loads(raw)
        except ValueError:
            return None
        return payload if isinstance(payload, dict) else None

    def do_GET(self) -> None:
        path = urlparse(self.path).path.rstrip("/")
        if path == "/health":
            self.send_json(200, {"status": "ok"})
        elif path == "/counter":
            with self.server.counter_lock:
                value = self.server.counter
            self.send_json(200, {"value": value})
        else:
            self.send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path.rstrip("/")
        payload = self.read_json_object()
        if path == "/counter/increment":
            if payload != {}:
                self.send_json(400, {"error": "Expected an empty body or object"})
                return

            with self.server.counter_lock:
                self.server.counter += 1
                value = self.server.counter
            self.send_json(200, {"value": value})
        elif path == "/_test/reset":
            value = payload.get("value") if payload is not None else None
            if type(value) is not int or not 0 <= value <= 1_000_000:
                self.send_json(400, {"error": "Expected an integer value from 0 to 1000000"})
                return

            with self.server.counter_lock:
                self.server.counter = value
            self.send_response(204)
            self.end_headers()
        else:
            self.send_json(404, {"error": "Not found"})


class Server(ThreadingHTTPServer):
    request_queue_size = 256

    def __init__(self, address: tuple[str, int]) -> None:
        self.counter = 0
        self.counter_lock = Lock()
        super().__init__(address, Handler)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    with Server(("0.0.0.0", port)) as server:
        print(f"Counter listening on 0.0.0.0:{server.server_port}")
        server.serve_forever()


if __name__ == "__main__":
    main()
