"""HTTP service and browser page for a shared, in-memory counter."""

from __future__ import annotations

import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import urlparse


MAX_CHUNK_LINE = 64 * 1024
TRAILER_FIELD = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+:[\t\x20-\x7e\x80-\xff]*")
INDEX_PAGE = Path(__file__).resolve().with_name("index.html")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def send_body(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status: int, payload: dict) -> None:
        self.send_body(status, "application/json", json.dumps(payload).encode("utf-8"))

    def read_json_object(self) -> dict | None:
        try:
            raw = self.read_request_body()
        except (ValueError, OverflowError):
            self.close_connection = True
            return None
        if not raw:
            return {}

        try:
            payload = json.loads(raw)
        except ValueError:
            return None
        return payload if isinstance(payload, dict) else None

    def read_request_body(self) -> bytes | bytearray:
        transfer_encodings = self.headers.get_all("Transfer-Encoding", [])
        if transfer_encodings:
            if (
                self.request_version != "HTTP/1.1"
                or "Content-Length" in self.headers
                or len(transfer_encodings) != 1
                or transfer_encodings[0].strip().lower() != "chunked"
            ):
                raise ValueError("Invalid or unsupported request framing")
            return self.read_chunked_body()

        length = int(self.headers.get("Content-Length", "0"))
        if length < 0:
            raise ValueError("Negative body length")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("Incomplete request body")
        return body

    def read_chunk_line(self) -> bytes:
        line = self.rfile.readline(MAX_CHUNK_LINE + 1)
        if len(line) > MAX_CHUNK_LINE or not line.endswith(b"\r\n"):
            raise ValueError("Incomplete or oversized chunked body line")
        return line[:-2]

    def read_chunked_body(self) -> bytearray:
        body = bytearray()
        while True:
            line = self.read_chunk_line()
            size = re.fullmatch(rb"([0-9a-fA-F]+)(?:[ \t]*;[^\r\n]*)?", line)
            if size is None:
                raise ValueError("Invalid chunk size")
            remaining = int(size[1], 16)
            if remaining == 0:
                break

            while remaining:
                block = self.rfile.read(min(remaining, 64 * 1024))
                if not block:
                    raise ValueError("Incomplete chunk data")
                body.extend(block)
                remaining -= len(block)
            if self.rfile.read(2) != b"\r\n":
                raise ValueError("Missing chunk data terminator")

        # Consume trailers and their final blank line before the next request.
        trailer = self.read_chunk_line()
        while trailer:
            if TRAILER_FIELD.fullmatch(trailer) is None:
                raise ValueError("Invalid trailer field")
            trailer = self.read_chunk_line()
        return body

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            self.send_body(200, "text/html; charset=utf-8", INDEX_PAGE.read_bytes())
            return

        path = path.rstrip("/")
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
            amount = payload.get("by", 1) if payload is not None else None
            if type(amount) is not int or amount < 1:
                self.send_json(400, {"error": "Expected by to be an integer of 1 or more"})
                return

            with self.server.counter_lock:
                self.server.counter += amount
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
