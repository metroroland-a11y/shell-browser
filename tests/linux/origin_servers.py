#!/usr/bin/env python3
"""Tiny origin servers used by the Linux integration test.

Usage: origin_servers.py <cert.pem> <key.pem>

Listens on 127.0.0.1 only:
  * 18080 plain HTTP  (also /big -> 5 MiB deterministic payload, /echo -> request body)
  * 18443 HTTPS       (self-signed certificate for localhost / 127.0.0.1)
  * 18081 raw TCP     (sends a banner immediately, then echoes lines)
"""
import hashlib
import socket
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIG_SIZE = 5 * 1024 * 1024


def big_chunk():
    out = bytearray()
    counter = 0
    while len(out) < BIG_SIZE:
        out += hashlib.sha256(str(counter).encode()).digest()
        counter += 1
    return bytes(out[:BIG_SIZE])


BIG = big_chunk()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep test output quiet
        pass

    def _send(self, body: bytes, content_type="text/plain; charset=utf-8"):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        request_connection = self.headers.get("Connection", "").lower()
        self.send_header("Connection", "close" if "close" in request_connection else "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/big":
            self._send(BIG, "application/octet-stream")
            return
        host = self.headers.get("Host", "")
        body = f"hello from origin\nHost={host}\nPath={self.path}\nConnection={self.headers.get('Connection', '')}\nProxy-Connection={self.headers.get('Proxy-Connection', '')}\n"
        self._send(body.encode())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        if self.path == "/echo":
            self._send(b"echo:" + body)
        else:
            self._send(b"posted:" + body)


def serve_http(port, certfile=None, keyfile=None):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if certfile:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


def serve_banner(port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(16)

    def handle(conn):
        try:
            conn.sendall(b"BANNER-HELLO\n")
            buf = b""
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    conn.sendall(b"ECHO:" + line + b"\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def main():
    cert, key = sys.argv[1], sys.argv[2]
    threading.Thread(target=serve_http, args=(18080,), daemon=True).start()
    threading.Thread(target=serve_http, args=(18443, cert, key), daemon=True).start()
    threading.Thread(target=serve_banner, args=(18081,), daemon=True).start()
    print("origin servers ready", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
