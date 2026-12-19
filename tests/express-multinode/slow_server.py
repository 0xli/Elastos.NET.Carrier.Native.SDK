#!/usr/bin/env python3
"""A TLS HTTP server that reads or sends slowly, stalls, or never does TLS.

For express_timeout_test (see run_timeout_test.py). One mode per process:

  post-slow  <rate>            read the request body at <rate> bytes/s, answer 201
  post-stall <after>           read <after> body bytes, then stop reading, never answer
  get-slow   <bytes> <rate>    answer 200 with <bytes> of empty Express frames at <rate> bytes/s
  get-stall  <bytes> <after>   answer 200, send <after> of <bytes> frame bytes, then stall
  stall                        read the request head, then never answer
  tls-stall                    accept TCP, never start the TLS handshake

Prints "READY <port>" when listening, and one "DONE ..." line per request
(request line, body bytes read or sent). Bodies may come chunked or with a
Content-Length; a "100-continue" expectation is answered.
"""
import argparse
import socket
import ssl
import struct
import sys
import threading
import time

FRAME = struct.pack(">II", 0xCA6EE595, 0)   # Express magic, zero-length frame
CHUNK = 8192


def log(*a):
    print(*a, flush=True)


class Paced:
    """Sleep so that `done` bytes take at least done/rate seconds."""

    def __init__(self, rate):
        self.rate = rate
        self.t0 = time.monotonic()

    def wait(self, done):
        if self.rate:
            ahead = done / self.rate - (time.monotonic() - self.t0)
            if ahead > 0:
                time.sleep(ahead)


def read_head(conn):
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = conn.recv(4096)
        if not d:
            raise EOFError("closed before the request head")
        buf += d
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    hdrs = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        hdrs[k.strip().lower()] = v.strip()
    return lines[0], hdrs, rest


class BodyReader:
    """Reads a request body (chunked or Content-Length), at most `want` bytes per call."""

    def __init__(self, conn, hdrs, rest):
        self.conn, self.buf = conn, rest
        self.chunked = "chunked" in hdrs.get("transfer-encoding", "").lower()
        self.left = int(hdrs.get("content-length", "0")) if not self.chunked else 0
        self.done = False

    def _fill(self, n):
        while len(self.buf) < n:
            d = self.conn.recv(CHUNK)
            if not d:
                raise EOFError("closed in the body")
            self.buf += d

    def _line(self):
        while b"\r\n" not in self.buf:
            d = self.conn.recv(CHUNK)
            if not d:
                raise EOFError("closed in a chunk header")
            self.buf += d
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def read(self, want):
        if self.done:
            return 0
        if self.chunked and self.left == 0:
            size = int(self._line().split(b";")[0], 16)
            if size == 0:
                self._line()          # the empty trailer line
                self.done = True
                return 0
            self.left = size
        if not self.chunked and self.left == 0:
            self.done = True
            return 0
        n = min(want, self.left)
        if not self.buf:
            self._fill(1)
        n = min(n, len(self.buf))
        self.buf = self.buf[n:]
        self.left -= n
        if self.chunked and self.left == 0:
            self._fill(2)
            self.buf = self.buf[2:]   # CRLF after the chunk
        return n


def handle(conn, args):
    reqline, hdrs, rest = read_head(conn)
    mode = args.mode
    if mode == "stall":
        log("DONE", reqline, "stalled after the head")
        time.sleep(3600)
        return
    if mode.startswith("post"):
        if hdrs.get("expect", "").lower() == "100-continue":
            conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
        body = BodyReader(conn, hdrs, rest)
        pace = Paced(args.rate if mode == "post-slow" else 0)
        got = 0
        while True:
            if mode == "post-stall" and got >= args.after:
                log("DONE", reqline, f"read {got} body bytes, stalling", hdrs.get("transfer-encoding", ""),
                    hdrs.get("content-length", ""))
                time.sleep(3600)
                return
            n = body.read(CHUNK)
            if n == 0:
                break
            got += n
            pace.wait(got)
        conn.sendall(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        log("DONE", reqline, f"read {got} body bytes", "te=" + hdrs.get("transfer-encoding", ""),
            "cl=" + hdrs.get("content-length", ""))
        return
    # get-slow / get-stall
    total = args.bytes - args.bytes % len(FRAME)
    conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/binary\r\n"
                 f"Content-Length: {total}\r\nConnection: close\r\n\r\n".encode())
    block = FRAME * (CHUNK // len(FRAME))
    pace = Paced(args.rate if mode == "get-slow" else 0)
    sent = 0
    while sent < total:
        if mode == "get-stall" and sent >= args.after:
            log("DONE", reqline, f"sent {sent} of {total} body bytes, stalling")
            time.sleep(3600)
            return
        n = min(len(block), total - sent)
        conn.sendall(block[:n])
        sent += n
        pace.wait(sent)
    log("DONE", reqline, f"sent {sent} body bytes")


def serve(conn, ctx, args):
    try:
        if args.mode == "tls-stall":
            log("DONE", "tcp accepted, no TLS")
            time.sleep(3600)
            return
        tconn = ctx.wrap_socket(conn, server_side=True)
        try:
            handle(tconn, args)
        finally:
            try:
                tconn.close()
            except OSError:
                pass
    except Exception as e:  # the client giving up is expected in the stall modes
        log("CLOSED", type(e).__name__, e)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["post-slow", "post-stall", "get-slow", "get-stall", "stall", "tls-stall"])
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--rate", type=float, default=0, help="bytes per second")
    p.add_argument("--bytes", type=int, default=0)
    p.add_argument("--after", type=int, default=0)
    args = p.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Small kernel buffers, so the client's upload speed follows our read rate.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 64 * 1024)
    s.bind(("127.0.0.1", args.port))
    s.listen(8)
    log("READY", s.getsockname()[1])
    while True:
        c, _ = s.accept()
        threading.Thread(target=serve, args=(c, ctx, args), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
