#!/usr/bin/env python3
"""Railway relay client: keeps a pool of authenticated outbound
connections to RELAY_ADDR and forwards each paired one to sshd.

Protocol: send "AUTH <RELAY_TOKEN>\\n", expect "OK\\n", then raw bytes.
sshd is only dialled after the first byte from the SSH client, so idle
pooled connections never use sshd MaxStartups slots. The token comes
from the environment and is never printed."""
from __future__ import annotations

import os
import random
import socket
import sys
import threading
import time

import gwcommon as C

POOL_SIZE = 8
CONNECT_TIMEOUT = 10.0
BACKOFF_MAX = 60.0
SSHD_ADDR = ("127.0.0.1", 22)


def _keepalive(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for name, value in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
        opt = getattr(socket, name, None)
        if opt is not None:
            sock.setsockopt(socket.IPPROTO_TCP, opt, value)


def handshake(sock: socket.socket, token: str) -> None:
    """AUTH, then read exactly "OK\\n" without consuming anything after it."""
    sock.sendall(f"AUTH {token}\n".encode())
    reply = b""
    while not reply.endswith(b"\n") and len(reply) < 16:
        byte = sock.recv(1)
        if not byte:
            break
        reply += byte
    if reply != b"OK\n":
        # never echo the reply: it could contain what we sent
        raise ConnectionError("auth rejected or unexpected reply")


def _pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
        dst.shutdown(socket.SHUT_WR)  # half-close: let the other side drain
    except OSError:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def forward(relay: socket.socket, first: bytes, sshd_addr=SSHD_ADDR) -> None:
    """Own `relay` until the session ends."""
    try:
        with socket.create_connection(sshd_addr, timeout=CONNECT_TIMEOUT) as local:
            local.settimeout(None)
            local.sendall(first)
            back = threading.Thread(target=_pump, args=(local, relay), daemon=True)
            back.start()
            _pump(relay, local)
            back.join()
    except OSError as exc:
        print(f"sshd forward failed: {type(exc).__name__}", flush=True)
    finally:
        relay.close()


class Pool:
    def __init__(self, host: str, port: int, token: str, size: int = POOL_SIZE,
                 sshd_addr=SSHD_ADDR):
        self.host, self.port, self._token = host, port, token
        self.size, self.sshd_addr = size, sshd_addr
        self.ready = 0
        self.stop = threading.Event()
        self.lock = threading.Lock()

    def _change_ready(self, delta: int) -> None:
        with self.lock:
            self.ready += delta
            print(f"READY {self.ready}", flush=True)

    def _slot(self) -> None:
        """One idle pooled connection at a time; hands off once paired."""
        delay = 1.0
        while not self.stop.is_set():
            sock, first, counted, since = None, b"", False, 0.0
            try:
                sock = socket.create_connection((self.host, self.port), timeout=CONNECT_TIMEOUT)
                _keepalive(sock)
                handshake(sock, self._token)
                sock.settimeout(None)
                since = time.monotonic()
                self._change_ready(1)
                counted = True
                first = sock.recv(65536)
            except OSError as exc:
                print(f"relay connection error: {type(exc).__name__}", flush=True)
            if counted:
                self._change_ready(-1)
            if first:
                threading.Thread(target=forward, args=(sock, first, self.sshd_addr),
                                 daemon=True).start()
                delay = 1.0
                continue  # refill the pool immediately
            if sock is not None:
                sock.close()
            if counted and time.monotonic() - since > 30:
                delay = 1.0
            self.stop.wait(delay * random.uniform(0.8, 1.2))
            delay = min(BACKOFF_MAX, delay * 2)

    def start(self) -> None:
        for _ in range(self.size):
            threading.Thread(target=self._slot, daemon=True).start()


def main() -> int:
    cfg = C.relay_config()
    if not cfg["configured"]:
        print("relay not configured: " + "; ".join(cfg["errors"]), flush=True)
        return 2
    pool = Pool(cfg["host"], cfg["port"], C.relay_token())
    pool.start()
    parent = os.getppid()
    while os.getppid() == parent:  # exit if the gateway dies
        time.sleep(5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
