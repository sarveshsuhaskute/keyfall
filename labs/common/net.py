"""Small helpers shared by the demo apps: JSON lines over localhost TCP, and process control.

Scripts control each user process through its stdin and stdout. That channel stands for the
person using the phone. Only the TCP traffic goes through the relay.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
import threading

HOST = "127.0.0.1"


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


class Client:
    """One TCP connection to the app's server."""

    def __init__(self, port: int):
        self.sock = socket.create_connection((HOST, port), timeout=30)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.file = self.sock.makefile("rb")

    def ask(self, **request) -> dict:
        self.sock.sendall(json.dumps(request).encode() + b"\n")
        line = self.file.readline()
        if not line:
            raise ConnectionError("the server closed the connection")
        reply = json.loads(line)
        if "error" in reply:
            raise RuntimeError(reply["error"])
        return reply


def serve(handle) -> None:
    """Answer requests with `handle(request) -> reply`. Prints the port, then runs until killed."""
    listener = socket.create_server((HOST, 0))
    print(json.dumps({"port": listener.getsockname()[1]}), flush=True)
    lock = threading.Lock()

    def talk(conn: socket.socket) -> None:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with conn, conn.makefile("rb") as lines:
            for line in lines:
                try:
                    with lock:
                        reply = handle(json.loads(line))
                except Exception as err:  # tell the client instead of dying
                    reply = {"error": f"{type(err).__name__}: {err}"}
                conn.sendall(json.dumps(reply).encode() + b"\n")

    # The parent closes our stdin when the scenario is over.
    threading.Thread(target=lambda: (sys.stdin.read(), os._exit(0)), daemon=True).start()
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=talk, args=(conn,), daemon=True).start()


class Process:
    """A user or server process started by a scenario script."""

    def __init__(self, module: str, *args: str):
        self.name = args[0] if args else module
        self.proc = subprocess.Popen([sys.executable, "-m", module, *args], text=True, bufsize=1,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def read(self) -> dict:
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"{self.name} stopped unexpectedly (exit code {self.proc.wait()})")
        reply = json.loads(line)
        if "error" in reply:
            raise RuntimeError(f"{self.name}: {reply['error']}")
        return reply

    def tell(self, do: str, **args) -> None:
        self.proc.stdin.write(json.dumps({"do": do, **args}) + "\n")

    def do(self, do: str, **args) -> dict:
        self.tell(do, **args)
        return self.read()

    def stop(self) -> None:
        try:
            self.proc.stdin.close()
            self.proc.wait(5)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()


def obey(actions: dict) -> None:
    """The main loop of a user process: read a command, do it, answer."""
    print(json.dumps({"ready": True}), flush=True)
    for line in sys.stdin:
        command = json.loads(line)
        try:
            reply = actions[command.pop("do")](**command) or {}
        except Exception as err:
            reply = {"error": f"{type(err).__name__}: {err}"}
        print(json.dumps(reply), flush=True)
