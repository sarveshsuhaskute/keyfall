"""One side of a Noise connection. All handshake and transport code is the library's own.

This file only moves the library's messages and tells KeyFall what each side keeps.
"""

from __future__ import annotations

import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from noise.connection import Keypair, NoiseConnection

import keyfall
from labs.common.net import Client, b64, obey, unb64


class Peer:
    def __init__(self, name: str, port: int, pattern: str):
        keyfall.device(name, role="server" if name == "gateway" else "phone")
        self.name, self.net, self.since = name, Client(port), 0
        self.protocol = f"Noise_{pattern}_25519_ChaChaPoly_SHA256".encode()
        self.pattern = pattern
        # The library's starting hash is its protocol name. That is public, but it is made
        # inside the library, where KeyFall cannot see where it comes from. So we say so.
        keyfall.received(self.protocol.ljust(32, b"\x00"), source="public")
        self.static = X25519PrivateKey.generate()
        keyfall.store("static private key", self.static)
        self.noise: NoiseConnection | None = None
        self.sessions = 0

    def announce(self) -> None:
        """Publish the long-term public key over the network."""
        self.net.ask(op="put", message={"from": self.name, "pub": b64(self.static.public_key().public_bytes_raw())})

    def learn(self) -> dict:
        return {"pub": b64(self._next("pub"))}

    def begin(self, initiator: bool, peer_pub: str | None = None) -> None:
        self.sessions += 1
        self.noise = NoiseConnection.from_name(self.protocol)
        if initiator:
            self.noise.set_as_initiator()
        else:
            self.noise.set_as_responder()
        if not (self.pattern == "N" and initiator):
            self.noise.set_keypair_from_private_bytes(Keypair.STATIC, self.static.private_bytes_raw())
        if peer_pub and self.pattern == "N":
            self.noise.set_keypair_from_public_bytes(Keypair.REMOTE_STATIC, unb64(peer_pub))
        self.noise.start_handshake()

    def write(self) -> None:
        self.net.ask(op="put", message={"from": self.name, "data": b64(bytes(self.noise.write_message()))})
        self._keep()

    def read(self) -> None:
        self.noise.read_message(self._next())
        self._keep()

    def send(self, text: str, name: str) -> None:
        data = text.encode()
        keyfall.item(data, "message", name)
        self.net.ask(op="put", message={"from": self.name, "data": b64(bytes(self.noise.encrypt(data)))})

    def receive(self) -> None:
        self.noise.decrypt(self._next())

    def close(self) -> None:
        """The session is over: the transport keys are thrown away."""
        keyfall.delete("sending key")
        keyfall.delete("receiving key")
        self.noise = None

    def _next(self, field: str = "data") -> bytes:
        new = self.net.ask(op="get", since=self.since)["messages"]
        for i, m in enumerate(new):
            if m["from"] != self.name:
                self.since += i + 1
                return unb64(m[field])
        raise RuntimeError("no message from the other side")

    def _keep(self) -> None:
        if not self.noise.handshake_finished:
            return
        state = self.noise.noise_protocol
        for name, cipher in (("sending key", state.cipher_state_encrypt), ("receiving key", state.cipher_state_decrypt)):
            if cipher is not None and isinstance(cipher.k, bytes):  # a one-way pattern has only one
                keyfall.store(name, cipher.k)


if __name__ == "__main__":
    me = Peer(sys.argv[1], int(sys.argv[2]), sys.argv[3])
    obey({"announce": me.announce, "learn": me.learn, "begin": me.begin, "write": me.write, "read": me.read, "send": me.send,
          "receive": me.receive, "close": me.close})
