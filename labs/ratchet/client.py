"""One chat user built on the third-party DoubleRatchet package.

All ratchet, key derivation, AES-CBC and HMAC code belongs to that package. This file only
chooses its settings, moves messages, and reports the package's saved state to KeyFall.
"""

from __future__ import annotations

import asyncio
import json
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from doubleratchet import DoubleRatchet, EncryptedMessage, Header
from doubleratchet.recommended import HashFunction, aead_aes_hmac, diffie_hellman_ratchet_curve25519, kdf_hkdf, \
    kdf_separate_hmacs

import keyfall
from labs.common.net import Client, b64, obey, unb64


class Ratchet(DoubleRatchet):
    @staticmethod
    def _build_associated_data(associated_data: bytes, header: Header) -> bytes:
        return associated_data + header.ratchet_pub + header.previous_sending_chain_length.to_bytes(8, "big") \
            + header.sending_chain_length.to_bytes(8, "big")


class RootKdf(kdf_hkdf.KDF):
    @staticmethod
    def _get_hash_function() -> HashFunction:
        return HashFunction.SHA_256

    @staticmethod
    def _get_info() -> bytes:
        return b"two friends root chain"


class ChainKdf(kdf_separate_hmacs.KDF):
    @staticmethod
    def _get_hash_function() -> HashFunction:
        return HashFunction.SHA_256


class Aead(aead_aes_hmac.AEAD):
    @staticmethod
    def _get_hash_function() -> HashFunction:
        return HashFunction.SHA_256

    @staticmethod
    def _get_info() -> bytes:
        return b"two friends message"


SETTINGS = {
    "diffie_hellman_ratchet_class": diffie_hellman_ratchet_curve25519.DiffieHellmanRatchet,
    "root_chain_kdf": RootKdf, "message_chain_kdf": ChainKdf, "message_chain_constant": b"\x01\x02",
    "dos_protection_threshold": 100, "max_num_skipped_message_keys": 100, "aead": Aead,
}


class Friend:
    def __init__(self, name: str, port: int):
        keyfall.device(name)
        self.name, self.net, self.since = name, Client(port), 0
        self.ratchet: DoubleRatchet | None = None
        self.first = X25519PrivateKey.generate()
        keyfall.store("first private key", self.first)

    def hello(self) -> dict:
        """Publish the first public key."""
        self.put({"from": self.name, "pub": b64(self.first.public_key().public_bytes_raw())})
        return {}

    def put(self, message: dict) -> None:
        self.net.ask(op="put", message=message)

    def fetch(self) -> list[dict]:
        new = self.net.ask(op="get", since=self.since)["messages"]
        self.since += len(new)
        return [m for m in new if m["from"] != self.name]

    def secret_with(self, pub: str) -> bytes:
        """The starting secret. The package expects the app to agree on one."""
        shared = self.first.exchange(X25519PublicKey.from_public_bytes(unb64(pub)))
        return HKDF(hashes.SHA256(), 32, None, b"two friends start").derive(shared)

    def save(self) -> None:
        """The package offers its whole state as JSON. That is what a phone would keep."""
        keyfall.store("ratchet state", json.dumps(self.ratchet.json))
        if self.first:
            keyfall.delete("first private key")
            self.first = None

    def say(self, text: str, name: str) -> None:
        data = text.encode()
        keyfall.item(data, "message", name)
        if self.ratchet is None:
            peer = next(m for m in self.fetch() if "pub" in m)["pub"]
            self.ratchet, sealed = asyncio.run(Ratchet.encrypt_initial_message(
                **SETTINGS, shared_secret=self.secret_with(peer), recipient_ratchet_pub=unb64(peer), message=data,
                associated_data=b"alice and bob"))
        else:
            sealed = asyncio.run(self.ratchet.encrypt_message(data, b"alice and bob"))
        self.save()
        h = sealed.header
        self.put({"from": self.name, "ratchet_pub": b64(h.ratchet_pub), "before": h.previous_sending_chain_length,
                  "count": h.sending_chain_length, "ct": b64(sealed.ciphertext)})

    def read(self) -> dict:
        count = 0
        for m in self.fetch():
            if "pub" in m:
                self.peer = m["pub"]
                continue
            sealed = EncryptedMessage(Header(unb64(m["ratchet_pub"]), m["before"], m["count"]), unb64(m["ct"]))
            if self.ratchet is None:
                own = self.first.private_bytes_raw()
                self.ratchet, _ = asyncio.run(Ratchet.decrypt_initial_message(
                    **SETTINGS, shared_secret=self.secret_with(self.peer), own_ratchet_priv=own, message=sealed,
                    associated_data=b"alice and bob"))
            else:
                asyncio.run(self.ratchet.decrypt_message(sealed, b"alice and bob"))
            self.save()
            count += 1
        return {"read": count}


if __name__ == "__main__":
    me = Friend(sys.argv[1], int(sys.argv[2]))
    obey({"hello": me.hello, "say": me.say, "read": me.read})
