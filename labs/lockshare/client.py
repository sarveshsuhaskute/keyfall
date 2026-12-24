"""One LockShare user.

Weak design:  folder key --HKDF(+ salt from the file)--> file key --ChaCha20-Poly1305--> file
              The folder key reaches each person through their long-term X25519 key.
Fixed design: every file has its own random key, sent to one-time download keys.

A file travels as one binary block: salt (16) + nonce (12) + ciphertext.
"""

from __future__ import annotations

import json
import os
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import keyfall
from labs.common.net import Client, b64, obey, unb64


def derive(secret: bytes, info: bytes, salt: bytes | None = None) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt, info).derive(secret)


def pub_bytes(key) -> str:
    return b64(key.public_key().public_bytes_raw())


class Person:
    def __init__(self, name: str, port: int, options: dict):
        keyfall.device(name)
        self.name, self.options = name, options
        self.net = Client(port)
        self.identity = X25519PrivateKey.generate()
        self.signer = Ed25519PrivateKey.generate()
        self.download = X25519PrivateKey.generate()
        self.downloads = 1
        keyfall.store("identity key", self.identity)
        keyfall.store("signing key", self.signer)
        keyfall.store("download key 1", self.download)
        self.folder_key: bytes | None = None
        self.folder_version = 0
        self.old_folder_keys: list[bytes] = []
        self.file_keys: dict[str, bytes] = {}  # one-time mode: kept until the recovery package is made
        self.seen = 0
        self.packages = 0
        self.server_pub = unb64(self.net.ask(
            op="hello", user=name, identity=self.signed(self.identity), verify=pub_bytes(self.signer),
            download=self.signed(self.download))["recovery"])

    def signed(self, private: X25519PrivateKey) -> dict:
        """A public key with its owner's signature, so nobody can swap it on the way."""
        pub = pub_bytes(private)
        return {"pub": pub, "sig": b64(self.signer.sign(pub.encode()))}

    def checked(self, person: dict, which: str) -> bytes:
        """Read a public key from the directory and check its signature."""
        key = person[which]
        Ed25519PublicKey.from_public_bytes(unb64(person["verify"])).verify(unb64(key["sig"]), key["pub"].encode())
        return unb64(key["pub"])

    @property
    def one_time(self) -> bool:
        return self.options["file_keys"] == "one_time"

    # ---- sending keys to people -------------------------------------------------------

    def lock_key(self, key: bytes, to_pub: bytes, purpose: str) -> dict:
        """Encrypt a key so that only the owner of `to_pub` can open it."""
        once = X25519PrivateKey.generate()
        kek = derive(once.exchange(X25519PublicKey.from_public_bytes(to_pub)), b"lockshare/box")
        nonce = os.urandom(12)
        box = nonce + AESGCM(kek).encrypt(nonce, key, purpose.encode())
        out = {"from": self.name, "purpose": purpose, "epk": pub_bytes(once), "box": b64(box)}
        return out | {"sig": b64(self.signer.sign(json.dumps(out, sort_keys=True).encode()))}

    def open_box(self, box: dict, private: X25519PrivateKey) -> bytes:
        sender = self.net.ask(op="people")["people"][box["from"]]
        body = json.dumps({k: v for k, v in box.items() if k != "sig"}, sort_keys=True).encode()
        Ed25519PublicKey.from_public_bytes(unb64(sender["verify"])).verify(unb64(box["sig"]), body)
        raw = unb64(box["box"])
        kek = derive(private.exchange(X25519PublicKey.from_public_bytes(unb64(box["epk"]))), b"lockshare/box")
        return AESGCM(kek).decrypt(raw[:12], raw[12:], box["purpose"].encode())

    # ---- the folder key (weak design) ----------------------------------------------------

    def share_folder(self, people: list[str], reason: str) -> None:
        if self.one_time:
            return  # there is no folder key to share
        if self.folder_key:
            self.old_folder_keys.append(self.folder_key)
        self.use_folder_key(AESGCM.generate_key(256))
        directory = self.net.ask(op="people")["people"]
        for p in people:
            if p != self.name:
                self.net.ask(op="give_key", to=p, box=self.lock_key(
                    self.folder_key, self.checked(directory[p], "identity"), "folder"))
        keyfall.event("key_change", f"New folder key ({reason})")

    def use_folder_key(self, key: bytes) -> None:
        self.folder_key = key
        self.folder_version += 1
        keyfall.store(f"folder key {self.folder_version}", key)

    # ---- files ----------------------------------------------------------------------------

    def upload(self, title: str, text: str, people: list[str]) -> None:
        content = text.encode()
        keyfall.item(content, "file", title)
        salt, nonce = os.urandom(16), os.urandom(12)
        if self.one_time:
            key = ChaCha20Poly1305.generate_key()
            directory = self.net.ask(op="people")["people"]
            for p in people:
                if p != self.name:
                    self.net.ask(op="give_key", to=p, box=self.lock_key(
                        key, self.checked(directory[p], "download"), "file:" + title))
            self.keep_for_recovery(title, key)
        else:
            key = derive(self.folder_key, b"lockshare/file", salt)
        blob = salt + nonce + ChaCha20Poly1305(key).encrypt(nonce, content, title.encode())
        self.net.ask(op="upload", file={"title": title, "from": self.name, "blob": b64(blob),
                                        "sig": b64(self.signer.sign(blob))})
        self.seen += 1

    def keep_for_recovery(self, title: str, key: bytes) -> None:
        """Only the owner makes recovery packages, so only the owner keeps file keys for a while."""
        if self.name == "olga":
            self.file_keys[title] = key
            keyfall.store(f"key of {title}", key)

    def fetch(self) -> dict:
        """Pick up new keys, then download and open new files. Files are shown, not kept."""
        fresh: dict[str, bytes] = {}
        used_download_key = False
        for box in self.net.ask(op="my_keys", user=self.name)["boxes"]:
            if box["purpose"] == "folder":
                self.use_folder_key(self.open_box(box, self.identity))
            else:
                fresh[box["purpose"][5:]] = self.open_box(box, self.download)
                used_download_key = True
        directory = self.net.ask(op="people")["people"]
        opened = 0
        for f in self.net.ask(op="download", since=self.seen)["files"]:
            self.seen += 1
            blob = unb64(f["blob"])
            Ed25519PublicKey.from_public_bytes(unb64(directory[f["from"]]["verify"])).verify(unb64(f["sig"]), blob)
            key = fresh.get(f["title"]) if self.one_time else derive(self.folder_key, b"lockshare/file", blob[:16])
            if key is None:
                continue
            ChaCha20Poly1305(key).decrypt(blob[16:28], blob[28:], f["title"].encode())
            opened += 1
            if self.one_time:
                self.keep_for_recovery(f["title"], key)
        if used_download_key:
            self.renew_download_key()
        return {"opened": opened}

    def renew_download_key(self) -> None:
        keyfall.delete(f"download key {self.downloads}")
        self.download = X25519PrivateKey.generate()
        self.downloads += 1
        keyfall.store(f"download key {self.downloads}", self.download)
        self.net.ask(op="download_key", user=self.name, download=self.signed(self.download))

    # ---- recovery ----------------------------------------------------------------------------

    def recovery(self, code: str) -> None:
        """Save the keys in a package the user can open again after losing the phone."""
        self.packages += 1
        keys = self.file_keys if self.one_time else {
            f"folder {i + 1}": k for i, k in enumerate([*self.old_folder_keys, self.folder_key])}
        content = json.dumps({"owner": self.name, "keys": {n: b64(k) for n, k in keys.items()}}).encode()
        keyfall.item(content, "backup", f"Recovery package {self.packages}")
        once = X25519PrivateKey.generate()
        shared = once.exchange(X25519PublicKey.from_public_bytes(self.server_pub))
        if self.options["recovery"] == "split":
            # Two inputs: the server's part alone is not enough. The library cannot see
            # that these bytes are joined, so we say it.
            keyfall.received(code, source="user")
            material = shared + code.encode()
            keyfall.link([shared, code], material, "server secret joined with the recovery code")
        else:
            material = shared
        nonce = os.urandom(12)
        ct = ChaCha20Poly1305(derive(material, b"lockshare/recovery")).encrypt(nonce, content, None)
        self.net.ask(op="recovery", user=self.name, package={"epk": pub_bytes(once), "nonce": b64(nonce), "ct": b64(ct)})
        for title in self.file_keys:
            keyfall.delete(f"key of {title}")
        self.file_keys = {}


if __name__ == "__main__":
    me = Person(sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3]))
    obey({"share_folder": me.share_folder, "upload": me.upload, "fetch": me.fetch, "recovery": me.recovery})
