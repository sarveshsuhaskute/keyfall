"""One LockChat user, running as its own process.

How the group stays encrypted:
  * A random group key is made by one member and sent to each other member. Each copy is
    encrypted to a one-time X25519 key of that member.
  * Message keys come from the group key. In the weak setup it is one fixed key. With the
    "forward" setting there is a chain: each message has its own key, and the chain key is
    replaced by a one-way step.
  * Every message, and every one-time public key, is signed with the owner's Ed25519 key.
  * With the "hybrid" setting each key exchange also uses ML-KEM-768. Both secrets go into one
    HKDF, so breaking only X25519 is not enough.

The `keyfall.` lines only report what this phone keeps. They do not change what it does.
"""

from __future__ import annotations

import json
import os
import sys

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import keyfall
from labs.common.net import Client, b64, obey, unb64

PREKEYS = 4
BLOCK = 256  # with padding on, every message is filled up to a multiple of this


def pad(data: bytes) -> bytes:
    """A 0x80 byte and then zeros, so the padding can be removed again (ISO/IEC 7816-4)."""
    data += b"\x80"
    return data + bytes(-len(data) % BLOCK)


def unpad(data: bytes) -> bytes:
    return data.rstrip(b"\x00")[:-1]


def hkdf(secret: bytes, info: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, None, info).derive(secret)


def hmac_step(key: bytes, label: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(label)
    return h.finalize()


def seal_to(keys: dict, info: bytes) -> tuple[bytes, dict]:
    """Make a secret that only the owner of `keys` can also make. Returns it and what to send."""
    ephemeral = X25519PrivateKey.generate()
    secret = ephemeral.exchange(X25519PublicKey.from_public_bytes(unb64(keys["pub"])))
    send = {"epk": b64(ephemeral.public_key().public_bytes_raw())}
    if "pq" in keys:
        extra, carrier = MLKEM768PublicKey.from_public_bytes(unb64(keys["pq"])).encapsulate()
        send["kem"] = b64(carrier)
        secret = join(secret, extra)
    return hkdf(secret, info), send


def join(first: bytes, second: bytes) -> bytes:
    keyfall.link([first, second], first + second, "X25519 secret joined with the ML-KEM secret")
    return first + second


def header_bytes(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True).encode()


class User:
    def __init__(self, name: str, port: int, options: dict):
        keyfall.device(name)
        self.name, self.options = name, options
        self.net = Client(port)
        self.sign = Ed25519PrivateKey.generate()
        keyfall.store("signing key", self.sign)
        self.prekeys: dict[str, tuple[X25519PrivateKey, MLKEM768PrivateKey | None]] = {}
        self.prekey_count = 0
        self.position = 0
        self.members: list[str] = []
        self.epoch, self.index = 0, 0
        self.key: bytes | None = None  # the group key (static) or the current chain key
        self.pinned: list[str] = []
        self.last_text = ""
        self.backups = 0
        self.directory: dict[str, str] = {}
        self.net.ask(op="register", user=name, sign_pub=b64(self.sign.public_key().public_bytes_raw()),
                     prekeys=[self.new_prekey() for _ in range(PREKEYS)])

    # ---- one-time keys -----------------------------------------------------------

    @property
    def deletes(self) -> bool:
        """Only the "forward" setting deletes keys after use."""
        return self.options["ratchet"] == "forward"

    def new_prekey(self) -> dict:
        self.prekey_count += 1
        kid = f"{self.name}-{self.prekey_count}"
        private, pq = X25519PrivateKey.generate(), None
        record = {"user": self.name, "id": kid, "pub": b64(private.public_key().public_bytes_raw())}
        keyfall.store(f"one-time private key {kid}", private)
        if self.options["hybrid"]:
            pq = MLKEM768PrivateKey.generate()
            record["pq"] = b64(pq.public_key().public_bytes_raw())
            keyfall.store(f"one-time post-quantum key {kid}", pq)
        self.prekeys[kid] = (private, pq)
        return record | {"sig": b64(self.sign.sign(header_bytes(record)))}

    def drop_prekey(self, kid: str) -> None:
        if self.deletes:
            del self.prekeys[kid]
            keyfall.delete(f"one-time private key {kid}")
            if self.options["hybrid"]:
                keyfall.delete(f"one-time post-quantum key {kid}")

    def publish(self) -> None:
        """Fresh Diffie-Hellman: replace this user's one-time keys with a brand new one."""
        old = list(self.prekeys)
        self.net.ask(op="publish", user=self.name, prekeys=[self.new_prekey()])
        for kid in old:
            self.drop_prekey(kid)

    # ---- the group key --------------------------------------------------------------

    def set_key(self, epoch: int, index: int, key: bytes, what: str) -> None:
        """Start using a new group key (what="group") or join a running chain (what="chain")."""
        self.forget_chain()
        self.epoch, self.index = epoch, index
        if self.options["ratchet"] == "static":
            self.key = key
            keyfall.store(f"group key, epoch {epoch}", key)
            return
        if what == "group":
            if not self.deletes:
                keyfall.store(f"group key, epoch {epoch}", key)
            key = hkdf(key, b"lockchat/first-chain-key")
        self.key = key
        keyfall.store(f"chain key {epoch}.{index}", key)

    def forget_chain(self) -> None:
        if self.deletes and self.key:
            keyfall.delete(f"chain key {self.epoch}.{self.index}")
        self.key = None

    def next_message_key(self) -> bytes:
        label = f"{self.epoch}.{self.index}"
        if self.options["ratchet"] == "static":
            self.index += 1
            key = hkdf(self.key, b"lockchat/message-key")
            keyfall.store(f"message key, epoch {self.epoch}", key)
            return key
        key = hmac_step(self.key, b"\x01")
        following = hmac_step(self.key, b"\x02")  # one-way: the old key cannot be worked out from it
        if not self.deletes:
            keyfall.store(f"message key {label}", key)
        self.index += 1
        keyfall.store(f"chain key {self.epoch}.{self.index}", following)
        if self.deletes:
            keyfall.delete(f"chain key {label}")
        self.key = following
        return key

    def send_key(self, to: str, prekey: dict, payload: dict) -> None:
        """Encrypt a group key to one member's one-time public key."""
        record = {k: v for k, v in prekey.items() if k != "sig"}
        if record["user"] != to:
            raise ValueError("the server handed out someone else's key")
        self.check(to, unb64(prekey["sig"]), header_bytes(record))
        wrap_key, send = seal_to(record, b"lockchat/key-delivery")
        nonce = os.urandom(12)
        header = {"type": "key", "from": self.name, "to": to, "prekey": prekey["id"], "epoch": payload["epoch"], **send}
        ct = ChaCha20Poly1305(wrap_key).encrypt(
            nonce, json.dumps(payload).encode(), header_bytes(header))
        self.post(header, nonce, ct, to=to)

    def new_group_key(self, members: list[str], reason: str) -> None:
        """Make a new random group key and give it to `members`."""
        self.members = list(members)
        key = AESGCM.generate_key(256)
        others = [m for m in members if m != self.name]
        prekeys = self.net.ask(op="take_prekeys", users=others)["prekeys"]
        for m in others:
            self.send_key(m, prekeys[m], {"epoch": self.epoch + 1, "index": 0, "what": "group", "key": b64(key),
                                          "members": self.members})
        self.set_key(self.epoch + 1, 0, key, "group")
        keyfall.event("key_change", f"New group key ({reason})")

    def add(self, who: str) -> None:
        """Give a new member the current key. With a chain, it cannot read older messages."""
        self.members.append(who)
        prekeys = self.net.ask(op="take_prekeys", users=[who])["prekeys"]
        what = "group" if self.options["ratchet"] == "static" else "chain"
        self.send_key(who, prekeys[who], {"epoch": self.epoch, "index": self.index, "what": what,
                                          "key": b64(self.key), "members": self.members})

    def remove(self, who: str) -> None:
        self.members.remove(who)
        header = {"type": "removed", "from": self.name, "who": who, "epoch": self.epoch}
        self.post(header, b"", b"")
        if self.options["rekey_on_remove"]:
            self.new_group_key(self.members, f"{who} was removed")

    # ---- messages ----------------------------------------------------------------------

    def post(self, header: dict, nonce: bytes, ct: bytes, to: str | None = None) -> None:
        signature = self.sign.sign(header_bytes(header) + nonce + ct)
        message = {"header": header, "nonce": b64(nonce), "ct": b64(ct), "sig": b64(signature)}
        if to:
            message["to"] = to
        self.net.ask(op="post", message=message)

    def say(self, text: str, name: str) -> None:
        keyfall.item(text, "message", name)
        header = {"type": "text", "from": self.name, "epoch": self.epoch, "index": self.index}
        nonce = os.urandom(12)
        data = pad(text.encode()) if self.options["pad"] else text.encode()
        ct = AESGCM(self.next_message_key()).encrypt(nonce, data, header_bytes(header))
        self.post(header, nonce, ct)
        self.last_text = text
        self.position += 1  # our own message needs no fetching

    def sync(self) -> dict:
        reply = self.net.ask(op="fetch", user=self.name, since=self.position)
        self.position = reply["position"]
        read = 0
        for m in reply["messages"]:
            header = m["header"]
            if header["from"] == self.name:
                continue
            self.verify(m)
            nonce, ct = unb64(m["nonce"]), unb64(m["ct"])
            if header["type"] == "key":
                self.accept_key(header, nonce, ct)
            elif header["type"] == "removed" and header["who"] in self.members:
                self.members.remove(header["who"])
            elif header["type"] == "text" and self.key and header["epoch"] == self.epoch:
                # Shown on screen and not kept: LockChat has disappearing messages.
                data = AESGCM(self.next_message_key()).decrypt(nonce, ct, header_bytes(header))
                self.last_text = (unpad(data) if self.options["pad"] else data).decode()
                read += 1
        return {"read": read}

    def verify(self, m: dict) -> None:
        self.check(m["header"]["from"], unb64(m["sig"]),
                   header_bytes(m["header"]) + unb64(m["nonce"]) + unb64(m["ct"]))

    def check(self, who: str, signature: bytes, data: bytes) -> None:
        """Check a signature. Users are assumed to have compared signing keys in person."""
        if who not in self.directory:
            self.directory = self.net.ask(op="directory")["users"]
        Ed25519PublicKey.from_public_bytes(unb64(self.directory[who])).verify(signature, data)

    def accept_key(self, header: dict, nonce: bytes, ct: bytes) -> None:
        private, pq = self.prekeys[header["prekey"]]
        shared = private.exchange(X25519PublicKey.from_public_bytes(unb64(header["epk"])))
        if pq:
            shared = join(shared, pq.decapsulate(unb64(header["kem"])))
        payload = json.loads(ChaCha20Poly1305(hkdf(shared, b"lockchat/key-delivery")).decrypt(
            nonce, ct, header_bytes(header)))
        self.drop_prekey(header["prekey"])
        self.members = payload["members"]
        self.set_key(payload["epoch"], payload["index"], unb64(payload["key"]), payload["what"])

    # ---- backups -------------------------------------------------------------------------

    def pin(self) -> None:
        """Keep the last message on the phone until the next backup."""
        self.pinned.append(self.last_text)
        keyfall.store(f"pinned message {len(self.pinned)}", self.last_text)

    def backup(self, passphrase: str) -> None:
        self.backups += 1
        content = json.dumps({"owner": self.name, "backup": self.backups, "contacts": self.members,
                              "pinned": self.pinned}).encode()
        keyfall.item(content, "backup", f"{self.name}'s backup {self.backups}")
        nonce = os.urandom(12)
        blob = {"nonce": b64(nonce)}
        if self.options["backup"] == "passphrase":
            keyfall.received(passphrase, source="user")
            salt = os.urandom(16)
            key = Scrypt(salt, 32, 2**15, 8, 1).derive(passphrase.encode())
            blob["salt"] = b64(salt)
        else:
            # Weak: a random key, encrypted to a long-term key that the server holds.
            key = ChaCha20Poly1305.generate_key()
            wrap_key, send = seal_to(self.net.ask(op="recovery_key"), b"lockchat/backup-recovery")
            wrap_nonce = os.urandom(12)
            blob |= {**send, "wrap_nonce": b64(wrap_nonce),
                     "wrapped_key": b64(ChaCha20Poly1305(wrap_key).encrypt(wrap_nonce, key, None))}
        blob["ct"] = b64(ChaCha20Poly1305(key).encrypt(nonce, content, None))
        self.net.ask(op="backup", user=self.name, blob=blob)
        for i in range(len(self.pinned)):
            keyfall.delete(f"pinned message {i + 1}")
        self.pinned = []


if __name__ == "__main__":
    user = User(sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3]))
    obey({"publish": user.publish, "new_group_key": user.new_group_key, "add": user.add, "remove": user.remove,
          "say": user.say, "sync": user.sync, "pin": user.pin, "backup": user.backup})
