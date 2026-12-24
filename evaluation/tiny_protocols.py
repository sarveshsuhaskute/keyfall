"""Small protocols with answers worked out by hand.

Each one is real code using the real library. It runs under the recorder like any other app.
The expected answers were written from the reasoning in `why`, before the engine was asked.

  R = READABLE    . = NOT REACHABLE    ? = UNKNOWN

Run one by hand:  keyfall run -- python -m evaluation.tiny_protocols dh_healing
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from dataclasses import dataclass
from typing import Callable

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import keyfall


@dataclass
class Protocol:
    name: str
    run: Callable[[], None]
    disaster: str
    device: str | None
    step: int
    expect: str  # one letter per item, in the order they are sent
    healing: str
    why: str
    active: bool = False  # the attacker also sends messages. Predicted only, never proved by attack.


PROTOCOLS: dict[str, Protocol] = {}


def protocol(disaster: str, device: str | None, step: int, expect: str, healing: str, why: str, active: bool = False):
    def add(fn):
        PROTOCOLS[fn.__name__] = Protocol(fn.__name__, fn, disaster, device, step, expect, healing, why, active)
        return fn

    return add


# ---- a tiny network and a few helpers ------------------------------------------------------

_sent = 0


def wire(**fields: bytes) -> None:
    """Send one message. It is saved in the same format the relay uses."""
    global _sent
    _sent += 1
    path = os.environ.get("KEYFALL_CAPTURE")
    if path:
        raw = json.dumps({k: base64.b64encode(v).decode() for k, v in fields.items()}).encode()
        with open(path, "a") as f:
            f.write(json.dumps({"n": _sent, "t": time.time_ns(), "conn": 1, "dir": "to_server",
                                "raw": base64.b64encode(raw).decode()}) + "\n")


def step(label: str) -> None:
    keyfall.event("step", label)


def on(name: str, role: str = "phone") -> None:
    """The next lines run on this device."""
    keyfall.device(name, role)


def send(key: bytes, text: str, name: str, kind: str = "message", captured: bool = True) -> None:
    """Encrypt one item and put it on the wire."""
    step(f"send {name}")
    keyfall.item(text, kind, name)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, text.encode(), None)
    if captured:
        wire(nonce=nonce, ct=ct)


def wrap(key: bytes, inner: bytes) -> None:
    """Encrypt a key with another key and send it."""
    nonce = os.urandom(12)
    wire(nonce=nonce, ct=ChaCha20Poly1305(key).encrypt(nonce, inner, None))


def new_key() -> bytes:
    return AESGCM.generate_key(256)


def kdf(ikm: bytes, info: bytes = b"tiny", salt: bytes | None = None) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt, info).derive(ikm)


def mac(key: bytes, data: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def dh_pair(name: str) -> X25519PrivateKey:
    """A key pair whose public half is sent in the open."""
    private = X25519PrivateKey.generate()
    keyfall.store(name, private)
    wire(pub=private.public_key().public_bytes_raw())
    return private


# ---- 1 to 4: static keys and forward ratchets ------------------------------------------------


@protocol("stolen_device", "bob", 2, "RRR", "never",
          "One key encrypts everything and Bob always holds it, so past and future are both readable.")
def static_key():
    step("setup")
    on("alice"); key = new_key(); keyfall.store("key", key)
    on("bob"); keyfall.store("key", key)
    on("alice")
    for n in (1, 2, 3):
        send(key, f"static message {n}", f"m{n}")


@protocol("leaked_server", "server", 1, "RR", "never",
          "The server holds the key pair's private half, so it can compute the shared secret itself.")
def server_in_the_middle():
    step("setup")
    on("server", "server"); s = dh_pair("server private key")
    on("alice"); a = dh_pair("alice private key")
    key = kdf(a.exchange(s.public_key()))
    send(key, "the server can read this", "m1")
    send(key, "and this", "m2")


@protocol("stolen_device", "bob", 2, "..RR", "never",
          "The chain only moves forward. Bob holds chain key 3, which gives messages 3 and 4 but not 1 and 2.")
def forward_ratchet_deleted():
    step("setup")
    on("bob"); chain = new_key(); keyfall.store("chain", chain)
    for n in (1, 2, 3, 4):
        send(mac(chain, b"\x01"), f"ratchet message {n}", f"m{n}")
        chain = mac(chain, b"\x02")
        keyfall.store("chain", chain)  # the same name, so the old chain key is gone


@protocol("stolen_device", "bob", 2, "RRRR", "never",
          "The ratchet moves, but Bob keeps the first chain key. Everything can be derived from it.")
def forward_ratchet_kept():
    step("setup")
    on("bob"); chain = new_key(); keyfall.store("chain 0", chain)
    for n in (1, 2, 3, 4):
        send(mac(chain, b"\x01"), f"kept message {n}", f"m{n}")
        chain = mac(chain, b"\x02")
        keyfall.store(f"chain {n}", chain)


# ---- 5 to 7: Diffie-Hellman and healing ----------------------------------------------------------


@protocol("stolen_device", "bob", 1, "RR..", "healed",
          "After message 2 both sides make new key pairs. The thief has neither private key, so 3 and 4 are safe.")
def dh_healing():
    step("setup")
    on("bob"); key = new_key(); keyfall.store("key", key)
    send(key, "before healing 1", "m1")
    send(key, "before healing 2", "m2")
    step("fresh Diffie-Hellman")
    on("alice"); a = dh_pair("alice fresh")
    on("bob"); b = dh_pair("bob fresh")
    key = kdf(b.exchange(a.public_key()))
    keyfall.store("key", key)
    send(key, "after healing 1", "m3")
    send(key, "after healing 2", "m4")


@protocol("stolen_device", "bob", 2, "RR", "never",
          "Alice uses a new key each time, but Bob's side is one fixed key. Stealing it opens every message.")
def dh_one_side_static():
    step("setup")
    on("bob"); b = dh_pair("bob static")
    for n in (1, 2):
        step(f"alice prepares {n}")
        on("alice"); a = X25519PrivateKey.generate()
        wire(pub=a.public_key().public_bytes_raw())
        send(kdf(a.exchange(b.public_key())), f"to a static key {n}", f"m{n}")


@protocol("stolen_device", "bob", 2, "..", "immediate",
          "Both private keys were deleted before the theft, and public keys alone give nothing.")
def dh_both_deleted():
    step("setup")
    on("bob"); b = dh_pair("bob once")
    on("alice"); a = dh_pair("alice once")
    key = kdf(a.exchange(b.public_key()))
    send(key, "sealed with a dead key", "m1")
    step("both delete their keys")
    keyfall.delete("alice once")
    on("bob"); keyfall.delete("bob once")
    keyfall.store("note", "nothing useful here")
    on("alice"); send(kdf(key, b"next"), "still safe", "m2")


# ---- 8 to 10: wrapped keys -----------------------------------------------------------------------


@protocol("stolen_device", "bob", 1, "R", "no_data",
          "Bob holds the wrapping key. It opens the wrapped file key, which opens the file.")
def wrapped_key():
    step("setup")
    on("bob"); outer = new_key(); keyfall.store("wrapping key", outer)
    on("alice"); inner = new_key()
    wrap(outer, inner)
    send(inner, "file behind one wrap", "f1", "file")


@protocol("stolen_device", "bob", 1, "R", "no_data",
          "Master key opens the middle key, which opens the file key, which opens the file.")
def wrapped_twice():
    step("setup")
    on("bob"); master = new_key(); keyfall.store("master key", master)
    on("alice"); middle, inner = new_key(), new_key()
    wrap(master, middle)
    wrap(middle, inner)
    send(inner, "file behind two wraps", "f1", "file")


@protocol("stolen_device", "carol", 1, ".", "no_data",
          "Carol holds a different wrapping key. It opens nothing here.")
def wrapped_for_someone_else():
    step("setup")
    on("carol"); keyfall.store("wrapping key", new_key())
    on("bob"); outer = new_key(); keyfall.store("wrapping key", outer)
    on("alice"); inner = new_key()
    wrap(outer, inner)
    send(inner, "not for carol", "f1", "file")


# ---- 11 to 14: keys made from two inputs -------------------------------------------------------------


@protocol("stolen_device", "bob", 1, ".", "no_data",
          "The key needs both halves joined. Bob holds only one of them.")
def two_inputs_one_stolen():
    step("setup")
    on("alice"); left, right = new_key(), new_key()
    keyfall.store("right half", right)
    on("bob"); keyfall.store("left half", left)
    keyfall.link([left, right], left + right, "joined halves")
    send(kdf(left + right), "needs both halves", "m1")


@protocol("stolen_device", "bob", 1, "R", "no_data", "The key needs both halves joined, and Bob holds both.")
def two_inputs_both_stolen():
    step("setup")
    on("bob"); left, right = new_key(), new_key()
    keyfall.store("left half", left); keyfall.store("right half", right)
    keyfall.link([left, right], left + right, "joined halves")
    send(kdf(left + right), "both halves are here", "m1")


@protocol("stolen_device", "bob", 1, "R.", "immediate",
          "The new root key mixes the old root with a fresh DH secret. The stolen old root alone is not enough, "
          "and nothing was sent between the theft and the mix, so no later data is exposed at all.")
def root_key_mix():
    step("setup")
    on("bob"); root = new_key(); keyfall.store("root", root)
    send(kdf(root, b"msg"), "under the old root", "m1")
    step("root step")
    on("alice"); a = dh_pair("alice fresh")
    on("bob"); b = dh_pair("bob fresh")
    root = kdf(b.exchange(a.public_key()), b"root", salt=root)
    keyfall.store("root", root)
    send(kdf(root, b"msg"), "under the new root", "m2")


@protocol("stolen_device", "bob", 1, ".", "no_data", "One XOR share looks random. Both shares are needed.")
def xor_shares():
    step("setup")
    on("alice"); key, share = new_key(), new_key()
    other = bytes(a ^ b for a, b in zip(key, share))
    keyfall.link([key, share], other, "xor share")
    on("bob"); keyfall.store("share", other)
    on("alice"); send(key, "split into shares", "m1")


# ---- 15 to 17: deleted keys and one-way steps ---------------------------------------------------------


@protocol("stolen_device", "bob", 3, ".R", "no_data", "Key 1 was deleted before the theft. Key 2 was still there.")
def deleted_before_theft():
    step("setup")
    on("bob"); k1, k2 = new_key(), new_key()
    keyfall.store("key 1", k1); keyfall.store("key 2", k2)
    send(k1, "opened then forgotten", "m1")
    step("delete key 1")
    keyfall.delete("key 1")
    send(k2, "still open", "m2")


@protocol("stolen_device", "bob", 1, "R", "no_data", "The key is deleted, but only after the theft. That is too late.")
def deleted_after_theft():
    step("setup")
    on("bob"); key = new_key(); keyfall.store("key", key)
    send(key, "deleted too late", "m1")
    step("delete the key")
    keyfall.delete("key")


@protocol("stolen_device", "bob", 2, "R..", "immediate",
          "Bob holds only the key of file 1. A derived key does not lead back to the master key or to its sisters.")
def one_way_derivation():
    step("setup")
    on("alice"); master = new_key(); keyfall.store("master", master)
    k1, k2, k3 = (kdf(master, b) for b in (b"file 1", b"file 2", b"file 3"))
    on("bob"); keyfall.store("file key 1", k1)
    on("alice")
    for n, k in enumerate((k1, k2, k3), 1):
        send(k, f"content of file {n}", f"f{n}", "file")


# ---- 18 to 19: removed members -----------------------------------------------------------------------------


def _group(rekey: bool) -> None:
    step("setup")
    on("alice"); key = new_key(); keyfall.store("group key", key)
    on("dave"); keyfall.store("group key", key)
    on("alice"); send(key, "dave is still here", "m1")
    step("dave is removed")
    on("dave"); keyfall.delete("group key")
    on("alice")
    if rekey:
        key = new_key(); keyfall.store("group key", key)
    send(key, "dave has left", "m2")
    send(key, "talking about dave", "m3")


@protocol("removed_member", "dave", 2, "RRR", "never",
          "Dave deleted the key, but a removed member may have kept a copy. The key never changed.")
def removed_without_rekey():
    _group(rekey=False)


@protocol("removed_member", "dave", 2, "R..", "immediate",
          "The new group key never reached Dave. What he read before leaving stays readable.")
def removed_with_rekey():
    _group(rekey=True)


# ---- 20 to 23: things KeyFall cannot be sure about -------------------------------------------------------------


def _key_from_nowhere() -> bytes:
    # Built with plain Python, so the recorder cannot see how it was made.
    return bytes((i * 73 + os.getpid()) % 256 for i in range(32))


@protocol("stolen_device", "bob", 1, "?", "no_data",
          "Nobody saw where the key came from. It was not stolen, but we cannot promise the attacker lacks it.")
def unknown_origin():
    step("setup")
    on("bob"); keyfall.store("note", "no keys on this phone")
    on("alice"); send(_key_from_nowhere(), "whose key is this", "m1")


@protocol("stolen_device", "alice", 1, "R", "no_data",
          "The key's origin is unknown, but the stolen phone holds it. That is surely readable.")
def unknown_origin_but_stolen():
    step("setup")
    on("alice"); key = _key_from_nowhere(); keyfall.store("key", key)
    send(key, "unknown but stolen", "m1")


@protocol("stolen_device", "alice", 1, "?", "no_data",
          "The app says the key comes from the seed, by a step KeyFall cannot repeat. So: unknown, not safe.")
def link_cannot_be_repeated():
    step("setup")
    on("alice"); seed = new_key(); keyfall.store("seed", seed)
    key = bytes(b ^ 0x5A for b in reversed(seed))
    keyfall.link([seed], key, "custom mixing")
    send(key, "made in an unusual way", "m1")


@protocol("stolen_device", "alice", 1, "?", "no_data",
          "The key was stolen, but the ciphertext was not found in the traffic. The attacker may have it.")
def ciphertext_not_captured():
    step("setup")
    on("alice"); key = new_key(); keyfall.store("key", key)
    send(key, "sent some other way", "m1", captured=False)


# ---- 24 to 28: other cases -----------------------------------------------------------------------------------------


@protocol("leaked_server", "server", 1, "R", "no_data",
          "The key is written in the app's source code, so everyone who has the app has the key.")
def hard_coded_key():
    step("setup")
    on("server", "server"); keyfall.store("nothing", "the server holds no keys")
    on("alice"); send(b"this-key-is-in-the-source-code!!", "not really secret", "m1")


@protocol("broken_x25519", None, 1, "R.", "immediate",
          "Breaking X25519 opens message 1. Message 2 uses a random key that never went through X25519.")
def broken_curve():
    step("setup")
    on("alice"); a = dh_pair("alice")
    on("bob"); b = dh_pair("bob")
    send(kdf(a.exchange(b.public_key())), "protected by X25519 only", "m1")
    send(new_key(), "protected by a random key", "m2")


@protocol("leaked_server", "server", 1, ".", "no_data",
          "The server stores the salt and the ciphertext. Without the strong passphrase that is not enough.")
def passphrase_backup():
    step("setup")
    on("server", "server"); keyfall.store("address", "backup server")
    on("alice"); passphrase = base64.b32encode(os.urandom(15)).decode()
    keyfall.received(passphrase, source="user")
    salt = os.urandom(16)
    wire(salt=salt)
    send(Scrypt(salt, 32, 2**14, 8, 1).derive(passphrase.encode()), "backup content", "b1", "backup")


@protocol("stolen_device", "bob", 1, "R.", "immediate",
          "Two messages have the same text. Only the first one's key was stolen, so only that one counts.")
def same_text_twice():
    step("setup")
    on("bob"); k1 = new_key(); keyfall.store("key 1", k1)
    send(k1, "see you at noon", "m1")
    send(new_key(), "see you at noon", "m2")


@protocol("stolen_device", "bob", 2, "RR", "no_data",
          "Message 1 is copied into the backup. Bob holds only the backup key, but that reveals both.")
def message_inside_backup():
    step("setup")
    on("bob"); kb = new_key(); keyfall.store("backup key", kb)
    on("alice"); send(new_key(), "meet at platform nine", "m1")
    send(kb, json.dumps({"saved": ["meet at platform nine"]}), "b1", "backup")


# ---- 29 to 32: post-quantum keys, Fernet and saved state ------------------------------------------------


@protocol("broken_x25519", None, 1, ".", "no_data",
          "The key needs the X25519 secret and the ML-KEM secret. Breaking X25519 gives only the first.")
def hybrid_survives_broken_curve():
    step("setup")
    on("bob"); b, pq = dh_pair("bob x25519"), MLKEM768PrivateKey.generate()
    keyfall.store("bob ml-kem", pq); wire(pub=pq.public_key().public_bytes_raw())
    on("alice"); a = dh_pair("alice x25519")
    extra, carrier = pq.public_key().encapsulate()
    wire(carrier=carrier)
    send(kdf(a.exchange(b.public_key()) + extra), "protected twice", "m1")


@protocol("stolen_device", "bob", 1, "R", "no_data", "The stolen ML-KEM private key opens the captured carrier.")
def kem_private_key_stolen():
    step("setup")
    on("bob"); pq = MLKEM768PrivateKey.generate(); keyfall.store("bob ml-kem", pq)
    on("alice"); secret, carrier = pq.public_key().encapsulate()
    wire(carrier=carrier)
    send(kdf(secret), "only ml-kem here", "m1")


@protocol("stolen_device", "bob", 1, "R", "no_data", "Bob holds the Fernet key, and the token was captured.")
def fernet_key_stolen():
    step("setup")
    on("bob"); key = Fernet.generate_key(); keyfall.store("fernet key", base64.urlsafe_b64decode(key))
    on("alice"); step("send m1")
    keyfall.item("a fernet token", "message", "m1")
    wire(token=base64.urlsafe_b64decode(Fernet(key).encrypt(b"a fernet token")))


@protocol("stolen_device", "bob", 1, "R", "no_data",
          "Bob's app saves the key as text, one character per byte. It is still the key.")
def key_saved_as_latin1_text():
    step("setup")
    on("bob"); key = new_key(); keyfall.store("state", json.dumps({"key": key.decode("latin-1")}))
    send(key, "saved in an odd way", "m1")


@protocol("stolen_device", "bob", 1, "?", "no_data",
          "Bob saves something KeyFall cannot read into. It may hold the key, so we must not say safe.")
def saved_state_not_understood():
    step("setup")
    on("bob"); key = new_key(); keyfall.store("state", bytes(b ^ 0x33 for b in reversed(key)))
    send(key, "hidden in saved state", "m1")


# ---- 34 to 36: an active attacker. These are predictions only -------------------------------------------


def _signed_exchange(signed: bool, signing_key_on_phone: bool) -> None:
    step("setup")
    on("bob"); signer = Ed25519PrivateKey.generate()
    keyfall.store("signing key" if signing_key_on_phone else "note", signer if signing_key_on_phone else "key is elsewhere")
    step("bob publishes a fresh key")
    b = dh_pair("bob fresh")
    pub = b.public_key().public_bytes_raw()
    on("alice")
    if signed:
        signer.public_key().verify(signer.sign(pub), pub)
    a = X25519PrivateKey.generate()
    wire(pub=a.public_key().public_bytes_raw())
    send(kdf(a.exchange(b.public_key())), "for bob only", "m1")


@protocol("stolen_device", "bob", 0, "R", "never", "The fresh key would heal the chat, but the thief can sign a "
          "key of its own in Bob's name. Alice would then share the secret with the thief.", active=True)
def active_with_stolen_signing_key():
    _signed_exchange(signed=True, signing_key_on_phone=True)


@protocol("stolen_device", "bob", 0, ".", "immediate",
          "The signing key was not on the phone, so the thief cannot sign a key in Bob's name.", active=True)
def active_without_signing_key():
    _signed_exchange(signed=True, signing_key_on_phone=False)


@protocol("stolen_device", "bob", 0, "?", "unknown",
          "KeyFall saw no signature on Bob's fresh key. It may be replaceable, so we cannot promise safety.", active=True)
def active_without_any_signature():
    _signed_exchange(signed=False, signing_key_on_phone=False)


# ---- 37 to 38: hand-made key derivation and padded data ------------------------------------------------------


@protocol("stolen_device", "bob", 1, "R", "no_data",
          "The key is made with HMAC over the first output and a counter byte. Bob holds the starting key.")
def counter_based_derivation():
    step("setup")
    on("bob"); root = new_key(); keyfall.store("root", root)
    on("alice"); first = mac(root, b"\x01")
    send(mac(root, first + b"\x02"), "made with a counter", "m1")


@protocol("stolen_device", "bob", 2, "RR", "no_data",
          "The message was padded, its key is gone, but a copy of the text is in the backup that Bob can open.")
def padded_text_copied_into_backup():
    step("setup")
    on("bob"); kb = new_key(); keyfall.store("backup key", kb)
    on("alice"); step("send m1")
    text = b"meet at platform nine"
    keyfall.item(text, "message", "m1")
    padded = text + b"\x80" + bytes(31 - len(text) % 32)
    nonce = os.urandom(12)
    wire(nonce=nonce, ct=AESGCM(new_key()).encrypt(nonce, padded, None))
    send(kb, json.dumps({"saved": [text.decode()]}), "b1", "backup")


if __name__ == "__main__":
    PROTOCOLS[sys.argv[1]].run()
