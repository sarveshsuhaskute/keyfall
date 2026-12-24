"""The attacker. Runs alone, in its own process, and really decrypts things.

It gets one folder with:
  traffic.jsonl  every message the eavesdropper captured
  stolen.json    the secrets the stolen device held
  plan.json      public recipes: which step uses which inputs. It holds no secret values.
  oracle.json    only when X25519 is "broken": private keys for the public keys in the traffic

This file imports only the standard library and `cryptography`. It must never import KeyFall.
Before it reads anything it locks itself in: no other files, no network, no new processes.
The operating system sandbox (macOS) adds a second lock around it.
"""

import base64
import hashlib
import json
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

BLOCKED = ("socket.", "subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.fork", "ctypes.")
HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
SILENT = ("AES-CBC", "AES-CTR")  # these do not tell whether the key was right

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:
    mlkem = None


def lock_down(folder: str) -> None:
    """Refuse every file outside `folder`, every network call and every new process."""
    libs = tuple(os.path.realpath(p) + os.sep for p in {sys.prefix, sys.base_prefix, sys.exec_prefix})

    def guard(event: str, args: tuple) -> None:
        if event.startswith(BLOCKED):
            raise PermissionError(f"attacker sandbox: {event} is not allowed")
        if event in ("open", "os.listdir", "os.scandir") and args and isinstance(args[0], (str, bytes)):
            path = os.path.realpath(os.fsdecode(args[0]))
            inside = path == folder or path.startswith(folder + os.sep)
            # Python may still need to load its own library files.
            library = (path + os.sep).startswith(libs) and (
                event != "open" or path.endswith((".py", ".pyc", ".so", ".dylib")))
            if not inside and not library:
                raise PermissionError(f"attacker sandbox: {path} is not allowed")

    sys.addaudithook(guard)  # audit hooks can never be removed again


def decode(data: bytes, enc: str) -> bytes:
    if enc in ("raw", "utf8"):
        return data
    if enc == "hex":
        return bytes.fromhex(data.decode())
    if enc in ("json", "jsonutf8"):
        return json.loads(b'"' + data + b'"').encode("latin-1")
    data += b"=" * (-len(data) % 4)
    return base64.b64decode(data) if enc == "b64" else base64.urlsafe_b64decode(data)


def captured(traffic: dict, where: dict) -> bytes:
    """Pick one value out of one captured message."""
    raw = base64.b64decode(traffic[where["msg"]])
    if where["path"] is not None:
        value = json.loads(raw)
        for key in where["path"]:
            value = value[key]
        raw = decode(value.encode(), where["enc"])
    part = raw[where["off"]: where["off"] + where["len"]]
    return decode(part, where["inner"]) if where["inner"] else part


def run_step(step: dict, have: dict) -> bytes:
    """Do one real cryptographic step."""
    rule, p = step["rule"], step["params"]

    def val(ref):  # a public parameter written in the plan, or something already obtained
        return None if ref is None else bytes.fromhex(ref["hex"]) if "hex" in ref else have[ref["node"]]

    if rule == "dh":
        return X25519PrivateKey.from_private_bytes(val(p["priv"])).exchange(
            X25519PublicKey.from_public_bytes(val(p["pub"])))
    if rule == "decapsulate":
        kind = mlkem.MLKEM768PrivateKey if p["size"] == 1088 else mlkem.MLKEM1024PrivateKey
        return kind.from_seed_bytes(val(p["priv"])).decapsulate(val(p["ct"]))
    if rule == "hkdf":
        return HKDF(HASHES[p["hash"]](), p["length"], val(p.get("salt")), val(p.get("info"))).derive(val(p["ikm"]))
    if rule == "hkdf_expand":
        return HKDFExpand(HASHES[p["hash"]](), p["length"], val(p.get("info"))).derive(val(p["ikm"]))
    if rule in ("hmac", "hkdf_extract"):  # HKDF-Extract is HMAC(salt, input)
        h = HASHES[p["hash"]]()
        key = val(p["key"]) if rule == "hmac" else (val(p.get("salt")) or bytes(h.digest_size))
        mac = hmac.HMAC(key, h)
        for part in p.get("ins", []) if rule == "hmac" else [p["ikm"]]:
            mac.update(val(part))
        return mac.finalize()
    if rule == "hash":
        digest = hashes.Hash(HASHES[p["hash"]]())
        for part in p.get("ins", []):
            digest.update(val(part))
        return digest.finalize()
    if rule == "scrypt":
        return Scrypt(val(p["salt"]), p["length"], p["n"], p["r"], p["p"]).derive(val(p["ikm"]))
    if rule == "decrypt":
        return decrypt(p["alg"], val(p["key"]), val(p["nonce"]), have[p["ct"]], val(p["aad"]), p["pad"])
    if rule == "extract":
        whole = have[step["in"][0]]
        return decode(whole[p["off"]: p["off"] + p["len"]], p["enc"])
    if rule == "concat":
        return b"".join(val(x) for x in p["ins"])
    if rule == "xor":
        parts = [val(x) for x in p["ins"]]
        return bytes(b ^ c for b, c in zip(parts[0], parts[1])) if len(parts) == 2 else xor_all(parts)
    if rule == "public_key" and p["alg"] == "X25519":
        return X25519PrivateKey.from_private_bytes(have[step["in"][0]]).public_key().public_bytes_raw()
    if rule == "load_key":
        parts = [val(x) for x in p["ins"]]
        load = {"pem": serialization.load_pem_private_key, "der": serialization.load_der_private_key,
                "ssh": serialization.load_ssh_private_key}[p["form"]]
        return load(parts[0], parts[1] if len(parts) > 1 else None).private_bytes_raw()
    if rule in ("same_bytes", "read"):
        return have[step["in"][0]]
    raise LookupError(rule)


def xor_all(parts: list) -> bytes:
    out = bytearray(len(parts[0]))
    for part in parts:
        for i, b in enumerate(part):
            out[i] ^= b
    return bytes(out)


def decrypt(alg: str, key: bytes, nonce: bytes, ct: bytes, aad, pad: bool = False) -> bytes:
    if alg == "Fernet":
        return Fernet(base64.urlsafe_b64encode(key)).decrypt(base64.urlsafe_b64encode(ct))
    if alg in SILENT:
        d = Cipher(algorithms.AES(key), modes.CBC(nonce) if alg == "AES-CBC" else modes.CTR(nonce)).decryptor()
        plain = d.update(ct) + d.finalize()
        if pad:  # wrong padding shows a wrong key most of the time, but not always
            u = padding.PKCS7(128).unpadder()
            plain = u.update(plain) + u.finalize()
        return plain
    cipher = AESGCM(key) if alg == "AESGCM" else ChaCha20Poly1305(key)
    return cipher.decrypt(nonce, ct, aad)


def attack(folder: str) -> dict:
    def load(name: str, default=None):
        path = os.path.join(folder, name)
        if default is not None and not os.path.exists(path):
            return default
        with open(path) as f:
            return json.load(f)

    with open(os.path.join(folder, "traffic.jsonl")) as f:
        traffic = {m["n"]: m["raw"] for m in map(json.loads, f)}
    plan, stolen, oracle = load("plan.json"), load("stolen.json"), load("oracle.json", {})

    have = {s["node"]: bytes.fromhex(s["hex"]) for s in stolen}
    have.update({c["node"]: bytes.fromhex(c["hex"]) for c in plan["constants"]})
    for w in plan["traffic"]:
        have.setdefault(w["node"], captured(traffic, w))

    steps, failures = list(plan["steps"]), []
    tried: set = set()
    tries = {"count": 0, "opened": 0}
    guesses: dict = {}

    def saturate() -> None:
        """Repeat every recipe whose inputs we hold, until nothing new appears."""
        nonlocal steps
        moved = True
        while moved:
            moved, left = False, []
            for s in steps:
                if s["out"] in have:
                    continue
                if any(i not in have for i in s["in"]):
                    left.append(s)
                    continue
                moved = True
                try:
                    if s["rule"] == "break_x25519":
                        # We cannot really break X25519. The lab hands over the answer instead.
                        pub = have[s["in"][0]].hex()
                        if pub in oracle:
                            have[s["out"]] = bytes.fromhex(oracle[pub])
                        continue
                    have[s["out"]] = run_step(s, have)
                except (InvalidTag, InvalidToken, ValueError, LookupError, TypeError) as err:
                    failures.append({"rule": s["rule"], "out": s["out"], "error": type(err).__name__})
            steps = left

    def brute() -> bool:
        """Ignore the plan: try every key-sized value we own on every closed ciphertext."""
        found = False
        keys = {v for v in have.values() if len(v) in (16, 24, 32)}
        for c in plan["ciphertexts"]:
            if c["node"] in have or c["ct"] not in have:
                continue
            nonce = bytes.fromhex(c["nonce"]["hex"]) if "hex" in c["nonce"] else have.get(c["nonce"]["node"])
            aad = None if c["aad"] is None else bytes.fromhex(c["aad"]["hex"]) if "hex" in c["aad"] \
                else have.get(c["aad"]["node"])
            if nonce is None:
                continue
            for key in keys:
                if c["alg"] in SILENT:
                    if (key, c["node"]) not in tried:
                        tried.add((key, c["node"]))
                        tries["count"] += 1
                        try:
                            guesses.setdefault(c["node"], []).append(
                                decrypt(c["alg"], key, nonce, have[c["ct"]], None, c["pad"]).hex())
                        except ValueError:
                            pass
                    continue
                for alg in ("AESGCM", "ChaCha20Poly1305", "Fernet"):
                    mark = hashlib.sha256(key).digest() + c["node"].encode() + alg.encode()
                    if mark in tried or (alg != "AESGCM" and len(key) != 32):
                        continue
                    tried.add(mark)
                    tries["count"] += 1
                    try:
                        have[c["node"]] = decrypt(alg, key, nonce, have[c["ct"]], aad)
                        tries["opened"] += 1
                        found = True
                        break
                    except (InvalidTag, InvalidToken, ValueError):
                        pass
                if c["node"] in have:
                    break
        return found

    saturate()
    while brute():
        saturate()
    closed = [c["node"] for c in plan["ciphertexts"] if c["node"] not in have]
    return {
        "opened": {n: have[n].hex() for t in plan["targets"] for n in t["nodes"] if n in have},
        "guesses": guesses, "closed": closed, "failures": failures,
        "keys_obtained": len({v for v in have.values() if len(v) in (16, 24, 32)}),
        "brute_tries": tries["count"], "brute_opened": tries["opened"],
    }


def main() -> None:
    folder = os.path.realpath(sys.argv[1])
    lock_down(folder)
    if len(sys.argv) > 2 and sys.argv[2] == "--probe":
        # Used by the isolation test: try to reach things the attacker must not reach.
        report = {}
        for target in sys.argv[3:]:
            try:
                with open(target, "rb") as f:
                    f.read(1)
                report[target] = "readable"
            except OSError as err:
                report[target] = f"blocked: {err}"
        try:
            import socket

            socket.create_connection(("127.0.0.1", 9), 0.2)
            report["network"] = "allowed"
        except PermissionError as err:
            report["network"] = f"blocked: {err}"
        except OSError as err:
            report["network"] = f"allowed: {err}"
        report["environment"] = sorted(k for k in os.environ if "KEYFALL" in k)
        report["modules"] = sorted(m for m in sys.modules if m.split(".")[0] == "keyfall")
        print(json.dumps(report))
        return
    print(json.dumps(attack(folder)))


if __name__ == "__main__":
    main()
