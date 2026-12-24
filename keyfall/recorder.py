"""The recorder lives inside the app process and writes down each crypto step.

Two outputs:
  trace file  - only keyed IDs, sizes and names. Safe to look at.
  vault file  - the real bytes, owner-only, used later by the proof attack.

An ID is HMAC-SHA256(per-run random secret, value). Equal values get equal IDs, which
is how steps on different devices join up, but an ID says nothing about its value.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac as std_hmac
import json
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

MIN_SECRET = 16  # shorter values are too common to search for inside other data
MIN_TEXT = 6  # shortest message text we look for inside a backup
SCAN_LIMIT = 1 << 20  # do not search plaintexts larger than this (a warning is shown)

NOT_APP = (sys.stdlib_module_names - {"__main__"}) | {"keyfall", "sitecustomize"}

_current: "Recorder | None" = None


def current() -> "Recorder | None":
    return _current


def make_id(run_secret: bytes, raw: bytes) -> str:
    return std_hmac.digest(run_secret, raw, "sha256").hex()[:32]


def to_bytes(value: Any) -> bytes:
    """Raw bytes of anything an app may hand us: bytes, text, or a key object."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode()
    if hasattr(value, "_kf_raw"):  # one of our key wrappers
        return value._kf_raw()
    for method in ("private_bytes_raw", "public_bytes_raw"):
        if hasattr(value, method):
            return getattr(value, method)()
    raise TypeError(f"KeyFall cannot record a value of type {type(value).__name__}")


def encodings(raw: bytes) -> list[tuple[str, bytes]]:
    """The common ways a key can be written inside a message."""
    b64 = base64.b64encode(raw)
    out = [("raw", raw), ("hex", raw.hex().encode()), ("b64", b64)]
    url = base64.urlsafe_b64encode(raw)
    if url != b64:
        out.append(("b64url", url))
    # Some programs put raw bytes into JSON as text, one character per byte.
    text = raw.decode("latin-1")
    for enc, form in (("json", json.dumps(text)[1:-1]), ("jsonutf8", json.dumps(text, ensure_ascii=False)[1:-1])):
        if form.encode() != raw:
            out.append((enc, form.encode()))
    return out


def leaves(value: Any, path: tuple = ()):
    """Every string inside a JSON value, with the path that leads to it."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from leaves(v, path + (k,))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from leaves(v, path + (i,))


def text_values(text: str) -> list[bytes]:
    """The bytes a text may stand for: one byte per character, hex or base64."""
    out = []
    if all(ord(c) < 256 for c in text):
        out.append(text.encode("latin-1"))
    try:
        out.append(bytes.fromhex(text))
    except ValueError:
        pass
    if re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", text):
        try:
            out.append(base64.b64decode(text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4)))
        except ValueError:
            pass
    return out


KEYLIKE = re.compile(r"[A-Za-z0-9+/_-]{22,}={0,2}")  # long base64 or hex


def keylike_parts(raw: bytes) -> list[bytes]:
    """Pieces of a stored value that might be secrets KeyFall does not recognize, decoded."""
    try:
        text = raw.decode()
    except UnicodeDecodeError:
        return [raw] if len(raw) >= MIN_SECRET else []  # plain bytes
    try:
        texts = [t for _, t in leaves(json.loads(text))]
    except (ValueError, RecursionError):
        texts = KEYLIKE.findall(text)
    out = []
    for t in texts:
        strange = sum(not (32 <= ord(c) < 127) for c in t)
        if KEYLIKE.fullmatch(t):
            if re.search(r"\d", t) and re.search(r"[A-Za-z]", t):  # words alone are not key material
                out.append(text_values(t)[-1])
        elif len(t) >= MIN_SECRET and strange >= 4 and all(ord(c) < 256 for c in t):
            out.append(t.encode("latin-1"))
    return out


class Recorder:
    def __init__(self, run_dir: Path, vault_dir: Path, run_secret: bytes, device: str, role: str):
        self.run_dir, self.vault_dir, self.run_secret = run_dir, vault_dir, run_secret
        self.device, self.role = device, role
        self.lock = threading.RLock()
        self.seq = 0
        self.uid = 0
        self.known: set[str] = set()  # IDs whose origin this process has already described
        self.secret: dict[str, bytes] = {}  # secret values seen here, for searching
        self.used: dict[str, bytes] = {}  # the ones really used as, or derived as, secrets
        self.plains: dict[str, bytes] = {}  # ciphertext ID -> plaintext
        self.pt_ct: dict[str, str] = {}  # plaintext ID -> latest ciphertext ID
        self.cores: dict[str, bytes] = {}  # ciphertext ID -> its plaintext without padding
        self.items: dict[str, str] = {}  # plaintext ID -> latest item uid
        self.item_raw: dict[str, bytes] = {}
        self.publics: dict[str, bytes] = {}  # public keys, which are not secret
        self.sent: dict[str, bytes] = {}  # ciphertexts, which protocols hash into their transcripts
        self.vouched: list[tuple[str, str, bytes]] = []  # data that a signature or a cipher protects
        self.vaulted: set[tuple[str, str]] = set()
        self.names: set[str] = set()
        self._literals: set[bytes] = set()
        self._literal_files: set[str] = set()
        self._modules_seen = 0
        self._open()
        os.register_at_fork(after_in_child=self._after_fork)

    # ---- files -----------------------------------------------------------------

    def _open(self) -> None:
        tag = f"{os.getpid()}-{time.time_ns()}"
        self._trace = open(self.run_dir / "trace" / f"{tag}.jsonl", "a", buffering=1)
        fd = os.open(self.vault_dir / f"{tag}.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._vault = os.fdopen(fd, "a", buffering=1)

    def _after_fork(self) -> None:
        # A forked child must not share file handles or a possibly-held lock.
        self.lock = threading.RLock()
        self._open()
        self.vaulted.clear()

    def emit(self, op: str, **rec: Any) -> None:
        with self.lock:
            self.seq += 1
            rec = {"t": time.time_ns(), "seq": self.seq, "pid": os.getpid(),
                   "device": self.device, "role": self.role, "op": op, **rec}
            self._trace.write(json.dumps(rec, separators=(",", ":")) + "\n")

    def keep(self, kind: str, key: str, raw: bytes) -> None:
        """Put real bytes in the vault (never in the trace)."""
        if (kind, key) not in self.vaulted:
            self.vaulted.add((kind, key))
            self._vault.write(json.dumps({"kind": kind, "id": key, "hex": raw.hex()}) + "\n")

    def id(self, raw: bytes) -> str:
        return make_id(self.run_secret, raw)

    # ---- describing values --------------------------------------------------------

    def secret_out(self, raw: bytes, random: bool = False) -> list:
        """A secret value the library just produced."""
        vid = self.id(raw)
        with self.lock:
            self.known.add(vid)
            self.secret[vid] = raw
            if not random:  # a random value may still turn out to be a public nonce or salt
                self.used[vid] = raw
            self.keep("secret", vid, raw)
        return [vid, len(raw)]

    def secret_in(self, raw: bytes) -> list:
        """A secret value going into the library. Works out its origin if it is new here."""
        vid = self.id(raw)
        with self.lock:
            if vid not in self.known:
                self._explain(raw, vid)
                self.known.add(vid)
            self.secret.setdefault(vid, raw)
            self.used.setdefault(vid, raw)
            self.keep("secret", vid, raw)
        return [vid, len(raw)]

    def data_in(self, raw: bytes) -> list:
        """An input that may or may not be secret: hashed data, HMAC data, HKDF salt."""
        vid = self.id(raw)
        with self.lock:
            if vid not in self.known and vid not in self.pt_ct:
                self._explain(raw, vid)
                self.known.add(vid)
            self.keep("secret", vid, raw)
        return [vid, len(raw)]

    def public(self, raw: bytes | None) -> list | None:
        """A value in a position that standards treat as public: nonce, AAD, info, Scrypt salt.

        If the app wrongly puts a secret there, it is flagged so the engine treats it as one.
        """
        if raw is None:
            return None
        vid = self.id(raw)
        with self.lock:
            hidden = vid in self.used or vid in self.pt_ct or any(
                (len(s) >= MIN_SECRET and s in raw) or (len(raw) >= 12 and raw in s) for s in self.used.values())
            if hidden:
                return [*self.secret_in(raw), 1]
            self.keep("param", vid, raw)
        return [vid, len(raw), 0]

    def _explain(self, raw: bytes, vid: str) -> bool:
        """Find where a value came from by comparing it with values seen before.

        The search happens in memory. Only IDs and positions are written down.
        If nothing matches, nothing is written and the engine will call it UNKNOWN.
        """
        # Constants, and values such as 32 zero bytes that anyone would guess, are public.
        if self.is_literal(raw) or len(set(raw)) <= 1:
            self.keep("const", vid, raw)
            self.emit("const", out=[vid, len(raw)])
            return True
        if len(raw) < MIN_SECRET:
            return False
        found = False
        for ct, plain in self.plains.items():
            if len(plain) <= SCAN_LIMIT and (hit := _locate(raw, plain)):
                self.emit("contains", ct=ct, out=[vid, len(raw)], **hit)
                found = True
        for sid, whole in self.secret.items():
            if len(whole) > len(raw) and (hit := _locate(raw, whole)):
                self.emit("slice", ins=[[sid, len(whole)]], out=[vid, len(raw)], **hit)
                found = True
        if not found and (parts := self._as_join(raw)):
            self.emit("concat", ins=[[self.id(p), len(p)] for p in parts], out=[vid, len(raw)],
                      reason="joined bytes (found automatically)")
            found = True
        elif not found and (parts := self._with_counter(raw)):
            tail = parts[1]
            self.keep("const", self.id(tail), tail)
            self.emit("const", out=[self.id(tail), len(tail)])
            self.emit("concat", ins=[[self.id(p), len(p)] for p in parts], out=[vid, len(raw)],
                      reason="a secret followed by a counter (found automatically)")
            found = True
        return found

    def _as_join(self, raw: bytes) -> list[bytes] | None:
        """Is `raw` two or more known values joined together?"""
        parts, rest = [], raw
        known = [*self.secret.values(), *self.publics.values(), *self.sent.values()]
        while rest:
            for s in known:
                if len(s) >= MIN_SECRET and rest.startswith(s):
                    parts.append(s)
                    rest = rest[len(s):]
                    break
            else:
                return None
        return parts if len(parts) > 1 else None

    def _with_counter(self, raw: bytes) -> list[bytes] | None:
        """A known secret followed by a few bytes, as in many key derivations (T1 || 0x02)."""
        for s in self.secret.values():
            if len(s) >= MIN_SECRET and 0 < len(raw) - len(s) <= 4 and raw.startswith(s):
                return [s, raw[len(s):]]
        return None

    def is_literal(self, raw: bytes) -> bool:
        """Is this value written in the app's source code? If so the attacker knows it too."""
        if len(sys.modules) != self._modules_seen:
            self._modules_seen = len(sys.modules)
            self._collect_literals()
        return raw in self._literals

    def _collect_literals(self) -> None:
        for name, mod in list(sys.modules.items()):
            path = getattr(mod, "__file__", None)
            # Only the app's own code counts, not the standard library, packages or KeyFall.
            if (not isinstance(path, str) or path in self._literal_files or not path.endswith(".py")
                    or name.split(".")[0] in NOT_APP or "site-packages" in path):
                continue
            self._literal_files.add(path)
            try:
                tree = ast.parse(Path(path).read_bytes())
            except (OSError, SyntaxError, ValueError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, (bytes, str)):
                    v = node.value
                    self._literals.add(v if isinstance(v, bytes) else v.encode("utf-8", "replace"))

    # ---- who vouches for a public key? ----------------------------------------------------------

    def public_key(self, raw: bytes) -> list:
        """Note a public key, so that it can be recognized inside signed data."""
        vid = self.id(raw)
        self.publics.setdefault(vid, raw)
        return [vid, len(raw)]

    def vouch(self, kind: str, guard: str, data: bytes) -> None:
        """Remember data whose origin was checked: kind "sign" (a public key) or "key" (a cipher key)."""
        self.vouched.append((kind, guard, data))
        if len(self.vouched) > 500:
            del self.vouched[:100]

    def guards(self, raw: bytes) -> list[list[str]]:
        """Everything this process checked that covers `raw`. An active attacker needs all of it."""
        with self.lock:
            found = {(kind, guard) for kind, guard, data in self.vouched if _locate(raw, data)}
        return [list(x) for x in sorted(found)]

    # ---- encryption and decryption ----------------------------------------------------

    def aead(self, op: str, alg: str, key: bytes, nonce: bytes, plain: bytes, cipher: bytes,
             aad: bytes | None, padded: bool = False) -> None:
        """op is "seal" or "open". Both describe the same fact: key + ciphertext -> plaintext."""
        with self.lock:
            k = self.secret_in(key)
            ct, pid = self.id(cipher), self.id(plain)
            self.emit(op, alg=alg, key=k, ct=[ct, len(cipher)], pt=[pid, len(plain)],
                      nonce=self.public(nonce), aad=self.public(aad), item=self.items.get(pid), pad=padded)
            if op == "open" and alg not in ("AES-CBC", "AES-CTR"):  # those two do not detect changes
                self.vouch("key", k[0], (aad or b"") + b"|" + plain)
            self.keep("plain", ct, plain)
            if ct in self.plains:
                return
            self.sent[ct] = cipher
            self._scan_plain(ct, pid, plain)
            self.plains[ct] = plain
            self.pt_ct[pid] = ct
            # An app removes padding and then copies the text elsewhere, say into a backup.
            if (core := _unpadded(plain)) is not None and len(core) >= MIN_TEXT:
                self.cores[ct] = core

    def _scan_plain(self, ct: str, pid: str, plain: bytes) -> None:
        """Look for known keys and known messages inside a plaintext."""
        if len(plain) > SCAN_LIMIT:
            self.emit("warning", text="A plaintext over 1 MB was not searched for keys inside it.")
            return
        for sid, s in list(self.secret.items()):
            if MIN_SECRET <= len(s) <= len(plain) and (hit := _locate(s, plain)):
                self.emit("contains", ct=ct, out=[sid, len(s)], **hit)
        for other, text in [*self.plains.items(), *self.cores.items()]:
            if other != ct and MIN_TEXT <= len(text) < len(plain) and (hit := _locate(text, plain)):
                self.emit("contains", ct=ct, pt_of=other, **hit)
        for ipid, text in list(self.item_raw.items()):
            # Text that was put in a backup but never sent on its own.
            if ipid not in self.pt_ct and ipid != pid and MIN_TEXT <= len(text) < len(plain):
                if hit := _locate(text, plain):
                    self.emit("contains", ct=ct, item=self.items[ipid], **hit)

    # ---- the optional API -----------------------------------------------------------------

    def set_device(self, name: str, role: str) -> None:
        self.device, self.role = name, role
        self.emit("device")

    def store(self, name: str, value: Any) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                self.store(f"{name}.{k}", v)
            return
        if isinstance(value, (list, tuple)):
            for i, v in enumerate(value):
                self.store(f"{name}.{i}", v)
            return
        raw = to_bytes(value)
        with self.lock:
            vid = self.id(raw)
            plain_key = vid in self.known or vid in self.pt_ct or vid in self.items or self._explain(raw, vid)
            self.known.add(vid)
            self.keep("secret", vid, raw)
            self.emit("store", name=name, val=[vid, len(raw)], ct=self.pt_ct.get(vid))
            # A stored blob, such as a saved JSON state, may hold keys inside it.
            self.names.add(name)
            if plain_key:
                return
            self._learn_from_blob(raw)
            for sid, s in self.secret.items():
                if MIN_SECRET <= len(s) < len(raw) <= SCAN_LIMIT and (hit := _locate(s, raw)):
                    self.emit("slice", ins=[[vid, len(raw)]], out=[sid, len(s)], **hit)
            # Say so when something in the blob looks like a key but is not one we know.
            parts = [[self.id(p), len(p)] for p in keylike_parts(raw)]
            parts = [p for p in parts if p[0] not in self.secret and p[0] not in self.publics]
            if parts:
                self.emit("unclear", name=name, val=[vid, len(raw)], parts=parts[:40])

    def _learn_from_blob(self, raw: bytes) -> None:
        """A saved JSON state may hold a key that was cut from a longer value but not used yet."""
        try:
            fields = [text for _, text in leaves(json.loads(raw))]
        except (ValueError, RecursionError):
            return
        for text in fields:
            for value in text_values(text):
                vid = self.id(value)
                if len(value) >= MIN_SECRET and vid not in self.known and vid not in self.publics \
                        and vid not in self.pt_ct and self._explain(value, vid):
                    self.known.add(vid)
                    self.secret.setdefault(vid, value)
                    self.keep("secret", vid, value)

    def delete(self, name: str) -> None:
        self.names.discard(name)
        self.emit("delete", name=name)

    def received(self, value: Any, source: str) -> None:
        raw = to_bytes(value)
        with self.lock:
            vid = self.id(raw)
            if source == "public":
                self.keep("const", vid, raw)
            else:
                self.keep("secret", vid, raw)
                self.secret.setdefault(vid, raw)
            if source != "network":
                self.known.add(vid)
            self.emit("received", source=source, out=[vid, len(raw)])

    def link(self, inputs: list[Any], output: Any, reason: str) -> None:
        ins, out = [to_bytes(i) for i in inputs], to_bytes(output)
        with self.lock:
            in_ids = [self.secret_in(i) for i in ins]
            self.known.add(self.id(out))
            o = self.secret_out(out)
            # Work out how to repeat the step, so the attacker can really do it.
            if b"".join(ins) == out:
                self.emit("concat", ins=in_ids, out=o, reason=reason)
            elif len(ins) == 1 and (hit := _locate(out, ins[0])):
                self.emit("slice", ins=in_ids, out=o, reason=reason, **hit)
            elif len(ins) > 1 and len({len(i) for i in ins} | {len(out)}) == 1 and _xor(ins) == out:
                self.emit("xor", ins=in_ids, out=o, reason=reason)
            else:
                # We trust the app that these are linked, but cannot repeat it: UNKNOWN, not safe.
                self.emit("opaque", ins=in_ids, out=o, reason=reason)

    def item(self, value: Any, kind: str, name: str | None) -> None:
        raw = to_bytes(value)
        with self.lock:
            self.uid += 1
            pid = self.id(raw)
            uid = hashlib.sha256(f"{os.getpid()}-{self.device}-{self.uid}".encode()).hexdigest()[:12]
            self.items[pid] = uid
            self.item_raw[pid] = raw
            self.keep("item", uid, raw)
            self.emit("item", uid=uid, kind=kind, name=name or f"{kind} {self.uid}", pt=[pid, len(raw)])

    def event(self, kind: str, label: str, details: dict) -> None:
        self.emit("event", kind=kind, label=label, details=details)


def _unpadded(plain: bytes) -> bytes | None:
    """The data without its padding, for the three common kinds, or None."""
    if not plain or len(plain) % 16:
        return None
    bare = plain.rstrip(b"\x00")
    if bare.endswith(b"\x80"):  # ISO/IEC 7816-4
        return bare[:-1]
    n = plain[-1]
    if 1 < n < len(plain) and plain.endswith(bytes([n]) * n):  # PKCS#7
        return plain[:-n]
    return bare if len(plain) - len(bare) >= 4 else None  # zeros


def _locate(needle: bytes, hay: bytes) -> dict | None:
    """Find `needle` in `hay`, as raw bytes, hex or base64. Returns where and how."""
    for enc, text in encodings(needle):
        at = hay.find(text)
        if at >= 0:
            return {"enc": enc, "off": at, "len": len(text)}
    return None


def _xor(parts: list[bytes]) -> bytes:
    out = bytearray(len(parts[0]))
    for p in parts:
        for i, b in enumerate(p):
            out[i] ^= b
    return bytes(out)


def start_from_env() -> Recorder | None:
    """Called at Python start-up by boot/sitecustomize.py, before the app loads."""
    global _current
    run, vault = os.environ.get("KEYFALL_RUN"), os.environ.get("KEYFALL_VAULT")
    if not run or not vault or _current:
        return _current
    try:
        import cryptography  # noqa: F401
    except ImportError:
        return None  # nothing to record in this Python
    secret = bytes.fromhex((Path(vault) / "run.key").read_text())
    name = os.environ.get("KEYFALL_DEVICE") or f"process-{os.getpid()}"
    _current = Recorder(Path(run), Path(vault), secret, name, os.environ.get("KEYFALL_ROLE", "phone"))
    from . import hooks

    hooks.install(_current)
    return _current
