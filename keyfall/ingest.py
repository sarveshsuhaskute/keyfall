"""Joins the per-process traces and the captured traffic into one SQLite file.

It also finds which recorded values can be seen in the traffic. For that it computes the
keyed ID of each field in each message and compares it with the IDs in the trace.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import sqlite3
from pathlib import Path
from typing import Iterator

from .paths import run_dir, vault_dir
from .recorder import leaves, make_id

HEX = re.compile(r"^(?:[0-9a-fA-F]{2}){4,}$")
B64 = re.compile(r"^[A-Za-z0-9+/_-]{6,}={0,2}$")
TOKEN = re.compile(rb"[A-Za-z0-9+/_-]{20,}={0,2}")


def decodings(text: str) -> Iterator[tuple[str, bytes]]:
    """The bytes a text field may stand for."""
    yield "utf8", text.encode()
    if HEX.match(text):
        yield "hex", bytes.fromhex(text)
    if B64.match(text):
        text += "=" * (-len(text) % 4)  # some formats leave the padding out
        try:
            if "-" in text or "_" in text:
                yield "b64url", base64.urlsafe_b64decode(text)
            else:
                yield "b64", base64.b64decode(text)
        except (binascii.Error, ValueError):
            pass


def find_values(raw: bytes, ident, lengths: list[int], wanted: set[str]) -> list[tuple]:
    """Known values inside a field: the whole field, and known pieces placed next to each other.

    Both are needed. A server may store a whole block (salt + nonce + ciphertext) as one value,
    while the attacker needs the pieces. We start at both ends of the field. Each piece found
    gives a new place to look from. Base64 text inside a longer field is decoded as well.
    Each hit is (ID, offset, length, encoding of that part or None).
    """
    hits, size = [], len(raw)
    todo, seen = [0, size], {0, size}
    if (whole := ident(raw)) in wanted:
        hits.append((whole, 0, size, None))
    while todo:
        p = todo.pop()
        for n in lengths:
            for start, end, new in ((p, p + n, p + n), (p - n, p, p - n)):
                if start < 0 or end > size or n == size or (new in seen and new not in (0, size)):
                    continue
                if (vid := ident(raw[start:end])) in wanted:
                    hits.append((vid, start, n, None))
                    if new not in seen:
                        seen.add(new)
                        todo.append(new)
    if len(raw) > 40:  # base64 or hex text inside a longer field, such as a file header
        for m in TOKEN.finditer(raw, 0, 65536):
            for enc, value in decodings(m.group().decode()):
                if enc != "utf8" and (vid := ident(value)) in wanted:
                    hits.append((vid, m.start(), m.end() - m.start(), enc))
    return hits


def ingest(run_id: str, meta: dict) -> Path:
    """Build runs/<id>/trace.sqlite and return its path."""
    rdir, vdir = run_dir(run_id), vault_dir(run_id)
    secret = bytes.fromhex((vdir / "run.key").read_text())
    ops = []
    for f in sorted((rdir / "trace").glob("*.jsonl")):
        for line in f.read_text().splitlines():
            try:
                ops.append(json.loads(line))
            except json.JSONDecodeError:
                continue  # a process was stopped in the middle of a line
        f.unlink()
    (rdir / "trace").rmdir()
    ops.sort(key=lambda o: (o["t"], o["pid"], o["seq"]))

    capture = rdir / "capture.jsonl"
    messages = [json.loads(x) for x in capture.read_text().splitlines()] if capture.exists() else []
    t0 = min([o["t"] for o in ops[:1]] + [m["t"] for m in messages[:1]], default=0)

    sizes: dict[str, int] = {}
    for o in ops:
        for v in value_refs(o):
            sizes[v[0]] = v[1]
    wanted = set(sizes)
    lengths = sorted({n for n in sizes.values() if n >= 8}, reverse=True)
    memo: dict[bytes, str] = {}

    def ident(raw: bytes) -> str:
        if raw not in memo:
            memo[raw] = make_id(secret, raw)
        return memo[raw]

    db_path = rdir / "trace.sqlite"
    db_path.unlink(missing_ok=True)
    db = sqlite3.connect(db_path)
    db.executescript("""
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE ops(n INTEGER PRIMARY KEY, t INTEGER, device TEXT, op TEXT, body TEXT);
        CREATE TABLE traffic(n INTEGER PRIMARY KEY, t INTEGER, conn INTEGER, dir TEXT, size INTEGER);
        CREATE TABLE seen(id TEXT, t INTEGER, msg INTEGER, path TEXT, enc TEXT, off INTEGER, len INTEGER, inner TEXT);
    """)
    for n, o in enumerate(ops):
        body = {k: v for k, v in o.items() if k not in ("t", "device", "op", "seq")}
        db.execute("INSERT INTO ops VALUES(?,?,?,?,?)",
                   (n, o["t"] - t0, o["device"], o["op"], json.dumps(body)))
    first_seen: set[str] = set()
    field_cache: dict[tuple[str, bytes], list] = {}
    for m in messages:
        raw = base64.b64decode(m["raw"])
        db.execute("INSERT INTO traffic VALUES(?,?,?,?,?)",
                   (m["n"], m["t"] - t0, m["conn"], m["dir"], len(raw)))
        try:
            fields = [(p, e, d) for p, s in leaves(json.loads(raw)) for e, d in decodings(s)]
        except (json.JSONDecodeError, UnicodeDecodeError):
            fields = [(None, "raw", raw)]
        for path, enc, data in fields:
            if (enc, data) not in field_cache:
                field_cache[enc, data] = find_values(data, ident, lengths, wanted)
            for vid, off, n, inner in field_cache[enc, data]:
                if vid not in first_seen:  # the first sighting is enough for the attacker
                    first_seen.add(vid)
                    db.execute("INSERT INTO seen VALUES(?,?,?,?,?,?,?,?)",
                               (vid, m["t"] - t0, m["n"], json.dumps(path), enc, off, n, inner))
    for k, v in meta.items():
        db.execute("INSERT INTO meta VALUES(?,?)", (k, json.dumps(v)))
    db.commit()
    db.close()
    return db_path


def value_refs(op: dict) -> Iterator[list]:
    """Every [id, size, ...] reference inside one recorded step."""
    for v in op.values():
        if isinstance(v, list) and v:
            if isinstance(v[0], str) and len(v) >= 2 and isinstance(v[1], int):
                yield v
            elif isinstance(v[0], list):
                yield from (x for x in v if len(x) >= 2 and isinstance(x[1], int))
