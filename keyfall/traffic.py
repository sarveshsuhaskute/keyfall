"""What can be learned from the traffic alone, without any key?

Encryption hides content. It does not hide who talks, when, or how much. This module measures
that for one run, at two places:

  on the network   wire.jsonl: TLS 1.3 records, as a listener on the same Wi-Fi would see them
  at the server    capture.jsonl: the app's messages, after TLS has ended

Nothing here is specific to an app.
"""

from __future__ import annotations

import base64
import json
from collections import Counter, defaultdict
from pathlib import Path

from .graph import Graph

TAG = 16  # bytes that AES-GCM and ChaCha20-Poly1305 add to a message
TLS_EXTRA = 17  # TLS 1.3 adds one type byte and a 16-byte tag to each record
CIPHER_SUITES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
                 0x1303: "TLS_CHACHA20_POLY1305_SHA256"}
GROUPS = {0x001D: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001E: "X448", 0x11EC: "X25519MLKEM768",
          0x11EB: "SecP256r1MLKEM768", 0x0100: "ffdhe2048", 0x0101: "ffdhe3072"}
POST_QUANTUM = {0x11EC, 0x11EB}


def read_capture(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [{**m, "raw": base64.b64decode(m["raw"])} for m in map(json.loads, path.read_text().splitlines())]


# ---- TLS --------------------------------------------------------------------------------------


def streams(chunks: list[dict]) -> dict[tuple[int, str], bytes]:
    """Join the chunks of each direction of each connection."""
    out: dict[tuple[int, str], bytearray] = defaultdict(bytearray)
    for c in chunks:
        out[c["conn"], c["dir"]] += c["raw"]
    return {k: bytes(v) for k, v in out.items()}


def records(stream: bytes) -> list[tuple[int, bytes]]:
    """Split a TCP stream into TLS records: (content type, body)."""
    out, at = [], 0
    while at + 5 <= len(stream):
        kind, size = stream[at], int.from_bytes(stream[at + 3: at + 5], "big")
        if at + 5 + size > len(stream):
            break
        out.append((kind, stream[at + 5: at + 5 + size]))
        at += 5 + size
    return out


def _extensions(body: bytes, at: int) -> dict[int, bytes]:
    end = at + 2 + int.from_bytes(body[at: at + 2], "big")
    at, out = at + 2, {}
    while at + 4 <= end:
        kind, size = int.from_bytes(body[at: at + 2], "big"), int.from_bytes(body[at + 2: at + 4], "big")
        out[kind] = body[at + 4: at + 4 + size]
        at += 4 + size
    return out


def handshake(wire: dict[tuple[int, str], bytes]) -> dict:
    """Read the first two handshake messages. In TLS 1.3 these are the only unencrypted ones."""
    info: dict = {}
    for (_, direction), stream in sorted(wire.items()):
        for kind, body in records(stream)[:1]:
            if kind != 22 or len(body) < 40:
                continue
            hello, at = body[4:], 34
            at += 1 + hello[at]  # session id
            if body[0] == 1 and direction == "to_server" and "offered" not in info:
                at += 2 + int.from_bytes(hello[at: at + 2], "big")  # cipher suites
                at += 1 + hello[at]  # compression
                ext = _extensions(hello, at)
                groups = ext.get(10, b"")[2:]
                info["offered"] = [GROUPS.get(g, f"0x{g:04x}") for g in
                                   (int.from_bytes(groups[i: i + 2], "big") for i in range(0, len(groups), 2))]
                info["client_hello_bytes"] = len(body)
            elif body[0] == 2 and direction == "to_client" and "group" not in info:
                suite = int.from_bytes(hello[at: at + 2], "big")
                ext = _extensions(hello, at + 3)
                group = int.from_bytes(ext.get(51, b"\0\0")[:2], "big")
                version = int.from_bytes(ext.get(43, b"\0\0")[:2], "big")
                info.update(version="TLS 1.3" if version == 0x0304 else f"0x{version:04x}",
                            cipher=CIPHER_SUITES.get(suite, f"0x{suite:04x}"), group=GROUPS.get(group, f"0x{group:04x}"),
                            post_quantum=group in POST_QUANTUM)
    return info


# ---- the report -------------------------------------------------------------------------------


def _visible_fields(raw: bytes) -> str:
    """Short readable fields of a message, such as who sent it. These are not encrypted."""
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return ""
    found: list[str] = []

    def walk(v, key: str) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                walk(x, k)
        elif isinstance(v, (str, int)) and not isinstance(v, bool) and len(str(v)) <= 20 and key != "op":
            found.append(f"{key}: {v}")

    walk(value, "")
    return ", ".join(found)


def analyse_traffic(g: Graph, run_folder: Path, truth: dict[str, bytes] | None = None) -> dict:
    """truth (item uid -> real bytes) is used only to check that nothing shows on the wire."""
    app = {m["n"]: m for m in read_capture(run_folder / "capture.jsonl")}
    chunks = read_capture(run_folder / "wire.jsonl")
    rows = []
    for item in sorted(g.items.values(), key=lambda i: i.t):
        seen = [(g.traffic[d["ct"]]["msg"], d) for p in item.plaintexts if (d := g.decrypts.get(p)) and d["ct"] in g.traffic]
        if not seen:
            continue
        msg, d = min(seen, key=lambda x: x[0])
        line, cipher = app[msg]["raw"], g.nodes[d["ct"]].size
        rows.append({"uid": item.uid, "name": item.name, "kind": item.kind, "t": item.t, "fields": _visible_fields(line),
                     "cipher_bytes": cipher, "line_bytes": len(line), "true_bytes": item.size,
                     "length_known": d["alg"] in ("AESGCM", "ChaCha20Poly1305") and cipher - TAG == item.size})

    sizes = Counter(r["cipher_bytes"] for r in rows if r["kind"] == "message")
    messages = [r for r in rows if r["kind"] == "message"]
    out: dict = {
        "app_messages": len(app), "app_bytes": sum(len(m["raw"]) for m in app.values()), "rows": rows,
        "messages": len(messages), "length_known": sum(r["length_known"] for r in messages),
        "size_classes": len(sizes), "unique_sizes": sum(sizes[r["cipher_bytes"]] == 1 for r in messages),
        "wire": None,
    }
    if not chunks:
        return out

    joined = streams(chunks)
    lengths = Counter(len(body) for stream in joined.values() for kind, body in records(stream) if kind == 23)
    left, learned = Counter(lengths), 0
    for r in rows:  # one TLS record carries each message, so its size gives the message's size away
        if left[r["line_bytes"] + TLS_EXTRA]:
            left[r["line_bytes"] + TLS_EXTRA] -= 1
            r["on_wire"] = r["line_bytes"] + TLS_EXTRA
            learned += 1
    # Is any of the app's own data readable in the TLS bytes?
    needles = {s.encode() for m in app.values() for s in _strings(m["raw"]) if len(s) >= 12}
    needles |= {v for v in (truth or {}).values() if len(v) >= 6}
    found = sum(any(n in stream for stream in joined.values()) for n in needles)
    out["wire"] = {
        "connections": len({k[0] for k in joined}), "records": sum(lengths.values()),
        "bytes": sum(len(s) for s in joined.values()), "searched": len(needles), "found": found,
        "sizes_learned": learned, "of": len(rows), **handshake(joined),
    }
    return out


def _strings(raw: bytes):
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return
    todo = [value]
    while todo:
        v = todo.pop()
        if isinstance(v, str):
            yield v
        elif isinstance(v, (dict, list)):
            todo.extend(v.values() if isinstance(v, dict) else v)
