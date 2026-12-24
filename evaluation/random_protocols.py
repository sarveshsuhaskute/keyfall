"""Makes random protocols and turns them into traces that the engine can read.

A protocol is a plain dictionary of values, messages and what each device holds.
`choose` is any source of choices, so both Hypothesis and a seeded random generator work.
"""

from __future__ import annotations

from keyfall.graph import Trace

DEVICES = ["ann", "ben", "cy"]
DISASTERS = ["stolen_device", "removed_member", "leaked_server", "broken_x25519"]


def make_spec(choose, size: int = 12) -> dict:
    """choose(low, high) returns a whole number in that range, both ends included."""
    pick = lambda options: options[choose(0, len(options) - 1)]  # noqa: E731
    values, messages, holds = [], [], []
    secrets, privates, kem_privates = [], [], []  # names that later steps may use
    clock = 0
    slots: dict[str, list[str]] = {d: [] for d in DEVICES}

    for i in range(size):
        clock += 10
        device = pick(DEVICES)
        how = pick(["random", "random", "kdf", "kdf", "kdf", "private", "dh", "dh", "unknown", "kemkey", "kem", "message", "message",
                    "message", "wrap", "hold", "hold", "drop"])
        name = f"{how}{i}"
        if how == "kdf" and secrets:
            inputs = list(dict.fromkeys(pick(secrets) for _ in range(choose(1, 2))))
            values.append({"name": name, "how": "kdf", "from": inputs, "device": device, "t": clock})
            secrets.append(name)
        elif how == "dh" and len(privates) >= 2:
            a, b = pick(privates), pick(privates)
            if a == b or any(set(v.get("from", [])) == {a, b} and v["how"] == "dh" for v in values):
                continue
            # `device` runs the exchange with the first private key.
            values.append({"name": name, "how": "dh", "from": [a, b], "device": device, "t": clock})
            secrets.append(name)
        elif how == "private":
            values.append({"name": name, "how": "private", "device": device, "t": clock})
            privates.append(name)
        elif how == "kemkey":
            values.append({"name": name, "how": "kemkey", "device": device, "t": clock})
            kem_privates.append(name)
        elif how == "kem" and kem_privates:
            values.append({"name": name, "how": "kem", "from": [pick(kem_privates)], "device": device, "t": clock})
            secrets.append(name)
        elif how in ("random", "unknown"):
            values.append({"name": name, "how": how, "device": device, "t": clock})
            secrets.append(name)
        elif how in ("message", "wrap") and secrets:
            key = pick(secrets)
            carries = pick(secrets + privates + kem_privates) if how == "wrap" else None
            if carries == key:
                continue
            messages.append({"name": name, "key": key, "carries": carries, "device": device, "t": clock})
        elif how == "hold" and secrets + privates + kem_privates:
            slot = f"slot{i}"
            holds.append({"do": "store", "device": device, "slot": slot, "value": pick(secrets + privates + kem_privates),
                          "t": clock})
            slots[device].append(slot)
        elif how == "drop" and slots[device]:
            slot = slots[device].pop(choose(0, len(slots[device]) - 1))
            holds.append({"do": "delete", "device": device, "slot": slot, "t": clock})
    disaster = pick(DISASTERS)
    return {"values": values, "messages": messages, "holds": holds,
            "question": {"disaster": disaster, "device": None if disaster == "broken_x25519" else pick(DEVICES),
                         "t": 10 * choose(0, size) + 5}}


def to_trace(spec: dict) -> Trace:
    """Write the protocol down the way the recorder would have."""
    ops: list[dict] = [{"t": 0, "device": d, "op": "store", "name": "phone number", "val": [f"id-{d}", 32], "ct": None}
                       for d in DEVICES]
    seen: dict[str, dict] = {}

    def show(vid: str) -> None:
        seen[vid] = {"t": 0, "msg": 1, "path": None, "enc": "raw", "off": 0, "len": 32}

    for v in spec["values"]:
        base = {"t": v["t"], "device": v["device"]}
        out = [v["name"], 32]
        if v["how"] == "random":
            ops.append({**base, "op": "random", "source": "test", "out": out})
        elif v["how"] == "kdf":
            first, *rest = v["from"]
            ops.append({**base, "op": "hkdf", "hash": "sha256", "length": 32, "ikm": [first, 32],
                        "salt": [rest[0], 32] if rest else None, "info": None, "label": None, "out": out})
        elif v["how"] == "kemkey":
            ops.append({**base, "op": "keypair", "alg": "ML-KEM-768", "origin": "generate", "priv": out,
                        "pub": ["pub-" + v["name"], 1184]})
            show("pub-" + v["name"])
        elif v["how"] == "kem":
            ops.append({**base, "op": "kem_seal", "pub": ["pub-" + v["from"][0], 1184], "guards": [],
                        "ct": ["carrier-" + v["name"], 1088], "out": out})
            show("carrier-" + v["name"])
        elif v["how"] == "private":
            ops.append({**base, "op": "keypair", "alg": "X25519", "origin": "generate", "priv": out,
                        "pub": ["pub-" + v["name"], 32]})
            show("pub-" + v["name"])
        elif v["how"] == "dh":
            a, b = v["from"]
            ops.append({**base, "op": "dh", "priv": [a, 32], "own_pub": ["pub-" + a, 32],
                        "peer_pub": ["pub-" + b, 32], "out": out})
        # "unknown": nothing is recorded, exactly as in real life
    for m in spec["messages"]:
        base = {"t": m["t"], "device": m["device"]}
        ct = "ct-" + m["name"]
        plain = m["carries"] or "text-" + m["name"]
        if not m["carries"]:
            ops.append({**base, "op": "item", "uid": m["name"], "kind": "message", "name": m["name"], "pt": [plain, 32]})
        ops.append({**base, "op": "seal", "alg": "AESGCM", "key": [m["key"], 32], "ct": [ct, 48], "pt": [plain, 32],
                    "nonce": ["nonce-" + m["name"], 12, 0], "aad": None, "item": None if m["carries"] else m["name"]})
        if m["carries"]:
            ops.append({**base, "op": "contains", "ct": ct, "out": [m["carries"], 32], "enc": "raw", "off": 0, "len": 32})
        show(ct)
    for h in spec["holds"]:
        base = {"t": h["t"], "device": h["device"], "op": h["do"], "name": h["slot"]}
        ops.append({**base, "val": [h["value"], 32], "ct": None} if h["do"] == "store" else base)
    ops.sort(key=lambda o: o["t"])
    return Trace({}, [{"n": n, "role": "phone", **o} for n, o in enumerate(ops)], [], seen)
