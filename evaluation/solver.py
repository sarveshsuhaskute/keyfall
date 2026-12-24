"""A second, much simpler solver, used only to check the engine.

It shares no code with keyfall. It works on the plain description of a random protocol
(see random_protocols.py), not on KeyFall's graph, and uses the slowest obvious method:
go through every rule again and again until a full pass adds nothing.
"""

from __future__ import annotations


def solve(spec: dict, assume_unknown: bool) -> set[str]:
    """Names of everything the attacker ends up with."""
    question, have = spec["question"], set()
    broken = question["disaster"] == "broken_x25519"

    if not broken:
        ever, now = set(), {}
        for h in spec["holds"]:
            if h["device"] != question["device"] or h["t"] > question["t"]:
                continue
            if h["do"] == "store":
                now[h["slot"]] = h["value"]
                ever.add(h["value"])
            else:
                now.pop(h["slot"], None)
        have |= ever if question["disaster"] == "removed_member" else set(now.values())
        if question["disaster"] == "removed_member":  # the member also handled these itself
            for v in spec["values"]:
                # Nothing records the making of an "unknown" value, so it only counts once used or stored.
                if v["how"] != "unknown" and v["device"] == question["device"] and v["t"] <= question["t"]:
                    have.add(v["name"])
                    # In a DH the device sees only its own private key, which is listed first.
                    # Whoever makes a KEM secret never sees the private key.
                    have.update({"dh": v.get("from", [])[:1], "kem": []}.get(v["how"], v.get("from", [])))
            for m in spec["messages"]:
                if m["device"] == question["device"] and m["t"] <= question["t"]:
                    have.add(m["key"])
    if assume_unknown:
        have |= {v["name"] for v in spec["values"] if v["how"] == "unknown"}

    before = -1
    while before != len(have):
        before = len(have)
        for v in spec["values"]:
            if v["how"] == "kdf" and all(i in have for i in v["from"]):
                have.add(v["name"])
            if v["how"] == "dh" and any(p in have for p in v["from"]):
                have.add(v["name"])  # all public keys were sent in the open
            if v["how"] == "kem" and v["from"][0] in have:
                have.add(v["name"])  # the carrier was sent in the open
            if v["how"] == "private" and broken:
                have.add(v["name"])
        for m in spec["messages"]:
            if m["key"] in have:
                have.add(m["name"])
                if m["carries"]:
                    have.add(m["carries"])
    return have


def verdicts(spec: dict) -> dict[str, str]:
    sure, maybe = solve(spec, False), solve(spec, True)
    return {m["name"]: "READABLE" if m["name"] in sure else "UNKNOWN" if m["name"] in maybe else "NOT REACHABLE"
            for m in spec["messages"] if not m["carries"]}
