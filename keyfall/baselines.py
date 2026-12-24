"""Two simpler tools to compare with. They are used only in the evaluation.

rule_checker   looks for well-known crypto mistakes, like a linter would. It knows nothing about
               devices, theft or time.
engine with time ignored   see engine.analyze(..., ignore_time=True).
"""

from __future__ import annotations

from collections import Counter, defaultdict

from .engine import READABLE, SAFE
from .graph import Graph, Trace

MIN_SCRYPT_N = 2**14


def rule_checker(trace: Trace, g: Graph) -> tuple[list[dict], dict[str, str]]:
    """Returns the findings, and a verdict per item: exposed if its key breaks a rule."""
    findings: list[dict] = []
    bad_keys: set[str] = set()
    per_key: dict[str, set[str]] = defaultdict(set)
    nonces: Counter = Counter()
    dh_uses: Counter = Counter()
    for o in trace.ops:
        if o["op"] == "seal":
            per_key[o["key"][0]].add(o["ct"][0])
            nonces[o["key"][0], o["nonce"][0]] += 1
        elif o["op"] == "dh":
            dh_uses[o["priv"][0]] += 1
        elif o["op"] == "scrypt" and o["n"] < MIN_SCRYPT_N:
            findings.append({"rule": "weak-scrypt", "key": o["out"][0]})
            bad_keys.add(o["out"][0])
    for (key, _), n in nonces.items():
        if n > 1:
            findings.append({"rule": "nonce-reuse", "key": key})
            bad_keys.add(key)
    for key, cts in per_key.items():
        if len(cts) > 1:
            findings.append({"rule": "one-key-many-messages", "key": key, "messages": len(cts)})
            bad_keys.add(key)
        if "v:" + key in g.constants:
            findings.append({"rule": "hard-coded-key", "key": key})
            bad_keys.add(key)
        if "v:" + key in g.unknown:
            findings.append({"rule": "key-of-unknown-origin", "key": key})
            bad_keys.add(key)
    for key, n in dh_uses.items():
        if n > 1:
            findings.append({"rule": "static-diffie-hellman", "key": key, "uses": n})
    sealed_with: dict[str, set[str]] = defaultdict(set)
    for o in trace.ops:
        if o["op"] == "seal":
            sealed_with["p:" + o["ct"][0]].add(o["key"][0])
    verdict = {uid: READABLE if any(k in bad_keys for p in i.plaintexts for k in sealed_with[p]) else SAFE
               for uid, i in g.items.items()}
    return findings, verdict
