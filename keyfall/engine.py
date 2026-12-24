"""The exposure engine: everything an attacker can work out, and the story of how.

`closure` applies the rules until nothing new appears. It runs twice per question:
  1. with what the attacker surely has            -> READABLE
  2. also assuming every value of unknown origin  -> anything extra is UNKNOWN
Whatever is in neither is NOT REACHABLE under these rules. That is not a proof of security.
"""

from __future__ import annotations

import heapq
from collections import defaultdict
from dataclasses import dataclass, field

from .graph import Edge, Graph

READABLE, SAFE, UNKNOWN = "READABLE", "NOT REACHABLE", "UNKNOWN"

DISASTERS = {
    "stolen_device": "Stolen phone",
    "removed_member": "Removed member",
    "leaked_server": "Leaked server",
    "broken_x25519": "Broken algorithm (X25519)",
}


def closure(g: Graph, start, broken: bool = False, allow_opaque: bool = False) -> dict[str, tuple[int, Edge | None]]:
    """All nodes that can be derived from `start`, each with its cost and last step.

    This is Dijkstra's algorithm extended to hypergraphs (Knuth, 1977): a step is ready
    once all of its inputs are known, and the cheapest ready result is settled first.
    The cost is 1 plus the cost of the inputs, so an input used twice is counted twice.
    """
    waiting: dict[int, int] = {}
    uses: dict[str, list[int]] = defaultdict(list)
    for i, e in enumerate(g.edges):
        if (e.needs_broken and not broken) or (e.opaque and not allow_opaque):
            continue
        waiting[i] = len(e.inputs)
        for n in e.inputs:
            uses[n].append(i)
    known: dict[str, tuple[int, Edge | None]] = {}
    total: dict[int, int] = defaultdict(int)
    heap: list[tuple[int, int, str, Edge | None]] = [(0, k, n, None) for k, n in enumerate(sorted(start))]
    tick = len(heap)  # keeps the order fixed when costs are equal
    for i, w in waiting.items():
        if w == 0:
            heap.append((1, tick, g.edges[i].output, g.edges[i]))
            tick += 1
    heapq.heapify(heap)
    while heap:
        cost, _, n, via = heapq.heappop(heap)
        if n in known:
            continue
        known[n] = (cost, via)
        for i in uses[n]:
            waiting[i] -= 1
            total[i] += cost
            if waiting[i] == 0 and g.edges[i].output not in known:
                tick += 1
                heapq.heappush(heap, (1 + total[i], tick, g.edges[i].output, g.edges[i]))
    return known


def held(g: Graph, device: str, t: int) -> dict[str, str]:
    """What the device holds at time t: node -> the name it is stored under."""
    slots: dict[str, tuple[str, ...]] = {}
    for when, dev, op, name, nodes in g.holdings:
        if dev != device or when > t:
            continue
        if op == "store":
            slots[name] = nodes
        else:
            slots.pop(name, None)
    if not g.devices.get(device, {}).get("stores"):
        return {n: g.nodes[n].label for when, dev, n in g.touched
                if dev == device and when <= t and g.nodes[n].kind not in ("public key", "ciphertext")}
    return {n: name for name, nodes in slots.items() for n in nodes}


def ever_held(g: Graph, device: str, t: int) -> dict[str, str]:
    """Everything the device stored or handled up to time t, including what it later deleted."""
    out = {n: g.nodes[n].label for when, dev, n in g.touched
           if dev == device and when <= t and g.nodes[n].kind not in ("public key", "ciphertext")}
    out.update({n: name for when, dev, op, name, nodes in g.holdings
                if dev == device and when <= t and op == "store" for n in nodes})
    return out


@dataclass
class Analysis:
    disaster: str
    device: str | None
    t: int
    status: dict[str, str]  # item uid -> READABLE / NOT REACHABLE / UNKNOWN
    known: dict[str, tuple[int, Edge | None]]
    maybe: dict[str, tuple[int, Edge | None]]
    stolen: dict[str, str]
    healing: dict
    impersonation: list[dict]
    warnings: list[str] = field(default_factory=list)
    active: bool = False  # does the attacker also send messages after the theft?
    swapped: dict[str, str] = field(default_factory=dict)  # secrets gained by joining a key exchange
    views: dict[str, dict] = field(default_factory=dict)  # item uid -> the search that reached it, if special

    @property
    def broken(self) -> bool:
        return self.disaster == "broken_x25519"


def analyze(g: Graph, disaster: str, device: str | None, t: int, ignore_time: bool = False,
            active: bool = False) -> Analysis:
    """Work out the full result of one disaster at time t (nanoseconds since the run began).

    active=True: after stealing a device, the attacker also takes part in new key exchanges in
    its owner's name. See _join_exchanges.

    ignore_time is only for the evaluation baseline: it pretends every secret is kept forever.
    """
    if disaster not in DISASTERS:
        raise ValueError(f"unknown disaster: {disaster}")
    if active and disaster != "stolen_device":
        raise ValueError("The active attacker is only available for a stolen device.")
    broken = disaster == "broken_x25519"
    stolen: dict[str, str] = {}
    if not broken:
        if device not in g.devices:
            raise ValueError(f"unknown device: {device}")
        if ignore_time and disaster == "removed_member":
            stolen = ever_held(g, device, 1 << 62)
        elif ignore_time:
            stolen = {n: name for _, dev, op, name, nodes in g.holdings
                      if dev == device and op == "store" for n in nodes} or held(g, device, 1 << 62)
        elif disaster == "removed_member":
            stolen = ever_held(g, device, t)
        else:
            stolen = held(g, device, t)

    start = set(g.traffic) | g.public | set(stolen)
    known = closure(g, start, broken)
    impersonation = _impersonation(g, known, device, t)
    swapped: dict[str, str] = {}
    private_views: list[tuple[str, set[str], set[str]]] = []
    unsure: set[str] = set()
    if g.unclear & set(stolen):
        # The thief has something we cannot read into. It may hold any key this device ever had.
        unsure |= set(ever_held(g, device, t))
    warnings = list(g.warnings)
    if active:
        swapped, perhaps_swapped, private_views = _join_exchanges(g, known, device, t)
        known = closure(g, start | set(swapped), broken)
        unsure |= perhaps_swapped
        if perhaps_swapped or any(u for _, _, u in private_views):
            warnings.append("Some public keys were used without a signature that KeyFall could see. An active attacker "
                            "may be able to replace them, so data behind them is shown as UNKNOWN at best.")
    maybe = closure(g, start | set(swapped) | unsure | set(g.unknown), broken, allow_opaque=True)
    status, views = {}, {}
    for uid in g.items:
        node = "i:" + uid
        status[uid] = READABLE if node in known else UNKNOWN if node in maybe else SAFE
    for dev, sure, perhaps in private_views:
        # Only this device was fooled, so only what it encrypts itself is at risk.
        own = [i for i in g.items.values() if i.device == dev and i.t > t and status[i.uid] != READABLE]
        if not own:
            continue
        base = start | set(swapped) | sure
        for found, verdict in ((closure(g, base, broken), READABLE),
                               (closure(g, base | unsure | perhaps | set(g.unknown), broken, True), UNKNOWN)):
            for i in own:
                if "i:" + i.uid in found and (verdict == READABLE or status[i.uid] == SAFE):
                    status[i.uid], views[i.uid] = verdict, found
        swapped = {**swapped, **{n: f"Send {dev} a new key in {device}'s name, signed with the stolen signing key. "
                                    f"The attacker then shares {g.nodes[n].label} with {dev}." for n in sure}}
    return Analysis(disaster, None if broken else device, t, status, known, maybe, stolen,
                    _healing(g, status, known, t), impersonation, warnings, active, swapped, views)


def _join_exchanges(g: Graph, known: dict, device: str | None, t: int):
    """What an active attacker gains from key exchanges after the theft.

    The attacker can replace a public key if it can also forge everything that vouched for it.
    We saw what each device checked before it used the key: signatures and authenticated
    ciphertexts. There are two cases for a device D that takes part in an exchange:

      D encrypts with the result: D sends a real secret straight to the attacker.
      D only decrypts with it:    D accepts a secret chosen by the attacker. That fools D alone,
                                  so it puts only D's own later messages at risk.

    A key that nothing vouched for may have been checked in a way we cannot see: unsure.
    Returns (sure secrets with reasons, unsure secrets, [(device, sure, unsure), ...]).
    """
    swapped: dict[str, str] = {}
    unsure: set[str] = set()
    fooled: dict[str, tuple[set[str], set[str]]] = {}
    steps = ("hkdf", "hkdf_extract", "hkdf_expand", "hmac", "hash", "concat", "xor", "extract", "opaque")
    onward: dict[str, list[str]] = defaultdict(list)
    for e in g.edges:
        if e.rule in steps and not e.inputs[0].startswith("p:"):
            for i in e.inputs:
                onward[i].append(e.output)
    for x in g.exchanges:
        if x["t"] <= t or x["device"] == device:
            continue
        guards = [g.signers.get("v:" + n, "v:" + n) if kind == "sign" else "v:" + n for kind, n in x["guards"]]
        if guards and not all(n in known for n in guards):
            continue  # something the attacker cannot forge protects this key
        reach, todo = {x["out"]}, [x["out"]]
        while todo:
            for n in onward[todo.pop()]:
                if n not in reach:
                    reach.add(n)
                    todo.append(n)
        users = set().union(*(g.sealers.get(n, set()) for n in reach))
        if x["device"] in users:
            if guards:
                swapped[x["out"]] = (f"Give {x['device']} the attacker's own public key in {device}'s name, signed with "
                                     f"the stolen signing key. The attacker then shares {g.nodes[x['out']].label}.")
            else:
                unsure.add(x["out"])
        else:
            fooled.setdefault(x["device"], (set(), set()))[0 if guards else 1].add(x["out"])
    return swapped, unsure, [(dev, sure, perhaps) for dev, (sure, perhaps) in fooled.items()]


def _healing(g: Graph, status: dict[str, str], known: dict, t: int) -> dict:
    """The first moment after which new data is not reachable."""
    later = sorted((i for i in g.items.values() if i.t > t), key=lambda i: i.t)
    if not later:
        return {"state": "no_data", "text": "Nothing new was sent after this moment, so healing cannot be judged."}
    bad = [i for i in later if status[i.uid] != SAFE]
    if not bad:
        return {"state": "immediate", "at": t, "after_ns": 0, "items_exposed": 0,
                "text": "At once: nothing sent after this moment is reachable."}
    after = [i for i in later if i.t > bad[-1].t and status[i.uid] == SAFE]
    if not after:
        kind = "unknown" if status[later[-1].uid] == UNKNOWN else "never"
        return {"state": kind, "items_exposed": len(bad),
                "text": "Never in this run: the last data sent is still exposed." if kind == "never" else
                "Unknown: the last data sent depends on a value of unknown origin."}
    # The app heals when the first secret the attacker lacks comes into being.
    chain = g.ancestors(p for p in after[0].plaintexts) if after[0].plaintexts else set()
    fresh = [g.nodes[n].t for n in chain
             if n not in known and g.nodes[n].t > bad[-1].t and g.nodes[n].t <= after[0].t]
    at = min(fresh, default=after[0].t)
    return {"state": "healed", "at": at, "after_ns": at - t, "items_exposed": len(bad),
            "first_safe": after[0].uid,
            "text": f"{(at - t) / 1e9:.2f} seconds after the theft, once {len(bad)} more "
                    f"{'item was' if len(bad) == 1 else 'items were'} exposed."}


def _impersonation(g: Graph, known: dict, device: str | None, t: int) -> list[dict]:
    """Whose signing keys does the attacker have? This is separate from reading data."""
    out = []
    for node, owner in g.signing.items():
        if node in known and g.nodes[node].t <= t:
            out.append({"device": owner, "node": node,
                        "text": f"The attacker has {owner}'s signing key and can send messages that look like "
                                f"they come from {owner}, until {owner} replaces that key."})
    return out


# ---- explaining a result in plain English ----------------------------------------------------


def path_edges(known: dict, target: str) -> list[tuple[str, Edge | None]]:
    """The derivation of `target`, inputs first, each value once."""
    order: list[tuple[str, Edge | None]] = []
    done: set[str] = set()
    stack = [(target, False)]
    while stack:  # iterative, because ratchet chains can be thousands of steps long
        n, ready = stack.pop()
        if n in done:
            continue
        edge = known[n][1]
        if ready or edge is None:
            done.add(n)
            order.append((n, edge))
            continue
        stack.append((n, True))
        stack.extend((i, False) for i in reversed(edge.inputs) if i not in done)
    return order


def explain(g: Graph, a: Analysis, uid: str) -> list[dict]:
    """The path to an item as numbered sentences. Empty if the item is not reachable."""
    target = "i:" + uid
    known = a.views.get(uid) or (a.known if target in a.known else a.maybe if target in a.maybe else None)
    if known is None:
        return []
    steps = []
    for n, e in path_edges(known, target):
        text = _step_text(g, a, n, e, uid)
        if text is None:
            continue
        steps.append({"node": n, "rule": e.rule if e else "start", "text": text, "t": g.nodes[n].t,
                      "inputs": list(e.inputs) if e else [], "uncertain": n in g.unknown or bool(e and e.opaque)})
    return steps


def _q(g: Graph, n: str) -> str:
    label = g.nodes[n].label
    return label if label.startswith(("a ", "an ", "the ")) or "'s " in label else f'"{label}"'


def _step_text(g: Graph, a: Analysis, n: str, e: Edge | None, uid: str) -> str | None:
    name = _q(g, n)
    if e is None:
        if n in a.swapped:
            return a.swapped[n]
        if n in a.stolen:
            if a.disaster == "removed_member":
                return f"Use {name}, which {a.device} had before being removed."
            return f"Take {name} from {a.device}, which held it when it was stolen."
        if n in g.traffic:
            what = "the ciphertext" if g.nodes[n].kind == "ciphertext" else "the public key" \
                if g.nodes[n].kind == "public key" else name
            return f"Copy {what} from captured message {g.traffic[n]['msg']}."
        if n in g.constants:
            return f"Read {name}: anyone who has the app can read it."
        if n in g.unknown:
            return f"Unknown: we cannot say whether the attacker has {name}. {g.unknown[n]}."
        return None  # an ordinary public parameter
    ins = [_q(g, i) for i in e.inputs]
    if e.rule == "dh":
        return f"Combine {ins[0]} with {ins[1]} using X25519. This gives {name}."
    if e.rule == "decapsulate":
        return f"Open captured ML-KEM data with {ins[0]}. This gives {name}."
    if e.rule == "break_x25519":
        return f"X25519 is broken, so turn {ins[0]} back into {name}."
    if e.rule in ("hkdf", "hkdf_extract", "hkdf_expand", "hmac", "scrypt", "hash"):
        how = {"hmac": "HMAC", "scrypt": "Scrypt", "hash": "a hash"}.get(e.rule, "HKDF")
        secret_ins = [_q(g, i) for i in e.inputs if i not in g.constants] or ins
        return f"Run {how} on {' and '.join(secret_ins)}. This gives {name}."
    if e.rule == "decrypt":
        return f"Decrypt captured data with {ins[0]}. This gives {name}."
    if e.rule == "extract":
        return f"Cut {name} out of {ins[0]}."
    if e.rule in ("concat", "xor"):
        return f"{'Join' if e.rule == 'concat' else 'XOR'} {' and '.join(ins)}. This gives {name}."
    if e.rule == "opaque":
        return f"The app says {name} comes from {' and '.join(ins)} ({e.params['reason']}), but KeyFall cannot repeat this."
    if e.rule == "load_key":
        return f"Load {name} from {ins[0]}."
    if e.rule == "public_key":
        return f"Work out {name} from {ins[0]}."
    if e.rule == "read":
        return f'Read "{g.items[uid].name}".' if n == "i:" + uid else None
    return None  # same_bytes needs no words


# ---- a summary for the dashboard, the command line and the report -------------------------------


def steps_of(g: Graph) -> list[dict]:
    """The scenario's step markers, used as the timeline's scale.

    An app without step markers gets one step per reported item or event instead.
    """
    marks = [(e["t"], e["label"]) for e in g.events if e["kind"] == "step"]
    if not marks:
        marks = sorted([(i.t, i.name) for i in g.items.values()] +
                       [(e["t"], e["label"] or e["kind"]) for e in g.events])
        marks = [(0, "Start"), *((t - 1, label) for t, label in marks)]
    return [{"n": i, "t": t, "label": label} for i, (t, label) in enumerate(marks)]


def time_after_step(g: Graph, step: int) -> int:
    """The moment just before the next step starts, so everything in `step` has happened."""
    steps = steps_of(g)
    step = max(0, min(step, len(steps) - 1))
    if step + 1 < len(steps):
        return steps[step + 1]["t"] - 1
    return max((n.t for n in g.nodes.values()), default=0) + 1_000_000_000


def step_at(g: Graph, t: int) -> int:
    return max((s["n"] for s in steps_of(g) if s["t"] <= t), default=0)


def risk_map(g: Graph, disaster: str, devices: list[str], active: bool = False) -> dict:
    """Ask the question at every moment for every device: how much is exposed if it happens then?"""
    steps = steps_of(g)
    rows = []
    for device in (devices if disaster != "broken_x25519" else [None]):
        cells = []
        for s in steps:
            a = analyze(g, disaster, device, time_after_step(g, s["n"]), active=active)
            found = list(a.status.values())
            cells.append({"step": s["n"], "readable": found.count(READABLE), "unknown": found.count(UNKNOWN)})
        rows.append({"device": device, "cells": cells})
    worst = max(((c["readable"] + c["unknown"], r["device"], c["step"]) for r in rows for c in r["cells"]),
                key=lambda x: x[0], default=(0, None, 0))
    return {"disaster": disaster, "total": len(g.items), "steps": steps, "rows": rows, "active": active,
            "worst": {"exposed": worst[0], "device": worst[1], "step": worst[2]}}


def summary(g: Graph, a: Analysis, with_paths: bool = True) -> dict:
    items = []
    for i in sorted(g.items.values(), key=lambda i: i.t):
        items.append({"uid": i.uid, "name": i.name, "kind": i.kind, "t": i.t, "device": i.device,
                      "size": i.size, "status": a.status[i.uid], "when": "past" if i.t <= a.t else "future",
                      "path": explain(g, a, i.uid) if with_paths else []})

    def count(rows):
        return {"total": len(rows), "readable": sum(r["status"] == READABLE for r in rows),
                "unknown": sum(r["status"] == UNKNOWN for r in rows),
                "safe": sum(r["status"] == SAFE for r in rows)}

    return {
        "disaster": a.disaster, "disaster_name": DISASTERS[a.disaster], "device": a.device, "t": a.t, "active": a.active,
        "items": items, "all": count(items),
        "past": count([i for i in items if i["when"] == "past"]),
        "future": count([i for i in items if i["when"] == "future"]),
        "healing": a.healing, "impersonation": a.impersonation, "warnings": a.warnings,
        "stolen": sorted({name for n, name in a.stolen.items() if g.nodes[n].kind not in ("ciphertext", "public key")}),
        "assumption": ("This attacker also sends messages in the owner's name after the theft. "
                       if a.active else "Healing time assumes the attacker only listens after the theft. ") + "NOT REACHABLE means not "
                      "reachable under KeyFall's rules. It is not a proof of security.",
    }
