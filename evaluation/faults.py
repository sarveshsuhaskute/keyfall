"""Would we notice if the engine were wrong?

A perfect score means little if the checks cannot fail. So we break the engine on purpose, one
fault at a time, and count how often each check notices:

  attack   the real attacker reads something the broken engine called safe, or cannot read
           something it called readable
  answers  the hand-worked answers of the tiny protocols differ

The attacker always works from the healthy recording, so it does not share the fault.
"""

from __future__ import annotations

import copy
from typing import Callable

from keyfall.engine import READABLE, SAFE, UNKNOWN, analyze
from keyfall.graph import Graph


def _without(*rules: str) -> Callable[[Graph], None]:
    def change(g: Graph) -> None:
        g.edges = [e for e in g.edges if e.rule not in rules]

    return change


def _reverse_kdf(g: Graph) -> None:
    for e in list(g.edges):
        if e.rule in ("hkdf", "hmac", "scrypt", "hash") and e.inputs:
            g.edge("hkdf", [e.output], e.inputs[0])


def _one_input_is_enough(g: Graph) -> None:
    for e in list(g.edges):
        if len(e.inputs) > 1 and not e.needs_broken:
            g.edge(e.rule, e.inputs[:1], e.output, params=e.params)


def _never_delete(g: Graph) -> None:
    # Give every stored value its own slot, so nothing is overwritten or deleted.
    g.holdings = [(t, d, op, f"{name}#{n}", nodes) for n, (t, d, op, name, nodes) in enumerate(g.holdings) if op == "store"]


def _forget_storage(g: Graph) -> None:
    g.holdings = [h if h[2] == "delete" else (*h[:4], ()) for h in g.holdings]


def _ignore_traffic(g: Graph) -> None:
    g.traffic = {}


# name -> (what is broken, change to the graph, change to a verdict)
same = lambda status: status  # noqa: E731
FAULTS: dict[str, tuple[str, Callable, Callable]] = {
    "no_dh": ("Diffie-Hellman rule missing", _without("dh"), same),
    "no_kem": ("ML-KEM rule missing", _without("decapsulate"), same),
    "no_hkdf": ("HKDF rule missing", _without("hkdf", "hkdf_extract", "hkdf_expand"), same),
    "no_hmac": ("HMAC rule missing", _without("hmac"), same),
    "no_scrypt": ("Scrypt rule missing", _without("scrypt"), same),
    "no_decrypt": ("Decrypt rule missing", _without("decrypt"), same),
    "no_extract": ("Keys inside messages not followed", _without("extract"), same),
    "no_break": ("Broken X25519 has no effect", _without("break_x25519"), same),
    "backwards": ("One-way steps also run backwards", _reverse_kdf, same),
    "one_input": ("One input is enough for every step", _one_input_is_enough, same),
    "never_delete": ("Deleted keys are still counted", _never_delete, same),
    "forget_storage": ("Stolen device counts as empty", _forget_storage, same),
    "no_traffic": ("Captured traffic is ignored", _ignore_traffic, same),
    "unknown_is_safe": ("UNKNOWN is reported as safe", lambda g: None, lambda s: SAFE if s == UNKNOWN else s),
}


def faulty_verdicts(g: Graph, fault: str, questions: list[tuple]) -> list[dict[str, str]]:
    """The answers a broken engine would give to each (disaster, device, time)."""
    _, change, verdict = FAULTS[fault]
    broken = copy.copy(g)
    broken.edges, broken.into = list(g.edges), {k: list(v) for k, v in g.into.items()}
    broken.nodes, broken._edge_keys = dict(g.nodes), set(g._edge_keys)
    from collections import defaultdict

    broken.into = defaultdict(list, broken.into)
    change(broken)
    return [{uid: verdict(s) for uid, s in analyze(broken, *q).status.items()} for q in questions]


def disagrees(said: str, opened: bool) -> bool:
    """Would the proof have raised an ENGINE ERROR?"""
    return (said == READABLE and not opened) or (said == SAFE and opened)
