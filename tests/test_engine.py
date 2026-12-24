"""The engine against hand-worked answers and against a separate solver."""

import random
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from evaluation.random_protocols import make_spec, to_trace
from evaluation.solver import verdicts
from evaluation.tiny_protocols import PROTOCOLS
from keyfall import runner
from keyfall.engine import analyze, closure, explain, path_edges, time_after_step
from keyfall.graph import Graph, build
from keyfall.proof import prove

LETTER = {"READABLE": "R", "NOT REACHABLE": ".", "UNKNOWN": "?"}


@pytest.fixture(scope="session")
def tiny_runs():
    def go(name):
        return runner.record([sys.executable, "-m", "evaluation.tiny_protocols", name], quiet=True, cwd=runner.ROOT)

    with ThreadPoolExecutor(6) as pool:
        return dict(zip(PROTOCOLS, pool.map(go, PROTOCOLS)))


def test_there_are_at_least_fifteen_tiny_protocols():
    assert len(PROTOCOLS) >= 15 and all(p.why for p in PROTOCOLS.values())


@pytest.mark.parametrize("name", PROTOCOLS)
def test_tiny_protocol(tiny_runs, name):
    p = PROTOCOLS[name]
    _, g = runner.load(tiny_runs[name])
    a = analyze(g, p.disaster, p.device, time_after_step(g, p.step), active=p.active)
    items = sorted(g.items.values(), key=lambda i: i.t)
    assert "".join(LETTER[a.status[i.uid]] for i in items) == p.expect, p.why
    assert a.healing["state"] == p.healing
    proof = prove(g, a, tiny_runs[name])
    assert proof["ok"], proof["errors"]
    # Gains of an active attacker are never presented as proved.
    assert bool(proof["unproved"]) == (p.active and "." not in p.expect)


def check_spec(spec):
    g = build(to_trace(spec))
    q = spec["question"]
    a = analyze(g, q["disaster"], q["device"], q["t"])
    assert a.status == verdicts(spec)
    for uid, status in a.status.items():
        if status == "READABLE":  # each path must stand on its own
            have = set(a.stolen) | set(g.traffic) | g.public
            for node, edge in path_edges(a.known, "i:" + uid):
                assert edge is not None or node in have
                assert edge is None or all(i in have for i in edge.inputs)
                have.add(node)
            assert explain(g, a, uid)


@settings(max_examples=400, deadline=None)
@given(st.data())
def test_engine_matches_the_brute_force_solver(data):
    def choose(low, high):
        return data.draw(st.integers(low, high))

    check_spec(make_spec(choose, data.draw(st.sampled_from([8, 16, 30]))))


def test_engine_matches_the_solver_on_many_seeded_graphs():
    for seed in range(5000):
        rnd = random.Random(seed)
        check_spec(make_spec(rnd.randint, rnd.choice([12, 25, 40, 80])))


edges = st.lists(st.tuples(st.lists(st.integers(0, 9), min_size=1, max_size=3, unique=True), st.integers(0, 9)), max_size=25)


@settings(max_examples=300, deadline=None)
@given(edges, st.sets(st.integers(0, 9), max_size=4))
def test_costs_are_the_smallest_possible(rules, start):
    """Compare path costs with plain repeated relaxation."""
    g = Graph()
    for n in range(10):
        g.node(str(n))
    for ins, out in rules:
        g.edge("r", [str(i) for i in ins], str(out))
    best = {str(s): 0 for s in start}
    for _ in range(12):
        for e in g.edges:
            if all(i in best for i in e.inputs):
                best[e.output] = min(best.get(e.output, 1 << 60), 1 + sum(best[i] for i in e.inputs))
    assert {n: c for n, (c, _) in closure(g, {str(s) for s in start}).items()} == best


def test_long_ratchets_do_not_overflow():
    g = Graph()
    for i in range(20000):
        g.edge("hmac", [f"k{i}"], f"k{i + 1}")
    known = closure(g, {"k0"})
    assert known["k20000"][0] == 20000 and len(path_edges(known, "k20000")) == 20001
    assert "k0" not in closure(g, {"k1"})  # one-way steps never run backwards


def test_deliberate_faults_are_noticed(tiny_runs):
    """Break the engine on purpose. The real attack or the hand-worked answers must object."""
    from evaluation.faults import FAULTS, disagrees, faulty_verdicts

    noticed = {f: 0 for f in FAULTS}
    for name, p in PROTOCOLS.items():
        if p.active:
            continue
        _, g = runner.load(tiny_runs[name])
        t = time_after_step(g, p.step)
        opened = {r["uid"]: r["opened"] for r in prove(g, analyze(g, p.disaster, p.device, t), tiny_runs[name])["rows"]}
        items = sorted(g.items.values(), key=lambda i: i.t)
        for f in FAULTS:
            said = faulty_verdicts(g, f, [(p.disaster, p.device, t)])[0]
            noticed[f] += sum(disagrees(said[u], was) for u, was in opened.items())
            noticed[f] += sum(LETTER[said[i.uid]] != p.expect[n] for n, i in enumerate(items))
    # Losing Scrypt only matters when the passphrase itself is stolen, which the demo apps cover.
    assert all(n for f, n in noticed.items() if f != "no_scrypt"), noticed
