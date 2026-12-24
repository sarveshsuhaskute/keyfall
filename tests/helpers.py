from keyfall import runner
from keyfall.engine import analyze, steps_of, time_after_step
from keyfall.proof import prove


def ask(run_id, disaster, device=None, step=None):
    """Analyze one disaster. Returns (graph, analysis)."""
    _, g = runner.load(run_id)
    step = len(steps_of(g)) - 1 if step is None else step
    return g, analyze(g, disaster, device, time_after_step(g, step))


def split(g, a, kind=None):
    """Item statuses before and after the theft."""
    items = sorted((i for i in g.items.values() if kind in (None, i.kind)), key=lambda i: i.t)
    return ([a.status[i.uid] for i in items if i.t <= a.t], [a.status[i.uid] for i in items if i.t > a.t])


def attack(run_id, g, a):
    """Run the real attack and require that it agrees. Returns the names it could read."""
    p = prove(g, a, run_id)
    assert p["ok"], p["errors"]
    return {r["name"] for r in p["rows"] if r["opened"]}
