"""Tables (Markdown) and charts (SVG) made from the measured summary."""

from __future__ import annotations

import json
from pathlib import Path

INK, SOFT, GRID = "#14213d", "#4c5a75", "#e2e8f2"
# One color per tool, always in the same order. Checked for color-blind separation.
COLORS = {"KeyFall": "#257de0", "Time ignored": "#f47230", "Rule checker": "#00b894"}


def is_noise(call: dict) -> bool:
    """A difference under 5% of a slow call cannot be told apart from normal variation."""
    return abs(call["added_us"]) < 0.05 * call["plain_us"]


def write_tables(s: dict, out: Path) -> None:
    def pct(a: int, b: int) -> str:
        # Never round a near miss up to 100%.
        return "-" if not b else "100%" if a == b else f"{min(99.99, 100 * a / b):.2f}%"

    lines = ["# Measured results", "",
             f"Made on {s['made']} with {s['machine']}." + (" Quick run." if s["quick"] else ""), "",
             "Truth comes from hand-worked answers (tiny protocols), a separate brute-force solver (random graphs) "
             "and the real attack (demo apps).", "",
             "| Test set | Cases | Tool | Items | Correct | Missed exposures | False exposures | Unsure | Called safe but unknown |",
             "|---|---:|---|---:|---:|---:|---:|---:|---:|"]
    for name, tools in s["scores"].items():
        for tool, c in tools.items():
            lines.append(f"| {name} | {s['cases'][name]:,} | {tool} | {c['items']:,} | {c['correct']:,} ({pct(c['correct'], c['items'])}) "
                         f"| {c['missed']:,} | {c['false']:,} | {c['unsure']:,} | {c['other']:,} |")
    lines += ["", f"Healing result correct in {s['healing_correct']} of {s['cases']['Tiny protocols']} tiny protocols. "
              f"Mismatches between prediction and real attack: {s['proof_mismatches']}.", "",
              f"{s['prediction_only']} items of the active attacker are predictions only. No real attack was run for them.", "",
              "## Would a broken engine be noticed?", "",
              "Each fault was put into the engine on purpose. The numbers are items where a check raised the alarm.", "",
              "| Fault | Real attack | Hand-worked answers |", "|---|---:|---:|",
              *(f"| {f['what']} | {f['noticed_by_attack']:,} | {f['noticed_by_answers']:,} |" for f in s["faults"]), "",
              "## An external linter on the same apps", "",
              "Bandit reads the source code of the weak demo apps.", "",
              "| App | All findings | About cryptography | Bandit tests |", "|---|---:|---:|---|",
              *(f"| {x['app']} | {x['all_findings']} | {x['crypto_findings']} | {x['tests'] or '-'} |" for x in s["linter"]), "",
              "## What the traffic shows without any key", "",
              "Measured on the network (TLS 1.3 records) and at the server, after TLS. 'Visible' counts pieces of app data "
              "found unencrypted on the wire.", "",
              "| App | Key exchange | App data visible on the wire | Item sizes learned on the wire | Exact message lengths at the server | Different sizes |",
              "|---|---|---:|---:|---:|---:|",
              *(f"| {n['app']} | {n['key_exchange']} | {n['visible_on_wire']} of {n['app_data_searched']} | "
                f"{n['sizes_learned_on_wire']} of {n['items']} | {n['exact_length_at_server']} of {n['messages']} | {n['different_sizes']} |"
                for n in s["network"]), "",
              "## Recording overhead per call", "", "Median time of one call in the best of several rounds.", "",
              "| Operation | Plain (µs) | Recorded (µs) | Added (µs) |", "|---|---:|---:|---:|"]
    lines += [f"| {c['operation']} | {c['plain_us']:,} | {c['recorded_us']:,} | {c['added_us']:,}{' (within timing noise)' if is_noise(c) else ''} |" for c in s["calls"]]
    lines += ["", "## Whole scenarios", "", "Median wall-clock time, including starting all processes. "
              "The recorded runs also start the relay and the TLS tunnel.", "", "| App | Plain (s) | Recorded (s) | Added |", "|---|---:|---:|---:|"]
    lines += [f"| {a} | {t['plain']} | {t['recorded']} | {pct(t['recorded'] - t['plain'], t['plain'])} |" for a, t in s["apps"].items()]
    lines += ["", "## Analysis time and graph size", "", "A synthetic ratchet chat of growing length.", "",
              "| Messages | Nodes | Edges | Build graph (ms) | Answer one question (ms) |", "|---:|---:|---:|---:|---:|"]
    lines += [f"| {r['messages']:,} | {r['nodes']:,} | {r['edges']:,} | {r['build_ms']:,} | {r['analyze_ms']:,} |" for r in s["scaling"]]
    lines += ["", "Demo app graphs, smallest to largest over all sets of fixes:", "",
              "| App | Recorded steps | Nodes | Edges | Relay messages |", "|---|---:|---:|---:|---:|"]
    lines += [f"| {a} | " + " | ".join(f"{g[k][0]:,} to {g[k][1]:,}" for k in ("recorded_steps", "nodes", "edges", "messages")) + " |"
              for a, g in sorted(s["graph_sizes"].items())]
    (out / "RESULTS.md").write_text("\n".join(lines) + "\n")


def _plain(ax) -> None:
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(length=0, colors=SOFT)
    ax.set_axisbelow(True)


def draw(s: dict, out: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"font.size": 11, "text.color": INK, "axes.labelcolor": SOFT, "svg.fonttype": "none",
                         "svg.hashsalt": "keyfall", "font.family": "sans-serif"})

    # Chart 1: wrong answers per tool. Share of items, one panel per kind of mistake.
    sets = list(s["scores"])
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.4), sharey=True, layout="constrained")
    for ax, (key, title) in zip(axes, (("missed", "Missed exposures"), ("false", "False exposures"))):
        for n, tool in enumerate(COLORS):
            y = [i + (n - 1) * 0.26 for i in range(len(sets))]
            v = [100 * s["scores"][x][tool][key] / s["scores"][x][tool]["items"] for x in sets]
            ax.barh(y, v, height=0.23, color=COLORS[tool], label=tool)
            for a, b in zip(y, v):
                ax.text(b + 0.6, a, "0" if b == 0 else f"{b:.1f}%", va="center", fontsize=10, color=INK)
        ax.set_yticks(range(len(sets)), sets, color=INK)
        ax.set_title(title, loc="left", fontsize=12, fontweight="bold")
        ax.set_xlabel("percent of all items")
        ax.set_xlim(0, max(12, ax.get_xlim()[1] * 1.15))
        ax.xaxis.grid(True, color=GRID)
        _plain(ax)
    axes[0].invert_yaxis()
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="outside upper left", ncols=3, frameon=False)
    fig.savefig(out / "accuracy.svg", metadata={"Date": None})
    plt.close(fig)

    # Chart 2: added time per call.
    calls = sorted(s["calls"], key=lambda c: c["added_us"])
    fig, ax = plt.subplots(figsize=(9, 3.9), layout="constrained")
    ax.barh([c["operation"] for c in calls], [0 if is_noise(c) else c["added_us"] for c in calls], height=0.6, color=COLORS["KeyFall"])
    for i, c in enumerate(calls):
        ax.text(max(c["added_us"], 0) + 4, i, ("within timing noise" if is_noise(c) else f"+{c['added_us']:.0f} µs") + f"  (plain call: {c['plain_us']:,.0f} µs)", va="center", fontsize=10)
    ax.set_xlim(0, max(c["added_us"] for c in calls if not is_noise(c)) * 1.6)
    ax.set_xlabel("microseconds added to one call by the recorder (median)")
    ax.xaxis.grid(True, color=GRID)
    _plain(ax)
    fig.savefig(out / "overhead.svg", metadata={"Date": None})
    plt.close(fig)

    # Chart 3: how long an answer takes as the chat grows.
    fig, ax = plt.subplots(figsize=(9, 3.9), layout="constrained")
    x = [r["messages"] for r in s["scaling"]]
    for key, label, tool, up in (("build_ms", "build the graph", "Time ignored", 6), ("analyze_ms", "answer one question", "KeyFall", -8)):
        ax.plot(x, [r[key] for r in s["scaling"]], color=COLORS[tool], marker="o", linewidth=2, markersize=7)
        ax.annotate(label, (x[-1], s["scaling"][-1][key]), xytext=(10, up), textcoords="offset points", va="center", color=INK)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks(x, [f"{v:,}" for v in x])
    ax.minorticks_off()
    ax.set_xlim(x[0] * 0.8, x[-1] * 3)
    ax.set_xlabel("messages in the chat (log scale)")
    ax.set_ylabel("milliseconds (log scale)")
    ax.yaxis.grid(True, color=GRID)
    _plain(ax)
    fig.savefig(out / "scaling.svg", metadata={"Date": None})
    plt.close(fig)


if __name__ == "__main__":
    folder = Path(__file__).parent / "results"
    data = json.loads((folder / "summary.json").read_text())
    write_tables(data, folder)
    draw(data, folder)
