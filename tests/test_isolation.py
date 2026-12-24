"""The attacker may use only its own folder. These tests try to break that."""

import ast
import json
import os
import shutil

import pytest
from helpers import ask

from keyfall import paths
from keyfall.proof import ATTACKER, Vault, check, make_bundle, run_attacker


@pytest.fixture
def bundle(runs):
    run = runs["chat_forward"]
    g, a = ask(run, "stolen_device", "bob", 13)
    vault = Vault(run)
    folder = make_bundle(g, a, run, vault)
    yield run, g, a, vault, folder
    shutil.rmtree(folder, ignore_errors=True)


def test_attacker_cannot_open_the_vault_the_trace_or_the_network(bundle):
    run, _, _, _, folder = bundle
    secret_files = sorted(str(p) for p in paths.vault_dir(run).glob("*.jsonl"))[:2]
    targets = [*secret_files, str(paths.vault_dir(run) / "run.key"), str(paths.run_dir(run) / "trace.sqlite"),
               str(paths.run_dir(run) / "capture.jsonl"), os.path.expanduser("~/.zshrc"), "/etc/hosts",
               str(folder / ".." / "run.key"), str(folder / "plan.json")]
    report, isolation = run_attacker(folder, "--probe", *targets)
    assert report[targets[-1]] == "readable"  # its own folder works
    for t in targets[:-1]:
        assert report[t].startswith("blocked"), t
    assert report["network"].startswith("blocked")
    assert report["environment"] == [] and report["modules"] == []
    assert "separate process" in isolation


def test_attacker_code_does_not_import_keyfall():
    names = set()
    for node in ast.walk(ast.parse(ATTACKER.read_text())):
        if isinstance(node, ast.Import):
            names.update(n.name.split(".")[0] for n in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            names.add(node.module.split(".")[0])
    assert names <= {"base64", "hashlib", "json", "os", "sys", "socket", "cryptography"}


def test_the_folder_holds_no_other_key_and_no_plaintext(bundle):
    run, g, a, vault, folder = bundle
    allowed = {vault.node(n) for n in a.stolen} | {vault.node(n) for n in g.traffic if n[2:] in vault.values} \
        | {vault.node(n) for n in g.public if n[2:] in vault.values}
    content = b"".join(p.read_bytes() for p in folder.iterdir()).lower()
    forbidden = [v for v in [*vault.values.values(), *vault.plain.values(), *vault.items.values()]
                 if v not in allowed and len(v) >= 12]
    assert len(forbidden) > 50
    for v in forbidden:
        assert v.hex().encode() not in content
        assert v not in content or v.isascii() and v.lower() not in content


def test_the_plan_alone_is_worthless(bundle):
    """Take the stolen secrets away and the same plan opens nothing."""
    run, g, a, vault, folder = bundle
    with_secrets, _ = run_attacker(folder)
    assert with_secrets["opened"]
    paths.write_private(folder / "stolen.json", "[]")
    without, _ = run_attacker(folder)
    assert without["opened"] == {}


def test_a_wrong_prediction_is_reported_as_an_engine_error(bundle):
    run, g, a, vault, folder = bundle
    result, _ = run_attacker(folder)
    assert check(g, a, result, vault.items)["ok"]
    exposed = next(u for u, s in a.status.items() if s == "READABLE")
    closed = next(u for u, s in a.status.items() if s == "NOT REACHABLE")
    a.status[exposed], a.status[closed] = "NOT REACHABLE", "READABLE"
    report = check(g, a, result, vault.items)
    assert not report["ok"] and len(report["errors"]) == 2
    assert all(e.startswith("ENGINE ERROR") for e in report["errors"])


def test_the_attacker_folder_is_private_and_removed_afterwards(bundle):
    from keyfall.proof import prove

    run, g, a, _, folder = bundle
    assert folder.stat().st_mode & 0o777 == 0o700
    assert all(p.stat().st_mode & 0o077 == 0 for p in folder.iterdir())
    before = set(paths.vault_dir(run).iterdir())
    prove(g, a, run)
    assert set(paths.vault_dir(run).iterdir()) == before


def test_stolen_file_lists_only_what_the_device_held(bundle):
    run, g, a, vault, folder = bundle
    stolen = json.loads((folder / "stolen.json").read_text())
    names = {a.stolen[s["node"]] for s in stolen}
    assert "signing key" in names and not any(n.startswith("message key") for n in names)
