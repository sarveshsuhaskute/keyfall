"""The TLS tunnel, what the traffic shows without keys, the packet file and the risk map."""

import shutil
import struct
import subprocess

import pytest
from helpers import ask, attack

from keyfall import paths, runner
from keyfall.engine import READABLE, analyze, risk_map, time_after_step
from keyfall.pcap import to_pcap
from keyfall.proof import Vault
from keyfall.traffic import analyse_traffic, read_capture, records, streams
from keyfall.view import devices_in_order


def traffic(run):
    return analyse_traffic(runner.load(run)[1], paths.run_dir(run), Vault(run).items)


@pytest.mark.parametrize("name", ["chat_weak", "share_weak", "noise_n"])
def test_the_network_sees_only_tls(runs, name):
    wire = read_capture(paths.run_dir(runs[name]) / "wire.jsonl")
    for stream in streams(wire).values():
        assert stream[0] == 22  # every direction starts with a TLS handshake record
        assert records(stream)[-1][0] == 23  # and ends in encrypted records
    w = traffic(runs[name])["wire"]
    assert w["version"] == "TLS 1.3" and w["searched"] > 10 and w["found"] == 0
    assert w["cipher"].startswith("TLS_") and w["group"] in w["offered"]


def test_the_search_would_find_data_that_was_not_protected(runs, tmp_path):
    """The check on the wire must be able to fail: run it on the unencrypted copy."""
    folder = paths.run_dir(runs["chat_weak"])
    shutil.copy(folder / "capture.jsonl", tmp_path / "capture.jsonl")
    shutil.copy(folder / "capture.jsonl", tmp_path / "wire.jsonl")
    leaked = analyse_traffic(runner.load(runs["chat_weak"])[1], tmp_path)["wire"]
    assert leaked["found"] > 50


def test_tls_hides_content_but_not_size_and_padding_hides_size(runs):
    plain, padded = traffic(runs["chat_weak"]), traffic(runs["chat_padded"])
    assert plain["wire"]["sizes_learned"] == plain["wire"]["of"]
    assert plain["length_known"] == plain["messages"] and plain["size_classes"] > 5
    assert padded["messages"] == plain["messages"]
    assert padded["length_known"] == 0 and padded["size_classes"] == 1 and padded["unique_sizes"] == 0


def test_padding_changes_no_answer(runs):
    """A copy of a padded message in a backup was once missed. Both runs must answer alike."""
    plain, padded = runner.load(runs["chat_weak"])[1], runner.load(runs["chat_padded"])[1]
    questions = [("broken_x25519", None)]
    for d in devices_in_order(plain):
        questions += [("leaked_server", d["name"])] if d["role"] == "server" else [
            ("stolen_device", d["name"]), ("removed_member", d["name"])]
    for q in questions:
        for step in (7, 27):
            answers = []
            for g in (plain, padded):
                a = analyze(g, *q, time_after_step(g, step))
                answers.append([a.status[i.uid] for i in sorted(g.items.values(), key=lambda i: i.t)])
            assert answers[0] == answers[1], (q, step)
    g, a = ask(runs["chat_padded"], "leaked_server", "server")
    assert len(attack(runs["chat_padded"], g, a)) == 4  # both backups and the two pinned messages


def test_noise_one_way_has_no_forward_secrecy_and_xx_has(runs):
    # Step 4 is just after session 1 closed, step 7 is in the middle of session 2.
    for name, step, expected in (("noise_n", 4, 6), ("noise_xx", 4, 0), ("noise_xx", 7, 2)):
        g, a = ask(runs[name], "leaked_server", "gateway", step)
        assert not g.unknown.keys() & {e.inputs[0] for e in g.edges if e.rule == "decrypt"} and not g.warnings
        assert list(a.status.values()).count(READABLE) == expected == len(attack(runs[name], g, a))


def test_packet_file_holds_the_same_bytes(runs):
    wire_file = paths.run_dir(runs["chat_weak"]) / "wire.jsonl"
    data = to_pcap(wire_file)
    assert struct.unpack("<IHH", data[:8]) == (0xA1B2C3D4, 2, 4)
    at, payload = 24, {}
    while at < len(data):
        size = struct.unpack("<I", data[at + 8: at + 12])[0]
        packet = data[at + 16: at + 16 + size]
        ports = struct.unpack("!HH", packet[20:24])
        payload[ports] = payload.get(ports, b"") + packet[40:]
        at += 16 + size
    for (conn, direction), stream in streams(read_capture(wire_file)).items():
        ports = (49152 + conn, 443) if direction == "to_server" else (443, 49152 + conn)
        assert payload[ports] == stream


@pytest.mark.skipif(not shutil.which("tcpdump"), reason="tcpdump is not installed")
def test_tcpdump_reads_the_packet_file(runs, tmp_path):
    f = tmp_path / "x.pcap"
    f.write_bytes(to_pcap(paths.run_dir(runs["chat_weak"]) / "wire.jsonl"))
    r = subprocess.run(["tcpdump", "-nn", "-v", "-r", str(f)], capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.count("(correct)") > 200 and "incorrect" not in r.stdout


def test_risk_map_is_the_same_question_asked_at_every_moment(runs):
    _, g = runner.load(runs["chat_fresh"])
    risk = risk_map(g, "stolen_device", ["bob", "erin"])
    for row in risk["rows"]:
        for cell in row["cells"][::5]:
            a = analyze(g, "stolen_device", row["device"], time_after_step(g, cell["step"]))
            assert cell["readable"] == list(a.status.values()).count(READABLE)
    assert risk["worst"]["exposed"] == max(c["readable"] + c["unknown"] for r in risk["rows"] for c in r["cells"])
