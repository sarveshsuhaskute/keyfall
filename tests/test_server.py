import re
import time

import pytest
from fastapi.testclient import TestClient

from keyfall.server import HOST, app

client = TestClient(app, headers={"X-KeyFall": "1"})


def wait(job):
    for _ in range(400):
        if job["state"] != "running":
            return job
        time.sleep(0.1)
        job = client.get(f"/api/jobs/{job['id']}").json()
    raise AssertionError("job did not finish")


def test_localhost_only():
    assert HOST == "127.0.0.1"
    assert client.get("/api/runs", headers={"Host": "evil.example"}).status_code == 400
    assert TestClient(app).post("/api/runs", json={"app": "lockchat", "scenario": "group_life"}).status_code == 403


def test_question_proof_and_report(runs):
    q = {"run_id": runs["chat_weak"], "disaster": "stolen_device", "device": "bob", "step": 13}
    assert client.get(f"/api/runs/{q['run_id']}").json()["devices"][-1]["name"] == "server"
    a = client.post("/api/analyze", json=q).json()
    assert a["all"]["readable"] == 19 and a["impersonation"][0]["device"] == "bob"
    assert client.post("/api/prove", json=q).json()["ok"]
    assert client.get(f"/api/runs/{q['run_id']}/graph").json()["edges"]
    html = client.post("/api/report", json=q).text
    assert "19 of 21 items are exposed" in html
    # Self-contained: nothing is loaded from anywhere.
    assert not re.search(r"<script|<link|src=|url\(|@import|https?://", html)


def test_fix_job(runs):
    q = {"run_id": runs["share_rotate"], "disaster": "leaked_server", "device": "vault", "step": 13}
    job = wait(client.post("/api/fix", json=q).json())
    assert job["state"] == "done" and job["result"]["best"]["fixes"] == ["split_recovery"]


@pytest.mark.parametrize("change, code", [({"run_id": "nope"}, 404), ({"run_id": "../x"}, 400), ({"disaster": "x"}, 400),
                                          ({"device": "nobody"}, 400), ({"step": -1}, 422)])
def test_bad_questions_get_clear_errors(runs, change, code):
    q = {"run_id": runs["chat_weak"], "disaster": "stolen_device", "device": "bob", "step": 13, **change}
    r = client.post("/api/analyze", json=q)
    assert r.status_code == code and r.json()["detail"]


def test_report_escapes_text(runs, monkeypatch):
    from keyfall import report, runner

    _, g = runner.load(runs["chat_two"])
    monkeypatch.setattr(next(iter(g.items.values())), "name", "<img onerror=x>")
    html = report.build_report(runs["chat_two"], "stolen_device", "bob", 5)
    assert "<img" not in html and "&lt;img" in html


def test_risk_network_and_packet_endpoints(runs):
    run = runs["chat_two"]
    risk = client.get(f"/api/runs/{run}/riskmap", params={"disaster": "removed_member"}).json()
    assert [r["device"] for r in risk["rows"]] == ["alice", "bob", "carol", "dave"] and len(risk["rows"][0]["cells"]) > 10
    net = client.get(f"/api/runs/{run}/network").json()
    assert net["wire"]["found"] == 0 and net["rows"]
    packets = client.get(f"/api/runs/{run}/pcap")
    assert packets.headers["content-disposition"].endswith('.pcap"') and len(packets.content) > 5000
    assert client.get(f"/api/runs/{run}/riskmap", params={"disaster": "x"}).status_code == 400
    assert client.get("/api/runs/nope/pcap").status_code == 404
    job = wait(client.post(f"/api/runs/{run}/padded").json())
    assert job["state"] == "done" and job["result"]["length_known"] == 0
