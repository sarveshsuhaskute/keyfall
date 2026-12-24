"""The demo apps must behave as the project claims, in prediction and in the real attack."""

import re
from pathlib import Path

import pytest
from helpers import ask, attack, split

from keyfall import runner
from keyfall.engine import READABLE, SAFE, summary, time_after_step
from keyfall.fixes import find_smallest_fix
from keyfall.view import devices_in_order

REMOVAL, THEFT = 14, 13


def test_removed_member_reads_later_messages_in_the_weak_app(runs):
    g, a = ask(runs["chat_weak"], "removed_member", "dave", REMOVAL)
    _, later = split(g, a, "message")
    assert later and set(later) == {READABLE}
    names = attack(runs["chat_weak"], g, a)
    assert "Message 19 from carol" in names


def test_new_group_key_locks_the_removed_member_out(runs):
    g, a = ask(runs["chat_rekey"], "removed_member", "dave", REMOVAL)
    past, later = split(g, a, "message")
    assert set(later) == {SAFE} and READABLE in past
    assert not any(f"Message {n} " in name + " " for n in range(10, 20) for name in attack(runs["chat_rekey"], g, a))


def test_stolen_phone_opens_the_past_only_when_keys_are_kept(runs):
    g, a = ask(runs["chat_weak"], "stolen_device", "bob", THEFT)
    assert set(split(g, a, "message")[0]) == {READABLE}
    attack(runs["chat_weak"], g, a)
    g, a = ask(runs["chat_forward"], "stolen_device", "bob", THEFT)
    past, later = split(g, a, "message")
    assert set(past) == {SAFE} and set(later) == {READABLE}  # forward secrecy, but no healing
    attack(runs["chat_forward"], g, a)


def test_fresh_dh_gives_a_finite_healing_time_and_the_attack_fails_after_it(runs):
    run = runs["chat_fresh"]
    g, a = ask(run, "stolen_device", "bob", THEFT)
    assert a.healing["state"] == "healed" and a.healing["after_ns"] > 0
    read = attack(run, g, a)
    after = [i for i in g.items.values() if i.t > a.healing["at"]]
    assert after and not any(i.name in read for i in after)
    between = [i for i in g.items.values() if a.t < i.t < a.healing["at"]]
    assert between and all(i.name in read for i in between)
    # Without the fix there is no healing at all.
    assert ask(runs["chat_weak"], "stolen_device", "bob", THEFT)[1].healing["state"] == "never"


def test_leaked_server_opens_only_the_weak_backup(runs):
    g, a = ask(runs["chat_weak"], "leaked_server", "server")
    assert set(split(g, a, "backup")[0]) == {READABLE}
    assert "alice's backup 1" in attack(runs["chat_weak"], g, a)
    g, a = ask(runs["chat_passphrase"], "leaked_server", "server")
    assert set(a.status.values()) == {SAFE}
    assert attack(runs["chat_passphrase"], g, a) == set()


def test_broken_x25519_opens_everything_and_the_report_says_it_is_simulated(runs):
    from keyfall.proof import prove

    g, a = ask(runs["chat_weak"], "broken_x25519", step=5)
    assert set(a.status.values()) == {READABLE}
    p = prove(g, a, runs["chat_weak"])
    assert p["ok"] and p["simulated_break"]


def test_lockshare_works_with_the_same_engine(runs):
    g, a = ask(runs["share_weak"], "removed_member", "tom", 7)
    assert set(split(g, a, "file")[1]) == {READABLE}
    attack(runs["share_weak"], g, a)
    g, a = ask(runs["share_rotate"], "removed_member", "tom", 7)
    assert set(split(g, a, "file")[1]) == {SAFE}
    attack(runs["share_rotate"], g, a)
    g, a = ask(runs["share_once"], "stolen_device", "ravi", 7)
    assert a.healing["state"] == "healed"
    attack(runs["share_once"], g, a)


def test_the_tool_knows_nothing_about_the_demo_apps():
    words = re.compile("lockchat|lockshare|prekey|folder key|group key", re.I)
    for f in Path(runner.__file__).parent.rglob("*.py"):
        if f.name == "cli.py":
            continue  # its help text names a demo app as an example
        assert not words.search(f.read_text()), f


@pytest.mark.parametrize("name", ["chat_weak", "chat_two", "share_weak", "chat_forward", "share_once"])
def test_prediction_and_proof_agree_for_every_device_and_disaster(runs, name):
    _, g = runner.load(runs[name])
    questions = [("broken_x25519", None)]
    for d in devices_in_order(g):
        questions += [("leaked_server", d["name"])] if d["role"] == "server" else [
            ("stolen_device", d["name"]), ("removed_member", d["name"])]
    for disaster, device in questions:
        g, a = ask(runs[name], disaster, device, 9)
        attack(runs[name], g, a)
        s = summary(g, a)
        for i in s["items"]:  # every exposed item is explained, and only those
            assert bool(i["path"]) == (i["status"] != SAFE)


def test_smallest_fix_for_a_removed_member(runs):
    f = find_smallest_fix(runs["share_weak"], "removed_member", "tom", 7)
    assert f["best"]["fixes"] == ["rotate_on_revoke"] and f["best"]["extra"]["messages"] > 0
    assert not f["engine_errors"] and f["best"]["future"]["readable"] == 0
    assert any("legitimately" in n for n in f["notes"])


def test_broken_curve_advice_is_marked_as_untested(runs):
    f = find_smallest_fix(runs["share_weak"], "broken_x25519", None, 5, max_size=1)
    assert any("not tested" in n and "hybrid" in n for n in f["notes"])


def test_no_fix_helps_is_said_plainly(runs):
    # Only fixes for removal and message keys are left to try, and the backup key is not their job.
    f = find_smallest_fix(runs["chat_passphrase"], "leaked_server", "server", 20, max_size=1)
    assert f["best"] is None and "no fix is needed" in f["message"]
    f = find_smallest_fix(runs["chat_rekey"], "removed_member", "dave", REMOVAL, max_size=1)
    assert f["best"] is None and "None of the available fixes" in f["message"]


def test_scripts_stay_the_same_but_keys_do_not(runs):
    again = runner.run_scenario("lockshare", "project_folder")
    a, b = runner.load(runs["share_weak"])[1], runner.load(again)[1]
    assert [i.name for i in sorted(a.items.values(), key=lambda i: i.t)] == \
        [i.name for i in sorted(b.items.values(), key=lambda i: i.t)]
    assert not set(a.traffic) & set(b.traffic)
    assert time_after_step(a, 99) > 0


def test_hybrid_exchange_survives_a_broken_x25519(runs):
    run = runner.cached_scenario("lockchat", "group_life", ("hybrid_exchange",))
    g, a = ask(run, "broken_x25519", step=5)
    assert set(a.status.values()) == {SAFE}
    assert attack(run, g, a) == set()  # with every X25519 private key in hand, the real attack still fails


def test_active_thief_is_predicted_but_never_called_proved(runs):
    from keyfall.engine import analyze
    from keyfall.proof import prove

    run = runs["chat_fresh"]
    g, listening = ask(run, "stolen_device", "bob", THEFT)
    a = analyze(g, "stolen_device", "bob", listening.t, active=True)
    assert listening.healing["state"] == "healed" and a.healing["state"] == "never"
    gained = {u for u in a.status if a.status[u] != listening.status[u]}
    p = prove(g, a, run)
    assert gained and p["ok"] and p["unproved"] == len(gained)
    assert not any(r["opened"] for r in p["rows"] if r["uid"] in gained)
    assert any("signed with" in s["text"] for u in gained for i in summary(g, a)["items"] if i["uid"] == u for s in i["path"])
    with pytest.raises(ValueError):
        analyze(g, "leaked_server", "server", a.t, active=True)


def test_third_party_double_ratchet_has_forward_secrecy_and_heals(runs):
    run = runs["ratchet"]
    g, a = ask(run, "stolen_device", "bob", 5)
    past, later = split(g, a)
    assert set(past) == {SAFE} and later[0] == READABLE and later[-1] == SAFE and a.healing["state"] == "healed"
    assert attack(run, g, a) == {i.name for i in g.items.values() if a.status[i.uid] == READABLE}


def test_third_party_age_tool_is_recorded_without_any_changes(runs):
    run = runs["age"]
    g, a = ask(run, "stolen_device", "carol")
    assert sorted(a.status.values()) == [SAFE, SAFE, READABLE]
    p_names = attack(run, g, a)
    assert len(p_names) == 1
    g, a = ask(run, "broken_x25519")
    # age hides the recipient's public key, so a broken X25519 alone does not settle it.
    assert set(a.status.values()) == {"UNKNOWN"}
    attack(run, g, a)
