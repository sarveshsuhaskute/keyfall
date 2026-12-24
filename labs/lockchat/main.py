"""Runs one fixed LockChat script. The words and the order never change; the keys always do."""

from __future__ import annotations

import argparse
import json
import secrets

import keyfall
from keyfall import relay
from labs.common.net import Process

# Each entry: (action, who, extra). Exactly one entry is one step on the timeline.
SCRIPTS = {
    "group_life": {
        "members": ["alice", "bob", "carol", "dave"],
        "steps": [
            ("say", "alice", "Hi all, this group is for the exam project."),
            ("say", "bob", "Great. I will book the lab for Tuesday at 14:00."),
            ("say", "carol", "The door code for the lab is 4417."),
            ("pin", "alice", None),
            ("say", "dave", "I pushed the first draft of the report."),
            ("backup", "alice", None),
            ("say", "alice", "The shared drive password is blue-harbor-92."),
            ("say", "bob", "Saved it. Thanks."),
            ("join", "erin", None),
            ("say", "erin", "Hello! I will take care of the slides."),
            ("say", "carol", "Slides need the results by Friday."),
            ("say", "bob", "Results are ready, accuracy is 94 percent."),
            ("remove", "dave", None),
            ("say", "alice", "Dave has left, so let us split his part."),
            ("say", "carol", "I can write the methods section."),
            ("say", "erin", "New meeting room is B-210 on Thursday."),
            ("pin", "alice", None),
            ("say", "bob", "My phone is acting strange today."),
            ("say", "alice", "The new drive password is quiet-maple-37."),
            ("say", "carol", "Methods section is done."),
            ("backup", "alice", None),
            ("say", "erin", "Slides are at 80 percent."),
            ("say", "bob", "I will bring printed copies."),
            ("say", "alice", "Submission code is KX-5521."),
            ("say", "carol", "Submitted. Good work everyone!"),
        ],
    },
    "two_removals": {
        "members": ["alice", "bob", "carol", "dave"],
        "steps": [
            ("say", "alice", "Welcome to the night shift group."),
            ("say", "dave", "Gate B stays open until 23:00."),
            ("say", "carol", "Alarm test is at 21:30."),
            ("say", "bob", "Copy that."),
            ("pin", "alice", None),
            ("remove", "carol", None),
            ("say", "alice", "New gate code is 8830."),
            ("say", "bob", "Got it, 8830 works."),
            ("backup", "alice", None),
            ("say", "dave", "Camera 4 is offline."),
            ("say", "alice", "A technician comes at 09:00."),
            ("remove", "dave", None),
            ("say", "bob", "Only two of us now."),
            ("say", "alice", "The safe code changed to 6072."),
            ("say", "bob", "Noted. Shift ends at 06:00."),
        ],
    },
}


class Scenario:
    def __init__(self, script: dict, options: dict):
        self.script, self.options = script, options
        self.server = Process("labs.lockchat.server", "server", json.dumps(options))
        self.port, self.relay = relay.start(self.server.read()["port"])
        self.users: dict[str, Process] = {}
        self.members: list[str] = []
        self.sent = 0
        # A strong passphrase: 100 random bits. A weak one could be found by guessing.
        self.passphrase = "-".join(secrets.token_hex(3)[:5] for _ in range(5))

    def start_users(self, names: list[str]) -> None:
        for n in names:
            self.users[n] = Process("labs.lockchat.client", n, str(self.port), json.dumps(self.options))
        for n in names:
            self.users[n].read()

    def sync(self, skip: str = "") -> None:
        waiting = [self.users[m] for m in self.members if m != skip]
        for u in waiting:
            u.tell("sync")
        for u in waiting:
            u.read()

    def fresh_keys(self) -> None:
        """All members publish a new X25519 key."""
        for m in self.members:
            self.users[m].tell("publish")
        for m in self.members:
            self.users[m].read()

    def step(self, label: str) -> None:
        keyfall.event("step", label)

    def run(self) -> None:
        self.step("Users sign up")
        self.members = list(self.script["members"])
        self.start_users(self.members)
        self.step("Group is created")
        for m in self.members:
            keyfall.event("join", f"{m} joins", who=m)
        self.users["alice"].do("new_group_key", members=self.members, reason="group created")
        self.sync("alice")
        for action, who, text in self.script["steps"]:
            getattr(self, "do_" + action)(who, text)
        self.step("End of the run")

    def do_say(self, who: str, text: str) -> None:
        self.sent += 1
        self.step(f"{who} sends message {self.sent}")
        self.users[who].do("say", text=text, name=f"Message {self.sent} from {who}")
        self.sync(who)
        every = self.options["fresh_dh_every"]
        if every and self.sent % every == 0:
            self.fresh_keys()
            self.users["alice"].do("new_group_key", members=self.members, reason="fresh Diffie-Hellman")
            self.sync("alice")

    def do_pin(self, who: str, _) -> None:
        self.step(f"{who} pins a message")
        self.users[who].do("pin")

    def do_backup(self, who: str, _) -> None:
        self.step(f"{who} makes a backup")
        self.users[who].do("backup", passphrase=self.passphrase)

    def do_join(self, who: str, _) -> None:
        self.step(f"{who} joins")
        self.start_users([who])
        self.members.append(who)
        keyfall.event("join", f"{who} joins", who=who)
        self.users["alice"].do("add", who=who)
        self.sync("alice")

    def do_remove(self, who: str, _) -> None:
        self.step(f"{who} is removed")
        self.members.remove(who)
        keyfall.event("remove", f"{who} is removed", who=who)
        if self.options["fresh_dh_every"] and self.options["rekey_on_remove"]:
            self.fresh_keys()
        self.users["alice"].do("remove", who=who)
        self.sync("alice")

    def close(self) -> None:
        for u in self.users.values():
            u.stop()
        if self.relay:
            self.relay.terminate()
            self.relay.wait()
        self.server.stop()


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--scenario", choices=SCRIPTS, default="group_life")
    p.add_argument("--options", type=json.loads, default={
        "rekey_on_remove": False, "ratchet": "static", "fresh_dh_every": 0, "backup": "server_key",
        "hybrid": False, "pad": False})
    a = p.parse_args()
    keyfall.device("script", role="script")
    scenario = Scenario(SCRIPTS[a.scenario], a.options)
    try:
        scenario.run()
    finally:
        scenario.close()
    print(f"LockChat finished: {scenario.sent} messages sent.")


if __name__ == "__main__":
    main()
