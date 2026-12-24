"""Runs one fixed LockShare script with real processes and real random keys."""

from __future__ import annotations

import argparse
import json
import secrets

import keyfall
from keyfall import relay
from labs.common.net import Process

PEOPLE = ["olga", "ravi", "mei", "tom"]
SCRIPT = [
    ("upload", "olga", ("budget.txt", "Budget: 48,000 for hardware, 12,000 for travel.")),
    ("upload", "ravi", ("design.txt", "Design v1: two sensors and one gateway.")),
    ("upload", "tom", ("contacts.txt", "Supplier contact: +00 555 0142, ask for Jan.")),
    ("recovery", "olga", None),
    ("upload", "mei", ("test-plan.txt", "Test plan: 40 cases, 3 need the lab.")),
    ("revoke", "tom", None),
    ("upload", "olga", ("salaries.txt", "Salary bands for next year: A 41k, B 52k.")),
    ("upload", "ravi", ("design-v2.txt", "Design v2: the gateway key moves to a secure chip.")),
    ("upload", "mei", ("results.txt", "Results: 38 of 40 cases passed.")),
    ("recovery", "olga", None),
    ("upload", "olga", ("contract.txt", "Contract draft: 24 months, exit after 12.")),
    ("upload", "ravi", ("launch.txt", "Launch date moved to 3 March.")),
]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--scenario", choices=["project_folder"], default="project_folder")
    p.add_argument("--options", type=json.loads,
                   default={"rotate_on_revoke": False, "file_keys": "folder", "recovery": "server"})
    a = p.parse_args()
    keyfall.device("script", role="script")
    server = Process("labs.lockshare.server", "vault")
    port, tap = relay.start(server.read()["port"])
    code = secrets.token_urlsafe(18)  # the user's recovery code: 144 random bits
    people: dict[str, Process] = {}
    members = list(PEOPLE)

    def fetch(skip: str) -> None:
        for m in members:
            if m != skip:
                people[m].do("fetch")

    try:
        keyfall.event("step", "People sign up")
        for n in PEOPLE:
            people[n] = Process("labs.lockshare.client", n, str(port), json.dumps(a.options))
        for n in PEOPLE:
            people[n].read()
        keyfall.event("step", "Folder is shared")
        for m in members:
            keyfall.event("join", f"{m} gets access", who=m)
        people["olga"].do("share_folder", people=members, reason="folder created")
        fetch("olga")
        for action, who, extra in SCRIPT:
            if action == "upload":
                keyfall.event("step", f"{who} uploads {extra[0]}")
                people[who].do("upload", title=extra[0], text=extra[1], people=members)
                fetch(who)
            elif action == "recovery":
                keyfall.event("step", f"{who} makes a recovery package")
                people[who].do("recovery", code=code)
            else:
                keyfall.event("step", f"{who} loses access")
                members.remove(who)
                keyfall.event("remove", f"{who} loses access", who=who)
                if a.options["rotate_on_revoke"]:
                    people["olga"].do("share_folder", people=members, reason=f"{who} lost access")
                    fetch("olga")
        keyfall.event("step", "End of the run")
    finally:
        for proc in people.values():
            proc.stop()
        if tap:
            tap.terminate()
            tap.wait()
        server.stop()
    print("LockShare finished.")


if __name__ == "__main__":
    main()
