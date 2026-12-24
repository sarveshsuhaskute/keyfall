"""LockChat server: a public key directory, an ordered message log and a backup store.

It never needs to read a message. In the weak setup it also holds a backup recovery key.
"""

from __future__ import annotations

import json
import sys

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import keyfall
from labs.common.net import b64, serve


class Server:
    def __init__(self, options: dict):
        keyfall.device("server", role="server")
        self.users: dict[str, dict] = {}
        self.log: list[dict] = []
        self.backups: dict[str, dict] = {}
        self.recovery = self.recovery_pq = None
        if options["backup"] == "server_key":
            self.recovery = X25519PrivateKey.generate()
            keyfall.store("backup recovery key", self.recovery)
            if options["hybrid"]:
                self.recovery_pq = MLKEM768PrivateKey.generate()
                keyfall.store("post-quantum backup recovery key", self.recovery_pq)

    def handle(self, req: dict) -> dict:
        return getattr(self, "op_" + req.pop("op"))(**req)

    def op_register(self, user: str, sign_pub: str, prekeys: list) -> dict:
        self.users[user] = {"sign_pub": sign_pub, "prekeys": prekeys}
        return {"ok": True}

    def op_publish(self, user: str, prekeys: list) -> dict:
        self.users[user]["prekeys"] = prekeys  # the newest keys replace the old ones
        return {"ok": True}

    def op_take_prekeys(self, users: list) -> dict:
        """Hand out one unused public key per user. Each is given out only once."""
        return {"prekeys": {u: self.users[u]["prekeys"].pop(0) for u in users}}

    def op_directory(self) -> dict:
        return {"users": {u: d["sign_pub"] for u, d in self.users.items()}}

    def op_post(self, message: dict) -> dict:
        self.log.append(message)
        keyfall.store(f"message log {len(self.log)}", json.dumps(message))
        return {"position": len(self.log)}

    def op_fetch(self, user: str, since: int) -> dict:
        wanted = [m for m in self.log[since:] if m.get("to", user) == user]
        return {"messages": wanted, "position": len(self.log)}

    def op_recovery_key(self) -> dict:
        out = {"pub": b64(self.recovery.public_key().public_bytes_raw())}
        if self.recovery_pq:
            out["pq"] = b64(self.recovery_pq.public_key().public_bytes_raw())
        return out

    def op_backup(self, user: str, blob: dict) -> dict:
        self.backups[user] = blob
        for part, value in blob.items():
            keyfall.store(f"backup of {user}: {part}", value)
        return {"ok": True}


if __name__ == "__main__":
    serve(Server(json.loads(sys.argv[2])).handle)
