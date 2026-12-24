"""LockShare server: stores encrypted files, public keys and recovery packages."""

from __future__ import annotations


from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import keyfall
from labs.common.net import b64, serve, unb64


class Server:
    def __init__(self):
        keyfall.device("vault", role="server")
        self.people: dict[str, dict] = {}
        self.boxes: dict[str, list] = {}  # encrypted keys waiting for each person
        self.files: list[dict] = []
        self.recovery = X25519PrivateKey.generate()
        keyfall.store("server recovery key", self.recovery)

    def handle(self, req: dict) -> dict:
        return getattr(self, "op_" + req.pop("op"))(**req)

    def op_hello(self, user: str, identity: dict, verify: str, download: dict) -> dict:
        self.people[user] = {"identity": identity, "verify": verify, "download": download}
        self.boxes[user] = []
        return {"recovery": b64(self.recovery.public_key().public_bytes_raw())}

    def op_people(self) -> dict:
        return {"people": self.people}

    def op_download_key(self, user: str, download: dict) -> dict:
        self.people[user]["download"] = download
        return {"ok": True}

    def op_give_key(self, to: str, box: dict) -> dict:
        self.boxes[to].append(box)
        return {"ok": True}

    def op_my_keys(self, user: str) -> dict:
        waiting, self.boxes[user] = self.boxes[user], []
        return {"boxes": waiting}

    def op_upload(self, file: dict) -> dict:
        self.files.append(file)
        keyfall.store(f"file {len(self.files)}", unb64(file["blob"]))
        return {"number": len(self.files)}

    def op_download(self, since: int) -> dict:
        return {"files": self.files[since:]}

    def op_recovery(self, user: str, package: dict) -> dict:
        for part, value in package.items():
            keyfall.store(f"recovery package of {user}: {part}", unb64(value))
        return {"ok": True}


if __name__ == "__main__":
    serve(Server().handle)
