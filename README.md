# KeyFall

KeyFall answers one question about a running encrypted app:

> If this secret is stolen at this moment, exactly which data can the attacker read, when does the app become safe
> again, and what is the smallest fix?

It does not only calculate the answer. A separate attacker process gets the captured traffic and the stolen secrets,
and must really decrypt the messages. If prediction and attack ever disagree, KeyFall shows an **ENGINE ERROR**.

## How it works

1. **Record.** The app runs normally. KeyFall notes each crypto step, but never writes keys or messages to the trace.
2. **Capture.** A relay on this computer copies every message, as a malicious server could.
3. **Work it out.** You choose a disaster and a moment. KeyFall follows every key the attacker can derive.
4. **Prove it.** The attacker process tries it for real.
5. **Fix it.** KeyFall records the app again with each set of fixes and recommends the smallest set that helps most.

Two demo apps are included: **LockChat** (group chat) and **LockShare** (file sharing). Both have weaknesses that you
can switch off. KeyFall also records two pieces of **software written by other people**, unmodified: the DoubleRatchet
library and the `age` file encryption command.

## Setup

You need a Mac (tested on Apple Silicon; Linux is not tested), **Python 3.12 or newer** and **Node.js 20 or newer**. Admin rights are not needed.
The internet is used only during setup.

```bash
make setup
```

## Start the demo

```bash
make demo
```

This records the demo apps with new random keys and opens http://127.0.0.1:8765. Press Ctrl+C to stop.
If the port is busy, use `make demo PORT=8766`.

## Five-minute demo script

Keys are random, but the script of each scenario is fixed, so you will see these numbers every time.

**1. The question (1 minute).** The page opens on LockChat with the sentence *If bob's phone is stolen after step 13,
the attacker can read 19 of 21 items.* Red squares with an eye are exposed. Rings with a lock are not reachable. Click
a red square: the panel on the right lists each step the attacker takes.

**2. Is it true? (1 minute).** Click **Prove it**. A separate process decrypts the messages and shows their text. It
also tries every key it has on every closed ciphertext, and none of them opens.

**3. Time matters (1 minute).** Drag the **theft** marker, or focus it and use the arrow keys. Then change *is stolen*
to *is removed but keeps every key*, choose dave and step 14. Dave can still read all 10 messages sent after his
removal, because the group never changed its key.

**4. The smallest fix (1 minute).** Click **Find smallest fix**. The answer is one fix, *New group key on removal*:
exposed items go from 19 to 9. The 9 that remain are messages Dave received while he was a member. No fix can take
those back. The cost is 8 more relay messages and 34 more crypto operations.

**5. A leaked server (1 minute).** Change the disaster to *is leaked* and the moment to the last step. The server opens
both weak backups and the pinned messages inside them: 4 of 21. The smallest fix is a passphrase backup, and the
exposure drops to 0. Finish with **Key graph** to show how keys lead to messages, or **Save report** for a file to
hand in.

**Extra 1: the quantum question.** Choose *X25519 is broken*. All 21 items open: this is harvest now, decrypt later. The
smallest fix is *Hybrid post-quantum key exchange*, and exposure drops to 0. The attack is repeated with every X25519
private key handed to the attacker, and it still fails.

**Extra 2: code we did not write.** Pick the *DoubleRatchet library* run. Bob's phone is stolen after step 5: the past stays
closed, 2 more messages open, and then the chat heals. That is what the library promises, and here it is measured.

**Extra 3: a thief who also sends messages.** In a run with *fresh Diffie-Hellman*, change *only listens* to *also sends
messages*. Healing disappears, because the stolen signing key can sign new keys in Bob's name. This part is a prediction.
KeyFall says so, because it does not carry out such an attack.

## Commands

Run `source .venv/bin/activate` first, or write `.venv/bin/keyfall` instead of `keyfall`.

| Command | What it does |
|---|---|
| `keyfall run -- python my_app.py` | Record your own Python app |
| `keyfall apps` | List demo apps, scenarios and fixes |
| `keyfall scenario lockchat --fix forward_keys` | Record a demo with a fix switched on |
| `keyfall runs` | List recorded runs |
| `keyfall analyze --device bob --step 13 --paths` | Show what is exposed, and how |
| `keyfall analyze --device bob --active` | The same, if the thief also sends messages (prediction only) |
| `keyfall prove --device bob --step 13` | Run the real attack |
| `keyfall fix --disaster leaked_server` | Find the smallest fix |
| `keyfall report --device bob --with-fix` | Write one HTML file with everything |
| `keyfall serve` | Open the dashboard |
| `keyfall eval` | Run the full evaluation (about a minute) |
| `keyfall clean` | Delete the lab secrets. Add `--all` to delete runs too |

`analyze`, `prove`, `fix` and `report` use the newest run unless you give a run ID.

## Recording your own app

Normal calls to the `cryptography` library need no changes. To capture traffic, put the relay between your client and
your server. Here clients connect to port 9000 and the real server listens on 9001:

```bash
keyfall run --relay 9000:9001 -- python my_app.py
```

These optional lines make the answers more exact. They do nothing when the app runs without KeyFall.

```python
import keyfall

keyfall.device("alice")                         # which device this process is
keyfall.store("chain key", key)                 # this device now holds the key
keyfall.delete("chain key")                     # and now it does not
keyfall.received(passphrase, source="user")     # where a value came from
keyfall.link([part1, part2], joined, "joined")  # a step outside the library
keyfall.item(text, "message", "Hello")          # name a thing to report on
keyfall.event("step", "Alice says hello")       # a mark on the timeline
```

Without `store`, KeyFall assumes a device keeps every secret it ever used, and says so. Only use KeyFall with the
included apps and with apps you own.

### Optional: a real packet capture

Nothing in KeyFall needs this. It asks for your admin password, because macOS protects packet capture:

```bash
sudo tcpdump -i lo0 -w lab.pcap 'tcp portrange 49152-65535'
```

## Tests and evaluation

```bash
make test
make eval
```

With the server running, this drives the dashboard in a real Chrome and fails on any console error:

```bash
cd dashboard && node check/browser.mjs
```

Results are in [evaluation/results/RESULTS.md](evaluation/results/RESULTS.md).

![Wrong answers by tool](evaluation/results/accuracy.svg)

## Lab secrets

The proof needs the real keys of the lab apps. They are kept in `.keyfall-secrets/`, which only you can read and which
git ignores. `make clean` deletes them. Runs without their secrets can still be analyzed, but not proved.

## More reading

- [DESIGN.md](DESIGN.md): architecture, attacker, every rule, and a worked example
- [LIMITATIONS.md](LIMITATIONS.md): what KeyFall cannot do
- [DECISIONS.md](DECISIONS.md): choices made along the way
- [RELATED_WORK.md](RELATED_WORK.md): comparison with other tools
- [VIVA.md](VIVA.md): 25 questions and answers

## Network features

Lab traffic goes through a real TLS 1.3 tunnel, so KeyFall can compare what a listener on the network sees with what the
server sees.

- **Network** tab, or `keyfall network`: the TLS version and key exchange, and what message sizes give away. In LockChat,
  **Pad the messages and record again** shows the length leak closing.
- `keyfall pcap` saves the TLS traffic for Wireshark. The TLS bytes are real; KeyFall makes the IP and TCP headers.
- **Risk map** tab, or `keyfall riskmap`: how much is exposed if the disaster happens after each step.
- **Noise protocol** (third-party library): `keyfall scenario noise`. Its fix switches the handshake from `N` to `XX`.

One limit found while building this: if an app changes a message (other than removing standard padding) and copies it
elsewhere, KeyFall cannot follow the copy and may call it not reachable. The attack uses the same recording, so it
would not notice.
