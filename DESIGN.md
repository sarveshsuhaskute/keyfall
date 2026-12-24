# Design

## Overview

```
 app processes (alice, bob, server ...)
   |  recorder: wraps the cryptography library
   |        |-- trace: keyed IDs, sizes, names, times      -> runs/<id>/trace.sqlite
   |        '-- vault: real bytes, owner-only              -> .keyfall-secrets/<id>/
   |
   '-- traffic -> [TLS 1.3 start] -> wire tap -> [TLS 1.3 end] -> app tap -> app server
                                        |                          '-- the app's messages -> runs/<id>/capture.jsonl
                                        '-- TLS records, as on a network               -> runs/<id>/wire.jsonl

 trace -> graph -> engine -> prediction per item ----------.
                      |                                     |
                      '-- public recipes --> attacker  --> checker --> agree, or ENGINE ERROR
                          (separate process)
```

| File | Job |
|---|---|
| `keyfall/boot/sitecustomize.py` | Python loads this by itself at start-up, so the recorder is ready before the app |
| `keyfall/hooks.py` | Recording versions of the library's classes |
| `keyfall/recorder.py` | IDs, trace, vault, and finding where a value came from |
| `keyfall/relay.py` | Runs the TLS tunnel and copies the traffic on both sides of it |
| `keyfall/traffic.py`, `pcap.py` | What the traffic shows without keys, and the packet file |
| `keyfall/ingest.py` | Joins all traces into SQLite and finds which values are visible in the traffic |
| `keyfall/graph.py` | Builds the hypergraph |
| `keyfall/engine.py` | Applies the rules, finds paths, healing time and impersonation risk |
| `keyfall/proof.py`, `attacker.py` | Prepares the attacker's folder, the attack itself, and the checker |
| `keyfall/fixes.py` | Smallest-fix search |
| `keyfall/server.py`, `dashboard/` | Local API and the dashboard |
| `labs/` | The two demo apps and the runs of third-party software. KeyFall knows them only through `app.json` |

## Attacker model

The attacker:

- has **all** app-level traffic, before and after the theft, as a malicious server or relay would. TLS hides this from
  a person on the same Wi-Fi, but not from the server. The exposure results always assume the attacker is inside TLS
- has everything the stolen device or server held **at the chosen moment**. Secrets deleted earlier are not included
- knows the app's source code, so constants and hard-coded keys are known (Kerckhoffs's principle)
- only listens after the theft, unless you choose the active attacker (see below)
- cannot guess strong passphrases or break the algorithms, unless you choose *X25519 is broken*

| Disaster | What the attacker starts with, besides the traffic |
|---|---|
| Stolen phone | What the device holds at time T |
| Removed member | Every secret the device ever stored or used up to T, also deleted ones |
| Leaked server | What the server stores at time T |
| Broken algorithm | No stolen secrets, but X25519 public keys can be turned into private keys |

## IDs instead of secrets

Each value gets the ID `HMAC-SHA256(run secret, value)`, cut to 128 bits. The run secret is random, new for each run,
and stored only in the vault. Equal values get equal IDs in every process, so a key made on one phone and used on
another is seen as the same key. Without the run secret, nobody can test guesses against an ID.

**How links are found.** The output of one step has the same ID as the input of the next. These cases need a search,
which happens only in the app's own memory:

- a key inside a decrypted message, written as raw bytes, hex or base64
- a slice of a longer value, such as half of a 64-byte HKDF output
- known values joined together, including public keys and ciphertexts, as protocols do when they hash a transcript
- a secret followed by a few counter bytes, as in many key derivations
- a message with standard padding removed and then copied somewhere else

The trace gets only the position and the encoding, not the bytes. Steps that no search can find need `keyfall.link`.

## The hypergraph

A normal graph edge has one start and one end. Decryption needs a key **and** a ciphertext, so one edge here can have
several inputs. That is a directed hypergraph. Every node and edge has the time it was first seen.

### Every rule

| Rule | Inputs, all needed | Output |
|---|---|---|
| Public key | private key | public key |
| Diffie-Hellman | one side's private key + the other side's public key | shared secret |
| HKDF, HKDF-Extract, HKDF-Expand | input key, plus salt or info when those are not public | derived key |
| HMAC | key + data | output |
| Hash | all data | digest |
| Scrypt | passphrase (the salt and costs are public) | derived key |
| ML-KEM | private key + captured carrier | shared secret |
| Decrypt | key + ciphertext (plus nonce or associated data when those are not public) | plaintext of that ciphertext |
| Extract | plaintext or longer value | a key, message or part inside it |
| Join | all parts | joined value (and back, by cutting) |
| XOR | all but one of the values | the last value |
| Load key | key file (and its password) | private key |
| Declared link | all inputs | output, but only as UNKNOWN, because it cannot be repeated |
| Broken X25519 | public key | private key. Only in the *broken algorithm* disaster |

Nothing else exists, so one-way steps never run backwards: there is no rule from an HKDF output to its input.
Nonces, associated data, HKDF info and Scrypt salts count as public, as their standards say. If an app puts a secret
there, KeyFall warns and treats it as a secret. An HKDF salt is different: ratchets use it for old root keys, so it is
always a real input.

### Finding everything the attacker can learn

Start with the attacker's values. Apply every rule whose inputs are all known. Repeat until nothing new appears.
KeyFall does this with a version of Dijkstra's algorithm for hypergraphs, so it also gets the cheapest way to reach
each value. Cost = 1 + the cost of all inputs. An input used twice counts twice, so the path shown has the lowest cost
by this measure. Finding the path with the fewest *different* steps is a much harder problem, and is not needed here.

### READABLE, UNKNOWN, NOT REACHABLE

The search runs twice:

1. With what the attacker surely has. Items found here are **READABLE**.
2. Again, now also giving the attacker every value of unknown origin, every declared link that cannot be repeated, and
   every ciphertext that was not found in the traffic. New items found here are **UNKNOWN**.

The rest is **NOT REACHABLE**. So an unknown key can never make data look safe. NOT REACHABLE means "not reachable
under these rules". It is not a proof of security.

### Healing time

Take the last item after the theft that is exposed or unknown. The app heals at the first moment after it when a secret
is made that the attacker cannot reach and that protects the next item. If the last item of the run is still exposed,
the answer is "never in this run". This assumes the attacker only listens. Seconds are the real time of the recorded
script, which runs much faster than people chat, so the number of items exposed before healing says more.

### An active attacker (prediction only)

A thief with a signing key can do more than listen. When Bob's friends ask for his new public key, the thief can offer its
own key, signed as Bob. So a fresh Diffie-Hellman does not heal the chat any more.

The recorder notes what each device checked before it used a public key: signatures and authenticated ciphertexts that
cover this key. For each key exchange after the theft:

| What protected the public key | Result |
|---|---|
| Something the attacker cannot forge | The exchange is safe |
| Only things the attacker can forge | The attacker learns the shared secret |
| Nothing that KeyFall saw | UNKNOWN, because the app may check keys in another way |

If a device *sends* secrets using the result, these secrets reach the attacker, and everything they protect is exposed. If a
device only *receives*, it accepts a key chosen by the attacker, so only its own later messages are at risk.

KeyFall **does not carry out this attack**. It would need a program that takes over a user's identity in a running app. These
results are marked "prediction, not proved" everywhere, and they are never counted as agreement with the proof.

### Saved data that KeyFall cannot read

Apps often save their state as one block of text. KeyFall looks for known keys inside, in six encodings. If the block still
has parts that look like keys but match nothing, everything the device ever held counts as UNKNOWN for a thief.

### Impersonation

Stealing an Ed25519 signing key does not open messages, but lets the attacker sign as that user. It is shown
separately. Diffie-Hellman healing does not repair it; only a new signing key does.

## A small worked example

Bob keeps a chain key. Each message uses `K = HMAC(chain, 1)` and then `chain = HMAC(chain, 2)`. The old chain key is
deleted. Bob's phone is stolen after message 2. (`forward_ratchet_deleted` in `evaluation/tiny_protocols.py`.)

```
c0 --HMAC 1--> k1 + ct1 --> message 1
c0 --HMAC 2--> c1 --HMAC 1--> k2 + ct2 --> message 2
               c1 --HMAC 2--> c2 --HMAC 1--> k3 + ct3 --> message 3
                              c2 --HMAC 2--> c3 --HMAC 1--> k4 + ct4 --> message 4
```

1. The attacker has the traffic (`ct1` to `ct4`) and what Bob held: `c2`. Bob deleted `c0` and `c1`.
2. HMAC gives `k3` and `c3`. Then `c3` gives `k4`.
3. Decrypt gives messages 3 and 4. Nothing new appears after that, so the search stops.
4. `k1` and `k2` need `c0` or `c1`. No rule goes from `c2` back to `c1`.

Result: messages 1 and 2 NOT REACHABLE, 3 and 4 READABLE, no healing. This is forward secrecy without healing.
A fresh Diffie-Hellman would add healing, because the thief has neither new private key.

## Proof by attack

The attacker's folder holds only:

- `traffic.jsonl`: the captured messages
- `stolen.json`: the stolen values
- `plan.json`: all recorded steps as recipes ("HKDF of value A gives value B"), with public parameters. No secret values
- `oracle.json`: only for *broken algorithm*, private keys for the public keys in the traffic

The recipes are **not** limited to what the engine predicted. The attacker gets all of them and works out by itself
which ones it can do. Then it ignores the recipes and tries every key-sized value it has on every ciphertext still
closed, with every cipher it knows.

**Isolation.** The attacker is a separate process, started after the app has stopped, with an empty environment. It
does not import KeyFall. A Python audit hook that cannot be removed blocks files outside its folder, network and new
processes. On macOS the system sandbox blocks the same again. `tests/test_isolation.py` checks this from inside.

**The broken algorithm is simulated.** Nobody can break X25519 today. The lab hands over the private keys that a future
computer might compute, and the dashboard says so.

**The checker** compares the attacker's bytes with the true messages. READABLE but not opened, NOT REACHABLE but opened,
or wrong bytes all give an ENGINE ERROR, shown in red in the dashboard, the report and the command line.

## Would we notice a wrong engine?

`evaluation/faults.py` breaks the engine in 14 ways, one at a time, for example by removing a rule or by ignoring deleted
keys. The attacker still works from the healthy recording. The real attack noticed 13 of the 14 faults. The last one,
"UNKNOWN is reported as safe", cannot be seen by an attack, because the attacker does not have the unknown key either. The
hand-worked answers notice it. So both kinds of checks are needed.

## What the network shows

`keyfall/traffic.py` uses no keys. It works on the two copies of the traffic.

- **On the network.** It splits the wire copy into TLS records and reads the two handshake messages that TLS 1.3 sends in
  the open: the version, the cipher suite and the key exchange group. It searches every byte for the app's own data: each
  long text field and each real message. It also finds, for each item, a record whose size is the message's size plus
  TLS's 17 bytes, which shows that TLS does not hide length.
- **At the server.** It lists what can be read without keys, such as sender and time, and the size of each ciphertext.
  AES-GCM and ChaCha20-Poly1305 add exactly 16 bytes, so the message length follows, unless the app pads.

The search on the wire can fail: a test gives it the unencrypted copy instead, and it then finds the data.

**The packet file.** The TLS bytes are the real ones. KeyFall builds the IP and TCP headers around them, with correct
checksums. It is a reconstruction, not a packet capture.

## Risk map

The same question, asked for every device after every step. Each cell is one full analysis, not an estimate.

## What counts as data

Protocols encrypt things that are not user data. Encrypted empty handshake payloads and encrypted public keys are not
listed as items.

## Smallest fix

Each app lists its fixes in `app.json`. KeyFall tries each alone, then pairs, then threes. Each time it records the
same script with new keys, works out the exposure and repeats the attack. The best set removes the most exposed items.
Ties go to fewer fixes, then fewer extra bytes. Items of UNKNOWN status count as exposed.

## The demo apps

**LockChat.** A random group key is sent to each member, encrypted to a one-time X25519 key. Its four weaknesses can be
switched off one by one: new key on removal, a forward chain with deletion, a fresh Diffie-Hellman round every four
messages, and a Scrypt passphrase backup instead of a key the server can recover. Message text is not kept on the phone
(disappearing messages), except pinned messages until the next backup. A fifth fix, the hybrid exchange, uses X25519 and
ML-KEM-768 for every key delivery and joins both secrets in one HKDF. One-time public keys are signed by their owner.

**Padding** is a sixth, separate option. It fills every message to 256 bytes. It hides lengths, not keys, so it is not part
of the fix search, and a test checks that it changes no exposure answer.

**LockShare.** One folder key plus a salt gives each file key. Fixes: new folder key when access ends; one random key
per file sent to one-time download keys; and a recovery key made from a server secret **and** a user code.

**Software by other people.** `labs/ratchet` uses the DoubleRatchet package from PyPI with its recommended AES-CBC and HMAC
settings. Our part only picks options, moves messages and reports the package's saved state. `labs/agefiles` runs the `age`
command from PyPI as a user would, with no KeyFall calls at all. `labs/noise` uses the noiseprotocol package from PyPI. Its
`N` handshake uses only the receiver's long-term key, and `XX` adds fresh keys from both sides, which the fix search finds.
Our script declares one value to KeyFall as public: the starting hash, which the library builds from the protocol name.

## Safety

The API, the relay and the demo servers listen on 127.0.0.1 only. The API refuses other host names and needs a special
header for changes, so other websites cannot use it. There is no feature to attach to other processes.
