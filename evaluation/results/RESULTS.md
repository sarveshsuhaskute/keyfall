# Measured results

Made on 2026-12-24 22:16 with Darwin arm64, Python 3.12.14.

Truth comes from hand-worked answers (tiny protocols), a separate brute-force solver (random graphs) and the real attack (demo apps).

| Test set | Cases | Tool | Items | Correct | Missed exposures | False exposures | Unsure | Called safe but unknown |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| Tiny protocols | 38 | KeyFall | 64 | 64 (100%) | 0 | 0 | 0 | 0 |
| Tiny protocols | 38 | Time ignored | 64 | 54 (84.38%) | 0 | 10 | 0 | 0 |
| Tiny protocols | 38 | Rule checker | 64 | 27 (42.19%) | 28 | 5 | 0 | 4 |
| Random graphs | 5,000 | KeyFall | 28,217 | 28,217 (100%) | 0 | 0 | 0 | 0 |
| Random graphs | 5,000 | Time ignored | 28,217 | 24,277 (86.04%) | 0 | 3,888 | 52 | 0 |
| Random graphs | 5,000 | Rule checker | 28,217 | 11,130 (39.44%) | 2,021 | 13,888 | 0 | 1,178 |
| Demo apps | 1,416 | KeyFall | 24,813 | 24,804 (99.96%) | 0 | 0 | 9 | 0 |
| Demo apps | 1,416 | Time ignored | 24,813 | 19,948 (80.39%) | 0 | 4,856 | 9 | 0 |
| Demo apps | 1,416 | Rule checker | 24,813 | 14,871 (59.93%) | 5,813 | 4,129 | 0 | 0 |

Healing result correct in 38 of 38 tiny protocols. Mismatches between prediction and real attack: 0.

2 items of the active attacker are predictions only. No real attack was run for them.

## Would a broken engine be noticed?

Each fault was put into the engine on purpose. The numbers are items where a check raised the alarm.

| Fault | Real attack | Hand-worked answers |
|---|---:|---:|
| Diffie-Hellman rule missing | 2,615 | 5 |
| ML-KEM rule missing | 391 | 1 |
| HKDF rule missing | 3,388 | 8 |
| HMAC rule missing | 2,621 | 7 |
| Scrypt rule missing | 26 | 0 |
| Decrypt rule missing | 13,494 | 42 |
| Keys inside messages not followed | 2,020 | 3 |
| Broken X25519 has no effect | 1,387 | 1 |
| One-way steps also run backwards | 1,021 | 4 |
| One input is enough for every step | 912 | 3 |
| Deleted keys are still counted | 1,475 | 5 |
| Stolen device counts as empty | 5,520 | 39 |
| Captured traffic is ignored | 13,486 | 41 |
| UNKNOWN is reported as safe | 0 | 4 |

## An external linter on the same apps

Bandit reads the source code of the weak demo apps.

| App | All findings | About cryptography | Bandit tests |
|---|---:|---:|---|
| lockchat | 0 | 0 | - |
| lockshare | 0 | 0 | - |

## What the traffic shows without any key

Measured on the network (TLS 1.3 records) and at the server, after TLS. 'Visible' counts pieces of app data found unencrypted on the wire.

| App | Key exchange | App data visible on the wire | Item sizes learned on the wire | Exact message lengths at the server | Different sizes |
|---|---|---:|---:|---:|---:|
| lockchat | X25519MLKEM768 | 0 of 153 | 21 of 21 | 19 of 19 | 17 |
| lockchat + padding | X25519MLKEM768 | 0 of 153 | 21 of 21 | 0 of 19 | 1 |
| lockshare | X25519MLKEM768 | 0 of 69 | 11 of 11 | 0 of 0 | 0 |
| noise | X25519MLKEM768 | 0 of 16 | 6 of 6 | 6 of 6 | 4 |
| ratchet | X25519MLKEM768 | 0 of 30 | 10 of 10 | 0 of 10 | 3 |
| agefiles | X25519MLKEM768 | 0 of 3 | 3 of 3 | 0 of 0 | 0 |

## Recording overhead per call

Median time of one call in the best of several rounds.

| Operation | Plain (µs) | Recorded (µs) | Added (µs) |
|---|---:|---:|---:|
| X25519 exchange | 24.2 | 39.6 | 15.3 |
| Ed25519 sign | 24.1 | 33.9 | 9.8 |
| HKDF | 2.0 | 15.5 | 13.5 |
| HMAC | 0.9 | 11.9 | 11.0 |
| SHA-256 | 0.8 | 10.0 | 9.3 |
| Scrypt (n=2^14) | 26,451.9 | 26,193.3 | -258.6 (within timing noise) |
| AES-GCM encrypt | 1.8 | 83.7 | 82.0 |
| ChaCha20-Poly1305 encrypt | 2.0 | 97.1 | 95.1 |

## Whole scenarios

Median wall-clock time, including starting all processes. The recorded runs also start the relay and the TLS tunnel.

| App | Plain (s) | Recorded (s) | Added |
|---|---:|---:|---:|
| lockchat | 0.313 | 0.547 | 74.76% |
| lockshare | 0.252 | 0.547 | 99.99% |

## Analysis time and graph size

A synthetic ratchet chat of growing length.

| Messages | Nodes | Edges | Build graph (ms) | Answer one question (ms) |
|---:|---:|---:|---:|---:|
| 100 | 701 | 500 | 2.76 | 0.65 |
| 300 | 2,101 | 1,500 | 10.7 | 4.0 |
| 1,000 | 7,001 | 5,000 | 45.76 | 13.47 |
| 3,000 | 21,001 | 15,000 | 223.12 | 45.32 |
| 10,000 | 70,001 | 50,000 | 760.04 | 366.84 |

Demo app graphs, smallest to largest over all sets of fixes:

| App | Recorded steps | Nodes | Edges | Relay messages |
|---|---:|---:|---:|---:|
| agefiles | 84 to 84 | 60 to 60 | 55 to 55 | 6 to 6 |
| lockchat | 340 to 1,327 | 162 to 618 | 99 to 466 | 110 to 338 |
| lockshare | 271 to 610 | 151 to 338 | 109 to 308 | 194 to 342 |
| noise | 176 to 322 | 88 to 167 | 105 to 224 | 40 to 60 |
| ratchet | 407 to 407 | 206 to 206 | 249 to 249 | 46 to 46 |
