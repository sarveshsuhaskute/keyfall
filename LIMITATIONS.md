# Limitations

## What a result means

- **NOT REACHABLE is not a proof of security.** It means no path under KeyFall's rules. Bugs in the app, weak
  randomness, side channels, malware and people are outside the rules.
- **Only the behaviour that was run is covered.** If the script never removes a member, KeyFall says nothing about
  removal.
- **The proof covers a listening attacker only.** KeyFall can also predict what a thief gains by sending messages with a
  stolen signing key, but it does not run that attack. Those results are marked as predictions. They assume that users
  compared their signing keys in person, and that a signature check seen before a key exchange protected that key.
- The fix search does not work for the active attacker. It gives advice instead.
- **Passphrases are assumed strong.** The tests use 100 or more random bits. A weak passphrase can be guessed, and
  KeyFall does not try to guess.
- **Only confidentiality is analyzed in depth.** Impersonation is reported, but forged messages are not followed further.
- Metadata, such as who writes to whom and how long each message is, is shown in the Network view. It is not part of the
  exposure results.

## Recording

- **A changed copy can be missed, and then the answer is wrong on the safe side.** If an app changes a message (trims it,
  changes its case, compresses it or builds new JSON from it) and puts the result somewhere else, such as a backup,
  KeyFall does not see that it is the same text. It may call the message NOT REACHABLE although the backup reveals it. The
  attack uses the same recording, so it does not notice. Removing standard padding is the one change that is followed.
- **Python cannot guarantee that keys are wiped from memory.** `keyfall.delete` means the app no longer keeps the key.
  Copies may stay in memory until the system reuses it. A real attacker with a memory image could find more.
- **KeyFall believes `store` and `delete`.** If an app forgets to report a stored key, the answer is too optimistic. If
  an app reports nothing, KeyFall assumes it keeps everything and shows a warning.
- **Byte operations may need `keyfall.link`.** Simple slices, joins, and keys inside messages are found automatically.
  Compression, custom formats or unusual encodings are not. Then the key is UNKNOWN, not safe.
- **Finding hidden keys in saved data is a guess.** KeyFall looks for text that looks like a key. A key hidden in a way that
  looks like normal words would be missed, and the result would then be too optimistic.
- Values under 16 bytes are not searched for inside other data, and message texts under 6 bytes are not looked for
  inside backups. Plaintexts over 1 MB are not searched, and a warning is shown.
- **Only the `cryptography` library is recorded**, and from it X25519, Ed25519, ML-KEM, HKDF, HMAC, hashes, Scrypt,
  AES-GCM, ChaCha20-Poly1305, AES-CBC, AES-CTR and Fernet. From PyNaCl only the plain X25519 function is recorded. Keys from
  anywhere else have an unknown origin. TLS, RSA, PBKDF2 and other libraries are not covered.
- AES-CBC and AES-CTR do not show whether a key was right. For them, the attacker hands in its guesses and the checker
  compares them with the true text.
- Code that passes a wrapped private key into other compiled parts of the library, such as certificate signing, may
  fail with a type error under the recorder.
- A Python started with `-S` or `-I` does not load the recorder.
- Recording takes time: about 10 to 100 microseconds per call, and the demo runs took 75 to 100% longer, with the relay
  and TLS tunnel included. See the measured tables in `evaluation/results/RESULTS.md`.
  For fast calls such as AES-GCM on short messages, the recorder takes far longer than the call itself.

## Proof

- **The attack is not fully independent of the recorder.** The attacker uses recipes from the same trace. If the
  recorder misses a step completely, engine and attacker may both miss it. The extra "try every key" round and the
  "ciphertext not found" rule reduce this risk but do not remove it.
- Failing to decrypt shows that these keys do not work. It does not show that no other attack exists.
- Breaking X25519 is simulated: the lab gives the attacker the private keys.
- The hybrid post-quantum exchange was built and tested in LockChat only, and only against the simulated break of X25519.
  This says nothing about attacks on ML-KEM. For other apps it remains advice.
- The second sandbox layer uses macOS `sandbox-exec`, which Apple marks as deprecated. Without it, for example on Linux,
  only the separate process and the Python audit hook remain. They stop our attacker's code, but they are not a strong
  barrier against hostile native code.

## Network view

- Everything runs on one computer. There is no real Wi-Fi, no other traffic, no delay and no lost packets.
- **TLS is assumed to hold.** KeyFall does not record TLS keys, because Python's TLS does not use the `cryptography`
  library. The check on the wire shows that no app data appears unencrypted, not that TLS cannot be broken.
- The server and the clients do not use TLS themselves. The lab adds a tunnel around them, with a certificate made for each
  run.
- The `.pcap` file has made-up IP and TCP headers. It is not a packet capture, and a real one was not tested.
- Only length and visible fields are measured. Timing patterns are not analyzed.
- Padding is built into LockChat only, and it hides message length, not who sends.

## Fix search

- It tries only the fixes that an app declares, in sets of up to three. It cannot invent a new design.
- Costs are for the recorded script and include the demo apps' way of fetching messages. Other apps will differ.

## Evaluation

- The random graphs and the solver were written for this project, by the same author as the engine. They share no code,
  but they could share a wrong idea about the rules.
- The demo apps and tiny protocols are small. Three pieces of real third-party software were recorded, but all are small,
  and our own scripts drive them. Good results here do not show the same accuracy for large real apps.
- With `age` and a broken X25519, KeyFall answers UNKNOWN for 9 checks where the attack fails. `age` does not send the
  receiver's public key, and KeyFall cannot know whether the attacker has it.
- The rule checker is our own simple version of a misuse checker. It is not CRYLOGGER, and its numbers say nothing about
  CRYLOGGER. It was made to find mistakes, not to predict which items a thief can read, so the comparison mainly shows
  that these are different questions.
- Bandit found nothing about cryptography in the demo apps. That is no fault of Bandit: it looks for risky function calls in
  source code, and these apps have none. The weaknesses are in the design of the protocols.
- Random graphs reuse keys far more than real apps do, which gives the rule checker many false alarms.
- Times were measured on one computer.
