# Decisions

Choices made where the task left room, and why.

## Recorder

- **`sitecustomize` starts the recorder.** Python loads it before the app, also in child processes, so apps with many
  processes need no changes. If the user's Python has its own `sitecustomize`, that one still runs.
- **Class swapping.** Most library classes are compiled and cannot be edited, so the names in the modules are replaced.
  X25519 and Ed25519 keep their original classes, and only the constructors are swapped, so `isinstance` still works.
- **`os.urandom` and `secrets.token_bytes` are recorded too.** Many apps make keys this way. Without this, those keys
  would all be UNKNOWN.
- **All values are IDs in the trace, public ones as well.** Only sizes, names and numeric settings are readable. This is
  stricter than needed, but easy to test. The one exception: an HKDF label is shown if it is a constant in the app's code.
- **Constants in the app's code are known to the attacker.** This finds hard-coded keys.
- **Three more API calls:** `device`, `item` and `event`. They only add names and marks. `received` got a `source`, so a
  passphrase typed by a user is not confused with a value of unknown origin.
- **A step declared with `link` that KeyFall cannot repeat gives UNKNOWN.** Calling it READABLE could not be proved, and
  calling it safe would be wrong.

- **More recording than first planned:** ML-KEM, AES-CBC, AES-CTR, Fernet, and the X25519 function of PyNaCl. Software
  written by other people needed them.
- **A single repeated byte, such as 32 zero bytes, counts as public.** Anyone would guess it.
- **Three more searches for the Noise library:** ciphertexts inside joined values, a secret followed by counter bytes, and
  public transcript hashes used as associated data (no warning for these).
- **Padding removal is followed.** With padding switched on, a leaked server's backup no longer seemed to hold the pinned
  messages, so KeyFall called them safe, and the attack "agreed". Comparing runs with and without padding showed it. Standard
  padding is now followed. Other changes to a message are still missed, see LIMITATIONS.md.

## Engine

- **Saved data that KeyFall cannot read makes a device UNKNOWN.** The DoubleRatchet package saves its keys as text, one
  character per byte. An early version did not recognize this and wrongly called messages safe after a theft. Our own apps
  could never have shown this mistake. The encoding was added, and unread content now counts as UNKNOWN.
- **The active attacker is a prediction only.** Proving it would need a program that takes over a user's identity in a
  running app. We decided not to build one. The engine rule, the labels and three hand-worked protocols were built instead.
- **A public key without a visible signature gives UNKNOWN, not READABLE,** for the active attacker.

- **Unknown ciphertext is not safe.** An early version called LockShare's files safe because their ciphertext was not
  recognized in the traffic, and the attack "agreed" for the same reason. Now such data becomes UNKNOWN, with a warning.
- **Each plaintext belongs to its ciphertext.** Two messages with the same text stay separate.
- **A peer that was not recorded** has an unknown private key, so data behind it is UNKNOWN.
- **A removed member** also keeps secrets it only used and never stored.
- **Time is chosen in steps.** The disaster happens just after a step has finished. This makes runs comparable.
- **Public keys and ciphertexts are not listed as stolen secrets.** The attacker gets them from the traffic anyway.
- **Empty payloads and encrypted public keys are not items.** Noise handshakes send them, and counting them would inflate
  every result.

## Proof

- **The attacker gets all recipes, not only the predicted path.** This makes the check harder to pass: it could find
  something the engine missed.
- **Broken X25519 is simulated** by giving the attacker the private keys, and this is always shown.

## Apps

- **LockChat has disappearing messages.** If phones kept all text, stealing one would show the past whatever the keys do.
- **Fresh Diffie-Hellman runs every 4 messages** in LockChat, so that healing is visible in a short script.
- **Passphrases are random (100 bits or more)** and never stored on the phone.
- **LockChat has two scenarios and LockShare has one.** All are fixed scripts.
- **One-time and shared public keys are signed** in both apps. Before, a bad server could have swapped them without a theft.
- **`age` runs with an empty home folder,** so it never touches the real SSH keys of the person running the lab.

## Network

- **A tunnel instead of TLS inside the apps.** The relay adds TLS 1.3 around the lab traffic, so the apps, including the
  third-party ones, stay unchanged.
- **Two copies of the traffic.** The exposure engine still works on the copy inside TLS, so its meaning did not change.
- **The packet file is built, not captured,** because capturing needs admin rights. Tests check that `tcpdump` reads it and
  that the checksums are correct.
- **Padding is not a fix in the fix search.** It reduces no exposure, so it could never be chosen. It is shown in the Network
  view.

## Fix search

- UNKNOWN counts as exposed when sets of fixes are compared.
- Runs made by the search are hidden from the run list and deleted when the program ends.

## Evaluation

- **Hand-worked answers that were corrected.** The first comparison agreed on all 53 items of the first 28 protocols. The *healing* answer was wrong
  on paper for three protocols: two had the theft one step too late, and one used "healed" where nothing had been exposed
  after the theft. The answers were corrected, not the engine.
- Of the eight protocols added later, all answers were right at the first comparison except one. The Fernet case showed a gap
  in the recorder, because newer library versions run Fernet in compiled code. The recorder was fixed, not the answer. The
  two protocols added after that were right at the first comparison.
- **All sets of up to three fixes** are attacked for the main LockChat script, and single fixes for the shorter one, so that
  the evaluation stays near one minute.
- **The brute-force solver had two mistakes**, both found by comparing with the engine. It credited a device with values
  whose making was never recorded, and it gave a device the other side's private key after a Diffie-Hellman. Both were
  fixed in the solver, because the engine was right by the rules in DESIGN.md.
- **The time-ignored baseline** gives the attacker everything the device holds at any time in the run, before or after the
  theft.
- Call times are the best of five rounds, taking turns, because other work can only slow a round down.

## Dashboard

- **The question is the interface.** Device, disaster and moment are parts of one sentence that can be changed.
- **Shape and symbol show the status as well as color:** square with eye, ring with lock, dashed diamond with question mark.
- The typeface is Atkinson Hyperlegible, made for easy reading. It is included, so nothing is loaded from the internet.
- `tests/` use their own folder and never touch the user's runs.
