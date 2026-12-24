# 25 likely viva questions

If they ask whether it works on code you did not write: yes, on three pieces of software. The DoubleRatchet package showed
forward secrecy and healing, and it also revealed a mistake in KeyFall that our own apps had hidden (see DECISIONS.md).
The Noise library showed why its one-way handshake has no forward secrecy.

**1. What does KeyFall do, in one sentence?**
It tells you which data a stolen secret exposes, when the app is safe again and what the smallest fix is, and it proves
the answer by really decrypting captured traffic.

**2. Why is strong encryption not enough?**
Because attackers steal keys instead of breaking ciphers. What matters then is which keys exist, who holds them and for
how long.

**3. What is forward secrecy?**
A key stolen today does not open messages from the past. It needs new keys made by a one-way step, and the old keys must
be deleted.

**4. What is healing, or post-compromise security?**
After a theft, new messages become safe again. It needs a fresh secret that the thief does not have, such as a new
Diffie-Hellman exchange.

**5. Why does a hash ratchet protect the past but not the future?**
One-way steps cannot be reversed, so old keys stay hidden. But the thief can run the same steps forward and get every
later key.

**6. Why does a fresh Diffie-Hellman heal the group?**
Both new private keys are made after the theft and never sent. The thief sees only public keys, which do not give the
shared secret.

**7. Why a hypergraph and not a normal graph?**
Some steps need several things together, for example a key and a ciphertext. A normal edge has only one start. A hypergraph
edge can have many inputs, and it works only when all are known.

**8. How does the engine find everything the attacker can learn?**
It starts with what the attacker has, applies every rule whose inputs are known, and repeats until nothing new appears.

**9. How do you know the search stops?**
There is a fixed number of values. Each round adds at least one or ends the search.

**10. How is the shortest path found?**
With Dijkstra's algorithm extended to hypergraphs. Each step costs 1 plus the cost of its inputs.

**11. How can you record keys without leaking them?**
The trace holds only HMAC-SHA256 IDs made with a random secret. The same key gets the same ID, but the ID does not reveal
it. Real bytes go to a separate, owner-only vault.

**12. Why HMAC and not a plain SHA-256 hash?**
Anyone could hash a guess, such as a short message, and compare. With HMAC they also need the run secret.

**13. How does KeyFall record an app without changing its code?**
Python loads a start-up file first. It replaces classes in the `cryptography` library with wrappers that call the real
ones and take notes.

**14. How does it know a key was inside a message?**
Inside the app's memory it searches each decrypted message for known keys, as raw bytes, hex and base64. It writes down
only the position.

**15. What does UNKNOWN mean?**
KeyFall did not see where a needed value came from. The attacker may or may not have it, so we do not call the data safe.

**16. Does NOT REACHABLE mean secure?**
No. It means no path exists under our rules, for the run we recorded. It is not a proof of security.

**17. How do you prove a prediction?**
A separate process gets only the traffic, the stolen secrets and recipes without secret values. It derives the keys and
decrypts. A checker compares the result with the true messages.

**18. How do you know the attacker does not cheat?**
It starts after the app has ended, with an empty environment. A sandbox blocks all other files, the network and new
processes. A test tries to break out, and another shows that the recipes alone open nothing.

**19. What if prediction and attack disagree?**
A red ENGINE ERROR appears. On the demo apps this happened 0 times in 24,813 item checks. To show that the check can fail, we
broke the engine in 14 ways. The attack noticed 13, and the hand-worked answers noticed the last one.

**20. Did you break X25519?**
No. We simulate it. The lab gives the attacker the private keys that a future quantum computer might find, and the
dashboard says so.

**21. What is harvest now, decrypt later?**
An attacker stores encrypted traffic today and waits for a computer that can break the key exchange. Changing the
algorithm later does not protect the stored traffic.

**22. What would you do about it?**
Use a hybrid exchange: X25519 and ML-KEM together, with both secrets in one HKDF. The attacker must then break both. We built
this in LockChat. With X25519 broken, exposed items went from 21 to 0. The break itself is simulated.

**23. Why does the passphrase backup use Scrypt?**
Scrypt is slow and needs memory, so guessing is expensive. It does not save a weak passphrase, which can still be guessed.

**24. How is KeyFall different from ProVerif, Tamarin and CRYLOGGER?**
ProVerif and Tamarin check a model and can prove things for all runs. KeyFall looks at one real run and needs no model.
CRYLOGGER checks single calls against rules, while KeyFall follows keys across devices and time.

**25. What are the biggest weaknesses of your project?**
It sees only what was run and mostly one library. The proof covers a thief who listens; a thief who also sends messages is
only predicted. It trusts the app's reports about stored keys. Python cannot guarantee
that deleted keys leave memory. And engine and attacker share the same recording, so a step the recorder misses could be
missed by both. One known case: if an app changes a message and copies it elsewhere, KeyFall can wrongly call it safe.

## Extra questions on the network features

**What can someone on the same Wi-Fi see?**
The TLS version, the cipher suite, the key exchange group, and the size and time of every record. In the lab, none of the
app's data was visible.

**If there is TLS, why do you need end-to-end encryption?**
TLS ends at the server. The server, or anyone who controls it, sees everything inside TLS. End-to-end encryption keeps the
content from the server too.

**Does TLS hide the length of a message?**
No. The record is the message plus a fixed overhead. Padding hides it: with every message filled to 256 bytes, all
ciphertexts have the same size. The cost is more bytes.

**What is X25519MLKEM768?**
A hybrid key exchange for TLS 1.3 that uses X25519 and ML-KEM-768 together. The lab's tunnel negotiated it. Someone who
records the traffic must break both.

**What did the Noise test show?**
In pattern `N` the sender uses only the receiver's long-term key. Stealing that key later opens every message. In `XX` both
sides add fresh keys, so the long-term keys alone open nothing; only the session in progress is exposed.

**Is your `.pcap` a real capture?**
No. The TLS bytes are real, but KeyFall wrote the IP and TCP headers, because capturing needs admin rights.

**Why is the risk map of the weak app almost all the same number?**
The group key never changes and old one-time keys are kept, so whenever a member's phone is taken, it opens nearly
everything.
