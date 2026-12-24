# Related work

All pages below were opened on 24 December 2026. For the papers, the abstract page was read, not the full text, unless
noted. KeyFall does not claim to be the first tool of its kind.

## Short comparison

| | Looks at | Main question | Theft at a chosen time | Decrypts real traffic |
|---|---|---|---|---|
| CRYLOGGER [1] | Running Android apps | Does the app break a crypto rule? | No | No |
| ProVerif [2, 3] | A model written by a person | Can any attacker break this property? | Can be modeled | No |
| Tamarin [4, 5] | A model written by a person | Is there a proof or an attack? | Can be modeled | No |
| KeyFall | Running Python apps | What does this theft expose, now and later? | Yes | Yes, lab traffic |

The "No" entries describe the main purpose given in the sources, not every possible use.

## CRYLOGGER

CRYLOGGER logs the parameters passed to crypto APIs while an app runs, and checks them later against a list of crypto
rules. Its authors analyzed 1780 Android apps with it [1]. KeyFall borrows the same basic idea: record at run time,
analyze later.

The question is different. A rule checker finds mistakes such as constant keys and weak passwords. Every single call in
weak LockChat is fine by itself: strong algorithms, random keys, fresh nonces. The problem is *who still holds which key,
and when*. KeyFall follows keys across devices and time, but it checks far fewer kinds of mistakes and has not been
tried on real-world apps.

The evaluation also runs **Bandit**, a widely used security linter for Python, on the weak demo apps. It reports nothing. This
shows the same point with a tool we did not write: single calls can all be fine while the design is weak.

## ProVerif and Tamarin

Both tools check a *model* of a protocol against a symbolic attacker.

- **ProVerif** works in the Dolev-Yao model and uses Horn clauses [2]. Its method can handle an unbounded number of
  sessions [3].
- **Tamarin** can prove properties or find attacks. Models use rewrite rules, and properties can talk about points in
  time [4]. Its manual shows how to let an agent's long-term key be revealed to the attacker [5]. A team at ETH Zurich
  used Tamarin to verify Apple's iMessage PQ3, including its key ratchets with unbounded loops [6].

These tools give much stronger results than KeyFall. A proof covers every run of the model. KeyFall covers only the runs
that happened. In return, KeyFall needs no model: it looks at the program that really ran, so it can find a key that the
code forgot to delete. It also shows the decrypted messages. The rules in KeyFall are close to the symbolic view: they
treat algorithms as perfect boxes that open only with the right key. A good project could use both: a prover for the
design, and KeyFall for one running program.

## Forward secrecy and healing

- The **Double Ratchet** specification explains why a chain of keys protects the past (forward security), and why
  recovery after a theft needs new secret input. It says that its sending and receiving chains alone do not give break-in
  recovery [7]. KeyFall measures the same effect: *forward keys* protects the past, but only *fresh DH* heals. It also
  measures it in a real implementation by someone else, the DoubleRatchet package from PyPI [11].
- **Post-compromise security** was defined by Cohn-Gordon, Cremers and Garratt. They show that some guarantees are
  possible even when talking to a party whose secrets were stolen [8]. KeyFall's healing time is a simple, measured
  version for one run and a listening attacker.

## Harvest now, decrypt later

An attacker can store encrypted traffic today and decrypt it after a future breakthrough.

- **RFC 9954** describes hybrid key exchange in TLS 1.3. It names this threat of "retroactive decryption" as a reason to
  move early. The goal is a shared secret that stays secure as long as one of the combined methods is unbroken [9]. This
  is the basis of LockChat's hybrid fix, which joins an X25519 and an ML-KEM-768 secret in one HKDF.
- **Blanco-Romero and others** study the attacker's costs for TLS, QUIC and SSH. In their model, storing traffic is cheap,
  and the main question is the cost of decryption. They find that changing keys often and using larger keys raise that
  cost [10].

KeyFall's *broken algorithm* disaster shows the result of such an attack on one app. It says nothing about when, or if,
X25519 will be broken.

## Transport security and traffic analysis

- **TLS 1.3** states that it does not hide the length of the data it sends, and that endpoints can pad records against
  traffic analysis [13]. It also warns that length and timing of encrypted packets give information away. KeyFall measures
  this for one run.
- **RFC 10024** defines the X25519MLKEM768 key exchange for TLS 1.3 [14], which the lab tunnel negotiates.

## The Noise framework

The Noise specification says of its one-way handshakes that if the recipient's long-term private key is compromised, even
later, the payload can be decrypted [15]. KeyFall shows exactly that for pattern `N`, and shows the difference when both
sides add fresh keys in `XX`. WireGuard uses a Noise handshake, `Noise_IK` [16]. KeyFall did not test WireGuard or the `IK`
pattern. The library that was recorded is noiseprotocol [17]; the other recorded file tool is `age` [12].

## Sources

1. L. Piccolboni, G. Di Guglielmo, L. P. Carloni, S. Sethumadhavan. *CRYLOGGER: Detecting Crypto Misuses Dynamically.*
   IEEE S&P 2021. https://arxiv.org/abs/2007.01061
2. B. Blanchet, V. Cheval and others. *ProVerif*, project page. https://bblanche.gitlabpages.inria.fr/proverif/
3. B. Blanchet. *Automatic Verification of Correspondences for Security Protocols.* 2008.
   https://arxiv.org/abs/0802.3444
4. *The Tamarin Prover*, project page. https://tamarin-prover.com/
5. *Tamarin manual, Property Specification*, read in part.
   https://tamarin-prover.com/manual/master/book/007_property-specification.html
6. F. Linker, R. Sasse, D. Basin. *A Formal Analysis of Apple's iMessage PQ3 Protocol.* USENIX Security 2025.
   https://eprint.iacr.org/2024/1395
7. Signal. *The Double Ratchet Algorithm*, read in part. https://signal.org/docs/specifications/doubleratchet/
8. K. Cohn-Gordon, C. Cremers, L. Garratt. *Post-Compromise Security.* IEEE CSF 2016.
   https://eprint.iacr.org/2016/221
9. D. Stebila, S. Fluhrer, S. Gueron. *RFC 9954: Hybrid Key Exchange in TLS 1.3.* July 2026, read in part.
   https://www.rfc-editor.org/rfc/rfc9954.html
10. J. Blanco-Romero, F. Almenares Mendoza, C. García Rubio, C. Campo, D. Díaz Sánchez. *On the Practical Feasibility of
    Harvest-Now, Decrypt-Later Attacks.* 2026. https://arxiv.org/abs/2603.01091
11. T. Henkes (Syndace). *DoubleRatchet* 1.3.0, Python package, source code read in part.
    https://pypi.org/project/DoubleRatchet/
12. J. Lieb. *age* (pyage) 0.5.1, Python package, source code read in part. https://github.com/jojonas/pyage
13. E. Rescorla. *RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3.* 2018, read in part.
    https://www.rfc-editor.org/rfc/rfc8446.html
14. K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan, D. Stebila. *RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key
    Agreement Mechanisms for TLS 1.3.* August 2026, read in part. https://datatracker.ietf.org/doc/rfc10024/
15. T. Perrin. *The Noise Protocol Framework*, revision 34, 2018, read in part. https://noiseprotocol.org/noise.html
16. *WireGuard: Protocol & Cryptography*, read in part. https://www.wireguard.com/protocol/
17. P. Lizonczyk. *noiseprotocol* 0.3.1, Python package, source code read in part.
    https://github.com/plizonczyk/noiseprotocol
