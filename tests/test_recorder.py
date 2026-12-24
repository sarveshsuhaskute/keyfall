"""The wrappers must behave like the library, and must record what happened."""

import json
import socket
import subprocess
import sys
import textwrap

import pytest

from keyfall import runner
from keyfall.engine import analyze
from keyfall.proof import prove

# A script that uses every supported primitive and prints what it got. It runs once with
# and once without the recorder. Both runs must print the same.
SAME = textwrap.dedent("""
    import copy, hashlib, hmac as std
    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives import hashes, hmac, serialization as s
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf import KeyDerivationFunction
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    def err(f):
        try: f()
        except Exception as e: return type(e).__name__
        return "no error"
    k = bytes(range(32)); H = hashes.SHA256
    a, b = X25519PrivateKey.from_private_bytes(k), X25519PrivateKey.from_private_bytes(k[::-1])
    print(a.exchange(b.public_key()).hex(), b.exchange(a.public_key()) == a.exchange(b.public_key()))
    print(isinstance(a, X25519PrivateKey), isinstance(a.public_key(), X25519PublicKey), isinstance(a, Ed25519PrivateKey))
    print(a.public_key() == X25519PublicKey.from_public_bytes(a.public_key().public_bytes_raw()), a.public_key() == b.public_key())
    pem = a.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    print(s.load_pem_private_key(pem, None).private_bytes_raw() == k, isinstance(s.load_pem_private_key(pem, None), X25519PrivateKey))
    print(err(lambda: X25519PrivateKey.from_private_bytes(b"short")), err(lambda: a.exchange("x")))
    e = Ed25519PrivateKey.from_private_bytes(k); sig = e.sign(b"hi"); print(sig.hex())
    e.public_key().verify(sig, b"hi"); print(err(lambda: e.public_key().verify(sig, b"no")))
    print(isinstance(e.public_key(), Ed25519PublicKey), copy.copy(e.public_key()) == e.public_key())
    for salt in (None, b"salt"):
        print(HKDF(H(), 42, salt, b"info").derive(k).hex())
    print(HKDFExpand(H(), 40, b"info").derive(k).hex(), isinstance(HKDF(H(), 32, None, None), KeyDerivationFunction))
    h = HKDF(H(), 32, None, None); h.derive(k); print(err(lambda: h.derive(k)))
    HKDF(H(), 32, None, None).verify(k, HKDF(H(), 32, None, None).derive(k)); print(err(lambda: HKDF(H(), 32, None, None).verify(k, k)))
    m = hmac.HMAC(k, H()); m.update(b"a"); n = m.copy(); m.update(b"b"); print(m.finalize().hex(), n.finalize().hex(), m.algorithm.name)
    print(err(lambda: m.update(b"x")), err(lambda: hmac.HMAC(k, H()).verify(k)))
    d = hashes.Hash(H()); d.update(b"a"); d.update(b"b"); print(d.finalize() == hashlib.sha256(b"ab").digest(), isinstance(d, hashes.HashContext))
    print(Scrypt(b"salt" * 4, 32, 2**10, 8, 1).derive(b"pw").hex())
    for C in (AESGCM, ChaCha20Poly1305):
        c = C(k).encrypt(b"n" * 12, b"plain", b"aad"); print(c.hex(), C(k).decrypt(b"n" * 12, c, b"aad"))
        print(err(lambda: C(k).decrypt(b"n" * 12, c, None)), err(lambda: C(b"bad")), err(lambda: C(k).encrypt(b"", b"", None)), isinstance(C(k), C))
        print(C(k).encrypt(b"n" * 12, bytearray(b"plain"), None).hex())
    print(len(AESGCM.generate_key(128)), len(AESGCM.generate_key(bit_length=256)), err(lambda: AESGCM.generate_key(100)), len(ChaCha20Poly1305.generate_key()))
""")


def record(tmp_path, code, name="app.py"):
    f = tmp_path / name
    f.write_text(textwrap.dedent(code))
    run_id = runner.record([sys.executable, str(f)], quiet=True, cwd=tmp_path)
    return runner.load(run_id)


def test_wrapped_library_behaves_the_same(tmp_path):
    f = tmp_path / "same.py"
    f.write_text(SAME)
    plain = subprocess.run([sys.executable, str(f)], capture_output=True, text=True)
    assert plain.returncode == 0, plain.stderr
    f.write_text(SAME + "\nimport keyfall; assert keyfall.active()\nopen('out.txt','w').write('recorded')")
    # Run through the command line, as a user would.
    done = subprocess.run([sys.executable, "-m", "keyfall", "run", "--", "python", str(f)], capture_output=True,
                          text=True, cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out.txt").read_text() == "recorded"
    assert done.stdout.startswith(plain.stdout)


def test_ordinary_apps_need_no_changes(tmp_path):
    """No keyfall import at all. Keys inside decrypted JSON are still linked, and holding is assumed."""
    trace, g = record(tmp_path, """
        import base64, json, os
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        outer, inner, n = AESGCM.generate_key(256), AESGCM.generate_key(256), os.urandom(12)
        box = AESGCM(outer).encrypt(n, json.dumps({"k": base64.b64encode(inner).decode()}).encode(), None)
        got = base64.b64decode(json.loads(AESGCM(outer).decrypt(n, box, None))["k"])
        AESGCM(got).encrypt(n, b"the real message", None)
    """)
    assert {o["op"] for o in trace.ops} >= {"random", "seal", "open", "contains"}
    assert len(g.items) == 1  # the wrapped key is not mistaken for a message
    assert not g.unknown.keys() & {e.inputs[0] for e in g.edges if e.rule == "decrypt"}
    assert any("never called keyfall.store" in w for w in g.warnings)


def test_unknown_key_gives_a_warning(tmp_path):
    _, g = record(tmp_path, """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = bytes((i * 7 + 3) % 251 for i in range(32))
        AESGCM(key).encrypt(b"n" * 12, b"secret message", None)
    """)
    assert any(w.startswith("UNKNOWN ORIGIN") for w in g.warnings)


def test_slices_and_joins_are_found_without_help(tmp_path):
    trace, _ = record(tmp_path, """
        import os
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        a, b = AESGCM.generate_key(256), AESGCM.generate_key(256)
        both = HKDF(hashes.SHA256(), 64, None, b"x").derive(a + b)
        AESGCM(both[32:]).encrypt(b"n" * 12, b"secret message", None)
    """)
    assert [o["op"] for o in trace.ops if o["op"] in ("concat", "slice")] == ["concat", "slice"]


def test_a_secret_used_as_a_public_parameter_is_flagged(tmp_path):
    _, g = record(tmp_path, """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        k = AESGCM.generate_key(256)
        key = HKDF(hashes.SHA256(), 32, None, k).derive(AESGCM.generate_key(256))
        AESGCM(key).encrypt(b"n" * 12, b"secret message", None)
    """)
    assert any("treats it as secret" in w for w in g.warnings)


def test_forked_children_are_recorded(tmp_path):
    trace, _ = record(tmp_path, """
        import os
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        AESGCM.generate_key(256)
        if os.fork() == 0:
            AESGCM.generate_key(128); os._exit(0)
        os.wait()
    """)
    assert len({o["pid"] for o in trace.ops}) == 2


def test_api_does_nothing_outside_keyfall(tmp_path):
    f = tmp_path / "plain.py"
    f.write_text("import keyfall\nkeyfall.store('a', b'1'); keyfall.delete('a'); keyfall.link([b'a'], b'b', 'x')\n"
                 "keyfall.received(b'x'); keyfall.item('t'); keyfall.event('e'); print(keyfall.active())")
    r = subprocess.run([sys.executable, str(f)], capture_output=True, text=True)
    assert r.stdout.strip() == "False", r.stderr


def test_own_app_through_the_relay(tmp_path):
    """The documented way to record your own client and server: keyfall run --relay LISTEN:TARGET."""
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1", 0)), b.bind(("127.0.0.1", 0))
        listen, target = a.getsockname()[1], b.getsockname()[1]
    (tmp_path / "own.py").write_text(textwrap.dedent(f"""
        import os, socket, threading, time
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        server, got = socket.create_server(("127.0.0.1", {target})), []
        def accept():
            conn, _ = server.accept()
            while data := conn.recv(4096): got.append(data)
        t = threading.Thread(target=accept); t.start()
        for _ in range(100):  # the relay needs a moment to start
            try: c = socket.create_connection(("127.0.0.1", {listen})); break
            except OSError: time.sleep(0.05)
        key, nonce = AESGCM.generate_key(256), os.urandom(12)
        c.sendall(nonce + AESGCM(key).encrypt(nonce, b"raw bytes, not JSON", None)); c.close(); t.join()
        assert b"".join(got)[:12] == nonce
    """))
    r = subprocess.run([sys.executable, "-m", "keyfall", "run", "--relay", f"{listen}:{target}", "--", "python",
                        "own.py"], capture_output=True, text=True, cwd=tmp_path, timeout=60)
    assert r.returncode == 0, r.stderr
    trace, g = runner.load(r.stdout.split("Run ")[1].split(":")[0])
    a = analyze(g, "stolen_device", next(iter(g.devices)), 1 << 62)
    assert list(a.status.values()) == ["READABLE"]  # the ciphertext was found in the captured bytes
    assert prove(g, a, trace.meta["run_id"])["ok"]


@pytest.mark.parametrize("bad", ["../x", "", "a/b", "x\0"])
def test_run_ids_cannot_leave_the_folder(bad):
    from keyfall import paths

    with pytest.raises(ValueError):
        paths.run_dir(bad)


def test_trace_lists_time_process_device_and_parameters(runs):
    trace, _ = runner.load(runs["chat_weak"])
    op = next(o for o in trace.ops if o["op"] == "hkdf")
    assert op["t"] > 0 and op["pid"] and op["device"] and op["length"] == 32 and op["hash"] == "sha256"
    assert len(op["ikm"][0]) == 32 and json.dumps(op)


def test_more_primitives_behave_the_same(tmp_path):
    """ML-KEM, AES-CBC, AES-CTR and Fernet, with and without the recorder."""
    code = textwrap.dedent("""
        import os
        from cryptography.fernet import Fernet, InvalidToken
        from cryptography.hazmat.primitives.asymmetric import mlkem
        from cryptography.hazmat.primitives.ciphers import Cipher, CipherContext, algorithms, modes
        k = mlkem.MLKEM768PrivateKey.from_seed_bytes(bytes(range(64)))
        ss, ct = k.public_key().encapsulate()
        print(k.decapsulate(ct) == ss, len(ct), isinstance(k, mlkem.MLKEM768PrivateKey), k.private_bytes_raw().hex())
        print(isinstance(k, mlkem.MLKEM1024PrivateKey), len(mlkem.MLKEM1024PrivateKey.generate().public_key().encapsulate()[1]))
        for mode in (modes.CBC(b"i" * 16), modes.CTR(b"i" * 16), modes.ECB(), modes.GCM(b"i" * 12)):
            c = Cipher(algorithms.AES(b"k" * 32), mode); e = c.encryptor()
            out = e.update(b"0123456789abcdef") + e.update(b"0123456789abcdef") + e.finalize()
            print(out.hex(), isinstance(e, CipherContext), type(c.mode).__name__, getattr(e, "tag", None) if mode.name == "GCM" else "")
        f = Fernet(Fernet.generate_key()); print(f.decrypt(f.encrypt(b"token")))
        try: f.decrypt(b"bad")
        except InvalidToken: print("bad token")
    """)
    f = tmp_path / "more.py"
    f.write_text(code)
    plain = subprocess.run([sys.executable, str(f)], capture_output=True, text=True)
    done = subprocess.run([sys.executable, "-m", "keyfall", "run", "--", "python", str(f)], capture_output=True,
                          text=True, cwd=tmp_path)
    assert plain.returncode == 0 and done.returncode == 0, plain.stderr + done.stderr
    assert done.stdout.startswith(plain.stdout)
