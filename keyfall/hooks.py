"""Replaces parts of the `cryptography` library with recording versions.

Rules for every wrapper here:
  1. Call the real library first. If it raises, the app sees exactly that error and
     nothing is recorded.
  2. Return exactly what the library returned (or a key wrapper that behaves like it).
  3. Never change an argument.

Many of the library's classes are compiled and cannot be edited, so we swap the name in the
module for a Python class that holds the real object. X25519 and Ed25519 are different:
their public classes are Python ABCs, so only their constructors are swapped and the
original classes stay in place. That keeps `isinstance` checks in apps working.
"""

from __future__ import annotations

import base64
import os
import secrets as std_secrets
import sys
from typing import Any

from cryptography.hazmat.primitives import ciphers, hashes, hmac, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers import CipherContext, aead, modes
from cryptography.hazmat.primitives.ciphers import base as ciphers_base
from cryptography.hazmat.primitives.kdf import KeyDerivationFunction, hkdf, scrypt
from cryptography.hazmat.primitives.serialization import base as serialization_base

try:  # post-quantum key exchange, only in newer library versions
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:
    mlkem = None

RAW = (serialization.Encoding.Raw,)
_installed = False


def _unwrap(obj: Any) -> Any:
    return obj._o if isinstance(obj, _Wrapper) else obj


class _Wrapper:
    """Holds the real library object in `_o`."""

    __slots__ = ("_o", "__weakref__")

    def __init__(self, original: Any):
        self._o = original

    def __eq__(self, other: object) -> bool:
        return self._o == _unwrap(other)

    def __hash__(self) -> int:
        return hash(self._o)

    def __copy__(self):
        return self

    def __deepcopy__(self, memo: dict):
        return self

    def __repr__(self) -> str:
        return repr(self._o)


def install(rec) -> None:
    """Swap everything in. Must run before the app imports the library's names."""
    global _installed
    if _installed:
        return
    _installed = True
    _install_random(rec)
    wrap = _install_keys(rec)
    _install_loaders(rec, wrap)
    _install_hashes(rec)
    _install_kdfs(rec)
    _install_aead(rec)
    _install_block_ciphers(rec)
    _install_fernet(rec)
    _install_pynacl(rec)


# ---- randomness -------------------------------------------------------------------------


def _install_random(rec) -> None:
    """Record app calls for random bytes, so keys made this way have a known origin."""
    real_urandom, real_token = os.urandom, std_secrets.token_bytes

    def from_app() -> bool:
        # Ignore the standard library's own use, such as temporary file names.
        name = sys._getframe(2).f_globals.get("__name__", "").split(".")[0]
        return name in ("__main__", "secrets") or name not in sys.stdlib_module_names

    def urandom(size: int) -> bytes:
        out = real_urandom(size)
        if size >= 8 and from_app():
            rec.emit("random", source="os.urandom", out=rec.secret_out(out, random=True))
        return out

    def token_bytes(nbytes: int | None = None) -> bytes:
        out = real_token(nbytes)
        if len(out) >= 8 and from_app():
            rec.emit("random", source="secrets", out=rec.secret_out(out, random=True))
        return out

    os.urandom, std_secrets.token_bytes = urandom, token_bytes


# ---- X25519 and Ed25519 -----------------------------------------------------------------


def _install_keys(rec):
    def pub_id(raw: bytes) -> list:
        return [rec.id(raw), len(raw)]

    pub_key = rec.public_key

    class PublicKey(_Wrapper):
        __slots__ = ()

        def _kf_raw(self) -> bytes:
            return self._o.public_bytes_raw()

        def public_bytes(self, encoding, format):
            return self._o.public_bytes(encoding, format)

        def public_bytes_raw(self) -> bytes:
            return self._o.public_bytes_raw()

    class RecX25519PublicKey(PublicKey):
        __slots__ = ()

    class RecEd25519PublicKey(PublicKey):
        __slots__ = ()

        def verify(self, signature, data) -> None:
            self._o.verify(signature, data)
            pub = pub_key(self._kf_raw())
            rec.vouch("sign", pub[0], bytes(data))
            rec.emit("verify", pub=pub, sig=pub_id(bytes(signature)))

    class PrivateKey(_Wrapper):
        __slots__ = ()

        def _kf_raw(self) -> bytes:
            return self._o.private_bytes_raw()

        def private_bytes_raw(self) -> bytes:
            return self._o.private_bytes_raw()

        def private_bytes(self, encoding, format, encryption_algorithm) -> bytes:
            out = self._o.private_bytes(encoding, format, encryption_algorithm)
            if encoding not in RAW and isinstance(encryption_algorithm, serialization.NoEncryption):
                # A key file without a password: whoever holds the file holds the key.
                data = rec.secret_out(out)
                form = "pem" if encoding is serialization.Encoding.PEM else "der"
                if form == "pem" and format is serialization.PrivateFormat.OpenSSH:
                    form = "ssh"
                rec.emit("load", ins=[data], out=rec.secret_in(self._kf_raw()), form=form)
            return out

    class RecX25519PrivateKey(PrivateKey):
        __slots__ = ()

        def public_key(self):
            return RecX25519PublicKey(self._o.public_key())

        def exchange(self, peer_public_key) -> bytes:
            out = self._o.exchange(_unwrap(peer_public_key))
            peer = _unwrap(peer_public_key).public_bytes_raw()
            rec.emit("dh", priv=rec.secret_in(self._kf_raw()),
                     own_pub=pub_key(self._o.public_key().public_bytes_raw()),
                     peer_pub=pub_key(peer), guards=rec.guards(peer), out=rec.secret_out(out))
            return out

    class RecEd25519PrivateKey(PrivateKey):
        __slots__ = ()

        def public_key(self):
            return RecEd25519PublicKey(self._o.public_key())

        def sign(self, data) -> bytes:
            out = self._o.sign(data)
            rec.emit("sign", priv=rec.secret_in(self._kf_raw()), sig=pub_id(out))
            return out

    class RecKemPublicKey(PublicKey):
        """ML-KEM: anyone with the public key makes a secret and a ciphertext that carries it."""

        __slots__ = ()

        def encapsulate(self):
            shared, ct = self._o.encapsulate()
            pub = self._kf_raw()
            rec.emit("kem_seal", pub=pub_key(pub), ct=pub_id(ct), guards=rec.guards(pub), out=rec.secret_out(shared))
            return shared, ct

    class RecKemPrivateKey(PrivateKey):
        __slots__ = ()

        def public_key(self):
            return RecKemPublicKey(self._o.public_key())

        def decapsulate(self, ciphertext) -> bytes:
            shared = self._o.decapsulate(ciphertext)
            ct = bytes(ciphertext)
            rec.emit("kem_open", priv=rec.secret_in(self._kf_raw()), ct=pub_id(ct), guards=rec.guards(ct),
                     pub=pub_key(self._o.public_key().public_bytes_raw()), out=rec.secret_out(shared))
            return shared

    kinds = [("X25519", x25519.X25519PrivateKey, x25519.X25519PublicKey, RecX25519PrivateKey, RecX25519PublicKey),
             ("Ed25519", ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey, RecEd25519PrivateKey,
              RecEd25519PublicKey)]
    if mlkem:
        kinds += [("ML-KEM-768", mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, RecKemPrivateKey, RecKemPublicKey),
                  ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey,
                   type("RecKem1024Private", (RecKemPrivateKey,), {"__slots__": ()}),
                   type("RecKem1024Public", (RecKemPublicKey,), {"__slots__": ()}))]

    def wrap(key: Any, origin: str) -> Any:
        """Wrap a real key object, noting where it came from."""
        for alg, abc_priv, abc_pub, rec_priv, rec_pub in kinds:
            if isinstance(key, _Wrapper):
                return key
            if isinstance(key, abc_priv):
                raw, pub = key.private_bytes_raw(), key.public_key().public_bytes_raw()
                priv = rec.secret_out(raw) if origin == "generate" else rec.secret_in(raw)
                rec.emit("keypair", alg=alg, origin=origin, priv=priv, pub=pub_key(pub))
                return rec_priv(key)
            if isinstance(key, abc_pub):
                return rec_pub(key)
        return key

    for _, private, public, rec_private, rec_public in kinds:
        private.register(rec_private)  # so isinstance(wrapped, X25519PrivateKey) stays True
        public.register(rec_public)
        _swap_ctor(private, "generate", wrap, "generate")
        # ML-KEM private keys are stored as a seed.
        _swap_ctor(private, "from_private_bytes" if hasattr(private, "from_private_bytes") else "from_seed_bytes",
                   wrap, "load")
        _swap_ctor(public, "from_public_bytes", wrap, "load")
    return wrap


def _swap_ctor(cls, name: str, wrap, origin: str) -> None:
    real = getattr(cls, name)

    def ctor(_cls, *args, **kwargs):
        return wrap(real(*args, **kwargs), origin)

    ctor.__name__ = name
    ctor.__doc__ = real.__doc__
    setattr(cls, name, classmethod(ctor))


def _install_loaders(rec, wrap) -> None:
    """PEM and DER key loading."""
    for name, form in (("load_pem_private_key", "pem"), ("load_der_private_key", "der"),
                       ("load_pem_public_key", None), ("load_der_public_key", None)):
        real = getattr(serialization, name)

        def loader(data, *args, _real=real, _form=form, **kwargs):
            key = _real(data, *args, **kwargs)
            supported = isinstance(key, (x25519.X25519PrivateKey, ed25519.Ed25519PrivateKey,
                                         x25519.X25519PublicKey, ed25519.Ed25519PublicKey))
            if not supported:
                return key
            if _form:
                ins = [rec.secret_in(bytes(data))]
                password = args[0] if args else kwargs.get("password")
                if password is not None:
                    ins.append(rec.secret_in(bytes(password)))
                rec.emit("load", ins=ins, out=rec.secret_out(key.private_bytes_raw()), form=_form)
            return wrap(key, "load")

        loader.__name__ = name
        setattr(serialization, name, loader)
        if hasattr(serialization_base, name):
            setattr(serialization_base, name, loader)


# ---- hashes and HMAC --------------------------------------------------------------------


def _install_hashes(rec) -> None:
    RealHash, RealHMAC = hashes.Hash, hmac.HMAC

    class Hash(_Wrapper):
        __slots__ = ("_parts",)

        def __init__(self, algorithm, backend=None):
            super().__init__(RealHash(algorithm, backend))
            self._parts: list[bytes] = []

        @property
        def algorithm(self):
            return self._o.algorithm

        def update(self, data) -> None:
            self._o.update(data)
            self._parts.append(bytes(data))

        def copy(self):
            new = object.__new__(Hash)
            new._o, new._parts = self._o.copy(), list(self._parts)
            return new

        __copy__ = copy

        def finalize(self) -> bytes:
            out = self._o.finalize()
            rec.emit("hash", hash=self._o.algorithm.name,
                     ins=[rec.data_in(p) for p in self._parts if p], out=rec.secret_out(out))
            return out

        if hasattr(RealHash, "hash"):  # one-call form, only in newer library versions

            @staticmethod
            def hash(algorithm, data) -> bytes:
                out = RealHash.hash(algorithm, data)
                rec.emit("hash", hash=algorithm.name, ins=[rec.data_in(bytes(data))],
                         out=rec.secret_out(out))
                return out

    class HMAC(_Wrapper):
        __slots__ = ("_key", "_parts")

        def __init__(self, key, algorithm, backend=None):
            super().__init__(RealHMAC(key, algorithm, backend))
            self._key, self._parts = bytes(key), []

        @property
        def algorithm(self):
            return self._o.algorithm

        def update(self, data) -> None:
            self._o.update(data)
            self._parts.append(bytes(data))

        def copy(self):
            new = object.__new__(HMAC)
            new._o, new._key, new._parts = self._o.copy(), self._key, list(self._parts)
            return new

        __copy__ = copy

        def _record(self, name: str, out: bytes) -> None:
            rec.emit("hmac", hash=name, key=rec.secret_in(self._key),
                     ins=[rec.data_in(p) for p in self._parts if p], out=rec.secret_out(out))

        def finalize(self) -> bytes:
            name = self._o.algorithm.name
            out = self._o.finalize()
            self._record(name, out)
            return out

        def verify(self, signature) -> None:
            name = self._o.algorithm.name
            self._o.verify(signature)
            self._record(name, bytes(signature))

    hashes.HashContext.register(Hash)
    hashes.HashContext.register(HMAC)
    hashes.Hash, hmac.HMAC = Hash, HMAC


# ---- key derivation ---------------------------------------------------------------------


def _install_kdfs(rec) -> None:
    RealHKDF, RealExpand, RealScrypt = hkdf.HKDF, hkdf.HKDFExpand, scrypt.Scrypt

    class Kdf(_Wrapper):
        """derive, derive_into and verify all compute the same thing."""

        __slots__ = ()

        def _record(self, material: bytes, out: bytes) -> None:
            raise NotImplementedError

        def derive(self, key_material) -> bytes:
            out = self._o.derive(key_material)
            self._record(bytes(key_material), out)
            return out

        def verify(self, key_material, expected_key) -> None:
            self._o.verify(key_material, expected_key)
            self._record(bytes(key_material), bytes(expected_key))

        def derive_into(self, key_material, buffer) -> int:
            n = self._o.derive_into(key_material, buffer)
            self._record(bytes(key_material), bytes(memoryview(buffer)[:n]))
            return n

    def label(info: bytes) -> str | None:
        # Show the label only if it is a constant in the app's own source code.
        return info.decode("ascii", "replace") if info and rec.is_literal(info) else None

    class HKDF(Kdf):
        __slots__ = ("_p",)

        def __init__(self, algorithm, length, salt=None, info=None, backend=None):
            super().__init__(RealHKDF(algorithm, length, salt, info, backend))
            self._p = (algorithm.name, length, bytes(salt or b""), bytes(info or b""))

        def _record(self, material, out) -> None:
            name, length, salt, info = self._p
            # The salt can be secret (ratchets put the old root key there), so it is an input.
            rec.emit("hkdf", hash=name, length=length, ikm=rec.secret_in(material),
                     salt=rec.data_in(salt) if salt else None, info=rec.public(info),
                     label=label(info), out=rec.secret_out(out))

        if hasattr(RealHKDF, "extract"):

            @staticmethod
            def extract(algorithm, salt, key_material) -> bytes:
                out = RealHKDF.extract(algorithm, salt, key_material)
                salt = bytes(salt or b"")
                rec.emit("hkdf_extract", hash=algorithm.name, ikm=rec.secret_in(bytes(key_material)),
                         salt=rec.data_in(salt) if salt else None, out=rec.secret_out(out))
                return out

    class HKDFExpand(Kdf):
        __slots__ = ("_p",)

        def __init__(self, algorithm, length, info, backend=None):
            super().__init__(RealExpand(algorithm, length, info, backend))
            self._p = (algorithm.name, length, bytes(info or b""))

        def _record(self, material, out) -> None:
            name, length, info = self._p
            rec.emit("hkdf_expand", hash=name, length=length, ikm=rec.secret_in(material),
                     info=rec.public(info), label=label(info), out=rec.secret_out(out))

    class Scrypt(Kdf):
        __slots__ = ("_p",)

        def __init__(self, salt, length, n, r, p, backend=None):
            super().__init__(RealScrypt(salt, length, n, r, p, backend))
            self._p = (bytes(salt), length, n, r, p)

        def _record(self, material, out) -> None:
            salt, length, n, r, p = self._p
            rec.emit("scrypt", length=length, n=n, r=r, p=p, ikm=rec.secret_in(material),
                     salt=rec.public(salt), out=rec.secret_out(out))

    for cls in (HKDF, HKDFExpand, Scrypt):
        KeyDerivationFunction.register(cls)
    hkdf.HKDF, hkdf.HKDFExpand, scrypt.Scrypt = HKDF, HKDFExpand, Scrypt


# ---- authenticated encryption -----------------------------------------------------------


def _install_aead(rec) -> None:
    def make(Real, alg: str):
        class Aead(_Wrapper):
            __slots__ = ("_key",)

            def __init__(self, key):
                super().__init__(Real(key))
                self._key = bytes(key)

            @staticmethod
            def generate_key(*args, **kwargs) -> bytes:
                key = Real.generate_key(*args, **kwargs)
                rec.emit("random", source=f"{alg}.generate_key", out=rec.secret_out(key))
                return key

            def encrypt(self, nonce, data, associated_data) -> bytes:
                out = self._o.encrypt(nonce, data, associated_data)
                self._note("seal", nonce, bytes(data), out, associated_data)
                return out

            def decrypt(self, nonce, data, associated_data) -> bytes:
                out = self._o.decrypt(nonce, data, associated_data)
                self._note("open", nonce, out, bytes(data), associated_data)
                return out

            if hasattr(Real, "encrypt_into"):

                def encrypt_into(self, nonce, data, associated_data, buf) -> int:
                    n = self._o.encrypt_into(nonce, data, associated_data, buf)
                    self._note("seal", nonce, bytes(data), bytes(memoryview(buf)[:n]), associated_data)
                    return n

                def decrypt_into(self, nonce, data, associated_data, buf) -> int:
                    n = self._o.decrypt_into(nonce, data, associated_data, buf)
                    self._note("open", nonce, bytes(memoryview(buf)[:n]), bytes(data), associated_data)
                    return n

            def _note(self, op, nonce, plain, cipher, aad) -> None:
                rec.aead(op, alg, self._key, bytes(nonce), plain, cipher,
                         None if aad is None else bytes(aad))

        Aead.__name__ = Aead.__qualname__ = alg
        return Aead

    aead.AESGCM = make(aead.AESGCM, "AESGCM")
    aead.ChaCha20Poly1305 = make(aead.ChaCha20Poly1305, "ChaCha20Poly1305")


# ---- AES-CBC and AES-CTR ------------------------------------------------------------------


def _install_block_ciphers(rec) -> None:
    """The older Cipher interface. Fernet and many protocols use it. Only CBC and CTR are recorded."""
    RealCipher = ciphers.Cipher

    class Context(_Wrapper):
        """Collects the pieces and records one step at the end."""

        __slots__ = ("_note", "_in", "_out")

        def __init__(self, original, note):
            super().__init__(original)
            self._note, self._in, self._out = note, [], []

        def update(self, data) -> bytes:
            out = self._o.update(data)
            self._in.append(bytes(data))
            self._out.append(out)
            return out

        def update_into(self, data, buf) -> int:
            n = self._o.update_into(data, buf)
            self._in.append(bytes(data))
            self._out.append(bytes(memoryview(buf)[:n]))
            return n

        def finalize(self) -> bytes:
            out = self._o.finalize()
            self._note(b"".join(self._in), b"".join(self._out) + out)
            return out

        def __getattr__(self, name):  # reset_nonce, tag and so on
            return getattr(self._o, name)

    class Cipher(_Wrapper):
        __slots__ = ("_what",)

        def __init__(self, algorithm, mode, backend=None):
            super().__init__(RealCipher(algorithm, mode, backend))
            names = {modes.CBC: "AES-CBC", modes.CTR: "AES-CTR"}
            alg = names.get(type(mode)) if algorithm.name == "AES" else None
            iv = getattr(mode, "initialization_vector", None) or getattr(mode, "nonce", None)
            self._what = (alg, bytes(algorithm.key), bytes(iv)) if alg else None

        @property
        def algorithm(self):
            return self._o.algorithm

        @property
        def mode(self):
            return self._o.mode

        def _wrap(self, context, op: str):
            if self._what is None:
                rec.emit("warning", text=f"{self._o.algorithm.name} in mode {getattr(self._o.mode, 'name', 'none')} "
                                         "is not recorded, so data protected by it is unknown.")
                return context

            def note(given: bytes, made: bytes) -> None:
                alg, key, iv = self._what
                plain, cipher = (given, made) if op == "seal" else (made, given)
                bare = _unpad(plain) if alg == "AES-CBC" else None
                rec.aead(op, alg, key, iv, plain if bare is None else bare, cipher, None, padded=bare is not None)

            return Context(context, note)

        def encryptor(self):
            return self._wrap(self._o.encryptor(), "seal")

        def decryptor(self):
            return self._wrap(self._o.decryptor(), "open")

    CipherContext.register(Context)
    ciphers.Cipher = ciphers_base.Cipher = Cipher


def _unpad(plain: bytes) -> bytes | None:
    """CBC data usually ends in PKCS#7 padding. Returns the data without it, or None."""
    try:
        u = padding.PKCS7(128).unpadder()
        return u.update(plain) + u.finalize()
    except ValueError:
        return None


# ---- Fernet -------------------------------------------------------------------------------


def _install_fernet(rec) -> None:
    """Fernet is one compiled step in newer library versions, so it is recorded as one cipher."""
    from cryptography import fernet

    Real, RealMulti = fernet.Fernet, fernet.MultiFernet

    def raw(text) -> bytes:
        return base64.urlsafe_b64decode(text)

    class Fernet(_Wrapper):
        __slots__ = ("_key",)

        def __init__(self, key, backend=None):
            super().__init__(Real(key, backend))
            self._key = raw(key)

        @classmethod
        def generate_key(cls) -> bytes:
            key = Real.generate_key()
            rec.emit("random", source="Fernet.generate_key", out=rec.secret_out(raw(key)))
            return key

        def _note(self, op: str, plain, token) -> None:
            rec.aead(op, "Fernet", self._key, b"", bytes(plain), raw(token), None)

        def encrypt(self, data) -> bytes:
            token = self._o.encrypt(data)
            self._note("seal", data, token)
            return token

        def encrypt_at_time(self, data, current_time) -> bytes:
            token = self._o.encrypt_at_time(data, current_time)
            self._note("seal", data, token)
            return token

        def decrypt(self, token, ttl=None) -> bytes:
            data = self._o.decrypt(token, ttl)
            self._note("open", data, token)
            return data

        def decrypt_at_time(self, token, ttl, current_time) -> bytes:
            data = self._o.decrypt_at_time(token, ttl, current_time)
            self._note("open", data, token)
            return data

        def extract_timestamp(self, token) -> int:
            return self._o.extract_timestamp(token)

    def multi(fernets):
        rec.emit("warning", text="MultiFernet is not recorded, so data protected by it is unknown.")
        return RealMulti([_unwrap(f) for f in fernets])

    fernet.Fernet, fernet.MultiFernet = Fernet, multi


# ---- PyNaCl's X25519 ------------------------------------------------------------------------


def _install_pynacl(rec) -> None:
    """Some apps take only X25519 from PyNaCl and the rest from `cryptography`. Nothing else of PyNaCl is recorded."""
    try:
        import nacl.bindings as bindings
        import nacl.bindings.crypto_scalarmult as module
    except ImportError:
        return
    real_mult, real_base = bindings.crypto_scalarmult, bindings.crypto_scalarmult_base

    def crypto_scalarmult_base(n: bytes) -> bytes:
        pub = real_base(n)
        rec.emit("keypair", alg="X25519", origin="load", priv=rec.secret_in(bytes(n)), pub=rec.public_key(pub))
        return pub

    def crypto_scalarmult(n: bytes, p: bytes) -> bytes:
        out = real_mult(n, p)
        rec.emit("dh", priv=rec.secret_in(bytes(n)), own_pub=rec.public_key(real_base(n)),
                 peer_pub=rec.public_key(bytes(p)), guards=rec.guards(bytes(p)), out=rec.secret_out(out))
        return out

    for place in (bindings, module):
        place.crypto_scalarmult, place.crypto_scalarmult_base = crypto_scalarmult, crypto_scalarmult_base
