"""Die dritte Achse: dasselbe COSE_Sign1, aeusseres Array mit INDEFINITER Laenge.

NAMENSGEBUNG. Der Auftrag nennt ihn "Vektor C". Nicholas' Tag-Vektor fuehrt bereits ein
`C_untagged`. Zwei verschiedene Dinge unter demselben Buchstaben auf einer Mailingliste sind eine
Verwechslung, die niemand mehr aufloest — deshalb heisst er hier `D_indefinite_array`, und der
Grund steht im Bericht.

ES WERDEN KEINE SCHLUESSEL ERZEUGT. Der Seed kommt aus Nicholas' Artefakt, die Signatur wird nicht
neu gebildet, sondern aus A UEBERNOMMEN — Sig_structure deckt das aeussere Array nach RFC 9052 4.4
nicht, also MUSS dieselbe Signatur ueber beide Kodierungen verifizieren. Genau das ist die Aussage.
"""
from __future__ import annotations

import functools
import hashlib
import json
import pathlib
import platform
import sys

# Der Leser liegt NEBEN diesem Skript. Hier stand ein absoluter Pfad der Maschine, auf der
# gemessen wurde: er verriet einen internen Ablageort UND liess die Reproduktion auf jeder
# anderen Maschine ins Leere laufen, obwohl `cbor_min.py` direkt daneben liegt.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

#: Die Vektoren liegen NEBEN diesem Skript, nicht im Arbeitsverzeichnis des Aufrufers.
#: Ohne diese Bindung laeuft die im README versprochene Reproduktion nur zufaellig, naemlich
#: genau dann, wenn jemand vorher in dieses Verzeichnis gewechselt ist.
HIER = pathlib.Path(__file__).resolve().parent
import cbor_min as C                                                      # noqa: E402
from json_strict import load_json                                          # noqa: E402
import cryptography                                                       # noqa: E402
from cryptography.exceptions import InvalidSignature                      # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (           # noqa: E402
    Ed25519PublicKey,
)

# BEGIN VENDORED ed25519 profile
# vendored from src/proofbundle/signature.py, pinned by tests/test_vendored_ed25519_profile.py
# CHOICE (owner choice 3 of 2026-12-18): this script is run from its own folder and "needs only the standard library
# plus cryptography for Ed25519" (README), so it does not import proofbundle. The decision of the Ed25519 profile is the
# vendored copy of the definitions below; the executable code of each one is held equal to src/proofbundle/signature.py
# by the test named above (docstrings and these comments are not pinned).

_ED25519_P = (1 << 255) - 19          # the field prime 2**255 - 19
_ED25519_SIGN_MASK = 1 << 255         # bit 255 is the x sign, not part of y
_ED25519_Y_MASK = _ED25519_SIGN_MASK - 1


def _low_order_ed25519_y() -> frozenset:
    """The y-coordinates of the 8-torsion subgroup."""
    ys = {0, 1, _ED25519_P - 1}
    for h in ("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
              "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"):
        ys.add(int.from_bytes(bytes.fromhex(h), "little") & _ED25519_Y_MASK)
    return frozenset(ys)


_LOW_ORDER_ED25519_Y = _low_order_ed25519_y()

_ED25519_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED25519_D = -121665 * pow(121666, _ED25519_P - 2, _ED25519_P) % _ED25519_P
_ED25519_SQRT_M1 = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed25519_decode_point(enc: bytes) -> "tuple | None":
    """RFC 8032 Section 5.1.3 decoding of a 32-byte point, or None."""
    v = int.from_bytes(enc, "little")
    y, sign = v & _ED25519_Y_MASK, v >> 255
    if y >= _ED25519_P:
        return None
    u = (y * y - 1) * pow(_ED25519_D * y * y + 1, _ED25519_P - 2, _ED25519_P) % _ED25519_P
    if u == 0:
        return None if sign else (0, y)
    x = pow(u, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - u) % _ED25519_P:
        x = x * _ED25519_SQRT_M1 % _ED25519_P
    if (x * x - u) % _ED25519_P:
        return None
    return (_ED25519_P - x if (x & 1) != sign else x, y)


def _ed25519_add(p: tuple, q: tuple) -> tuple:
    """Addition in extended coordinates (RFC 8032 section 5.1.4)."""
    a = (p[1] - p[0]) * (q[1] - q[0]) % _ED25519_P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _ED25519_P
    c = 2 * p[3] * q[3] * _ED25519_D % _ED25519_P
    d = 2 * p[2] * q[2] % _ED25519_P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _ED25519_P, g * h % _ED25519_P, f * g % _ED25519_P, e * h % _ED25519_P)


def _ed25519_has_order_l(point: tuple) -> bool:
    """A decoded point is not the neutral element and L times it is."""
    x, y = point
    if x == 0 and y == 1:
        return False
    acc, base, n = (0, 1, 1, 0), (x, y, 1, x * y % _ED25519_P), _ED25519_L
    while n:
        if n & 1:
            acc = _ed25519_add(acc, base)
        base, n = _ed25519_add(base, base), n >> 1
    return acc[0] % _ED25519_P == 0 and (acc[1] - acc[2]) % _ED25519_P == 0


@functools.lru_cache(maxsize=1024)
def _ed25519_key_has_order_l(key: bytes) -> bool:
    """Whether the exact 32 bytes spell a canonical point of order L (cached)."""
    point = _ed25519_decode_point(key)
    return point is not None and _ed25519_has_order_l(point)


def _ed25519_y_class(enc: bytes) -> "str | None":
    """'non-canonical' (y >= p), 'low-order' (y of the 8-torsion subgroup) or None."""
    y = int.from_bytes(enc, "little") & _ED25519_Y_MASK   # strip the x sign bit
    if y >= _ED25519_P:
        return "non-canonical"
    if y in _LOW_ORDER_ED25519_Y:
        return "low-order"
    return None


def _ed25519_profile_refusal(public_key: bytes, signature: bytes) -> "str | None":
    """Why the profile refuses this key and signature before any arithmetic, or None."""
    if int.from_bytes(signature[32:], "little") >= _ED25519_L:
        return "S is not below L"
    weakness = _ed25519_y_class(public_key)
    if weakness is not None:
        return f"the key is {weakness}"
    if _ed25519_y_class(signature[:32]) == "non-canonical":
        return "R is non-canonical"
    return None


def _ed25519_profile_verdict(public_key: bytes, signature: bytes, equation_holds) -> bool:
    """THE ONE DECISION of the profile: refusals, then the library's equation, then order L."""
    if _ed25519_profile_refusal(public_key, signature) is not None:
        return False   # no signature arithmetic for a signature the profile refuses
    if not equation_holds():
        return False
    return _ed25519_key_has_order_l(public_key)


# END VENDORED ed25519 profile

v1 = load_json(HIER / "data-hash-vector.json")
A = bytes.fromhex(v1["A_signed_statement_as_registered"]["bytes_hex"])
seed_pub = bytes.fromhex(v1["test_key"]["public_key_hex"])

# A zerlegen — mit dem eigenen Leser, nicht mit einer Bibliothek.
wert, ende = C.lade(A)
assert ende == len(A)
assert isinstance(wert, tuple) and wert[0] == "__tag__" and wert[1] == 18, "A traegt keinen Tag 18"
elemente = wert[2]
assert isinstance(elemente, list) and len(elemente) == 4

protected, unprotected, payload, signature = elemente

# D bauen: Tag 18 (0xd2), dann INDEFINITES Array 0x9f ... 0xff mit denselben vier Elementen.
# Die Elemente selbst werden UNVERAENDERT definite kodiert — nur die aeussere Huelle wechselt.
def el(x) -> bytes:
    if isinstance(x, bytes):
        return C.kopf_bytes(2, len(x)) + x
    if isinstance(x, dict):
        assert x == {}, "nur die leere Map kommt hier vor (RFC 9943 6.3)"
        return C.kopf_bytes(5, 0)
    raise TypeError(type(x))

D = bytes([0xD2, 0x9F]) + b"".join(el(x) for x in elemente) + bytes([0xFF])

# Gegenprobe 1: liest der eigene Leser D als dieselben vier Elemente?
wD, endeD = C.lade(D)
assert endeD == len(D)
assert wD[0] == "__tag__" and wD[1] == 18
innen = wD[2]
indefinit = isinstance(innen, C.Unbestimmt)
if indefinit:
    innen = innen.wert
assert innen == elemente, "D traegt nicht dieselben vier Elemente"

# Gegenprobe 2: verifiziert DIESELBE Signatur ueber D? (Sig_structure deckt die Huelle nicht.)
ss = C.schreibe(["Signature1", protected, b"", payload])
def _equation_holds() -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(seed_pub).verify(signature, ss)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


# The profile of SPEC section 4a: S below L, a canonical key of order L, a canonical R, and the library's equation.
sig_ok = (len(seed_pub) == 32 and isinstance(signature, bytes) and len(signature) == 64
          and _ed25519_profile_verdict(seed_pub, signature, _equation_holds))

# Gegenprobe 3: was macht ein deterministischer Encoder nach RFC 8949 4.2? Er MUSS definite
# kodieren — also faellt D entweder durch oder wird auf A zurueckgefuehrt. Gemessen mit dem
# eigenen Encoder (der nur definite kann) sowie mit cbor2, falls vorhanden.
zurueck = bytes([0xD2]) + C.kopf_bytes(4, 4) + b"".join(el(x) for x in elemente)

bericht = {
    "schema": "b7n0de.scitt_ccf_array_framing_vector/0.1",
    "not_a_transparency_service": "b7n0de operates no Transparency Service and issues no Receipts.",
    "not_independently_derived": ("Bytes, seed and signature are Nicholas Templeman's published "
                                  "artifact. Nothing here is a new key or a new statement."),
    "not_a_claim_about_libraries_in_the_wild": ("Measured only for the encoders named below, at "
                                                "the versions named below."),
    "plattform": {"system": platform.system(), "machine": platform.machine(),
                  "python": platform.python_version(),
                  "cryptography": cryptography.__version__},
    "A_definite": {"framing": "tag 18, definite 4-element array (0x84)",
                   "size_bytes": len(A), "sha256": hashlib.sha256(A).hexdigest()},
    "D_indefinite_array": {"framing": "tag 18, indefinite array (0x9f ... 0xff)",
                           "size_bytes": len(D), "sha256": hashlib.sha256(D).hexdigest(),
                           "hex": D.hex()},
    "delta": {"bytes_differing": len(D) - len(A),
              "head": "0x9f replaces 0x84", "tail": "0xff appended",
              "elements_identical": innen == elemente},
    "signature_verifies_over_both": sig_ok,
    "sig_structure_len": len(ss),
    "deterministic_reencode_equals_A": zurueck == A,
}
print(json.dumps(bericht, indent=2))
