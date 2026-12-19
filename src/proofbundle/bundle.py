"""Evidence bundle model and offline verification.

An evidence bundle is a single self-contained JSON document. ``verify_bundle``
checks, fully offline and without any running log server:

  1. ed25519-signature   the payload is signed by the stated public key
  2. merkle-inclusion    the payload is anchored under the stated tree root
                         (RFC 6962 / RFC 9162 inclusion proof)
  3. sd-jwt (optional)   any embedded SD-JWT selective-disclosure credential is
                         well formed and, if a key is given, issuer-signed

The verifier treats ``payload`` as opaque bytes: it proves *that these exact
bytes were signed and anchored*, not what they mean. That keeps v0.1 small and
correct. Turning a reproducible eval run into such a payload is the job of the
eval-receipt emitter (see :mod:`proofbundle.evalclaim`, since v0.4).

Malformed input (wrong types, missing or unknown fields) is rejected with a
``BundleFormatError`` — never a raw traceback — so a caller gets the documented
malformed exit code, not a crash.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import stat
from typing import Any, Optional, Union

from . import merkle
from ._strict_json import enforce_structural_budget, loads_strict
from .budget import DEFAULT_BUDGET, render_keys_safe, render_safe
from .canonical import _ein_stand, _plain_for_jcs, _zeichen_von
from .errors import BundleFormatError, ProofBundleError, UnsupportedError, VerificationResult
from .kbjwt import _cnf_present, split_key_binding, verify_key_binding
from .signature import TRUST_ANCHOR_REFUSAL, ed25519_trust_anchor_weakness, verify_ed25519_pinned
from .sdjwt import canonical_sd_jwt_compact, verify_sd_jwt
from ._wire_b64 import decode_b64, decode_b64url

__all__ = ["SCHEMA", "verify_bundle", "load_bundle", "recompute_merkle_root_b64",
           "root_authenticity_summary", "AUTOMATION_BLOCKER_REASONS"]

# AP-1 §5.3: the human-legible reason for each automationBlockers enum value. Kept HERE, next to the
# blocker logic in root_authenticity_summary, so the human `SAFE_FOR_AUTOMATION` line and the JSON flag
# can never drift apart (one source of truth — Iteration F). A blocker with no entry falls back to its
# raw enum string, so a future blocker is never silently unexplained.
AUTOMATION_BLOCKER_REASONS = {
    "CRYPTO_FAILED": "Cryptographic verification did not pass",
    "ROOT_NOT_AUTHENTICATED": "The Merkle root was not authenticated against a relying-party value "
                              "(--expected-root or a policy trusted_roots entry)",
    "TREE_CONTEXT_NOT_AUTHENTICATED": "Root and tree size were not authenticated ATOMICALLY from one "
                                      "source (a signed checkpoint via --trusted-checkpoint / policy "
                                      "trusted_checkpoints, or an --expected-root + "
                                      "--expected-tree-size pair) — a root-bytes-only pin cannot "
                                      "detect a tree-size/leaf-index relabel (A-P0-1)",
    "POLICY_NOT_EVALUATED": "No trust policy was evaluated (supply --policy to authorise a signer)",
    "POLICY_FAILED": "The supplied trust policy was not satisfied",
    "SIGNER_NOT_PINNED": "The trust policy pins no trusted signer identity (attributes to nobody)",
    "TEMPLATE_NOT_INSTANTIATED": "The trust policy is a raw template (requiresIdentityOverlay:true) — "
                                 "instantiate it with a signer identity before depending on it for automation",
    "POLICY_EXPIRED": "The trust policy has expired (its valid_until is in the past)",
    "POLICY_NOT_YET_VALID": "The trust policy is not yet valid (its valid_from is in the future)",
    "POLICY_WARNINGS_PRESENT": "The trust policy carries a warning that blocks automation",
    "ANCHOR_REQUIRED_FAILED": "A required external time anchor did not verify",
    "PUBLIC_TRANSPARENCY_REQUIRED_FAILED": "A required public-transparency proof did not verify",
    "REPLAY_BINDING_REQUIRED_FAILED": "A required replay/audience binding did not verify",
}


def _as_dict(v):
    """adversarial re-audit r5/r6 class-fix: Config-Sub-Feld als dict, sonst {} (das ``_as_dict(x.get(k))``-Idiom ersetzte nur FALSY)."""
    return v if isinstance(v, dict) else {}


def _as_list(v):
    return v if isinstance(v, (list, tuple)) else []


def _holder_binding_asked(sd_part: str) -> Optional[str]:
    """Whether the presented SD-JWT asks for proof of possession, and why: ``"cnf"`` when the issuer-signed
    payload carries a ``cnf`` member (RFC 7800), readable here or not, or a presented Disclosure gives it one
    (6.6.1, ``kbjwt._cnf_present``); ``"unreadable"`` when the payload cannot be read as a JSON object; None when
    a payload that was read binds no holder key.

    None is the one answer that asks for no binding, and it is given on that one path only. Before, a reading
    that stopped on an error other than the strict reader's own (a first segment without a second part, text
    outside ASCII or outside base64url, bytes that are no JSON) answered "no binding required", and so did a
    payload that is no object. No bundle was measured to verify through that answer: ``verify_sd_jwt`` reads the
    same segment with the same decoder and the same reader and refuses it before its signature check, so the
    bundle failed at ``sd-jwt-disclosures`` and ``sd-jwt-issuer-signature`` (nine forms, with and without an
    issuer key). The decision itself was not fail-closed. Never raises."""
    try:
        issuer_jwt = sd_part.split("~", 1)[0]
        payload_b64 = issuer_jwt.split(".")[1].encode("ascii")
        payload = loads_strict(decode_b64url(payload_b64))
    except Exception:  # noqa: BLE001 - whatever stopped the reading, no payload was read
        # The strict reader's own refusals are among these (a duplicated key, F12; the node budget, re-audit
        # round 3): a duplicated ``cnf`` must not read as "no cnf, so no binding required", the inversion
        # _strict_json.py warns of.
        return "unreadable"
    if not isinstance(payload, dict):
        return "unreadable"
    return "cnf" if _cnf_present(payload, sd_part) else None


def _issuer_requires_holder_binding(sd_part: str) -> bool:
    """True unless the issuer-signed SD-JWT payload was read as a JSON object that binds no holder key
    (:func:`_holder_binding_asked`). The issuer then REQUIRES proof-of-possession, or may have: a presentation
    without a valid Key Binding JWT is a bearer downgrade and MUST fail."""
    return _holder_binding_asked(sd_part) is not None

SCHEMA = "proofbundle/v0.1"

# Allowed keys per object — SPEC.md §3: a verifier MUST reject unknown fields (schema is
# additionalProperties: false). Enforced here so the code matches its own normative spec.
# `anchors` is an OPTIONAL, EXPERIMENTAL detached layer (external time anchors, SPEC.md §7i / the
# `[anchors]` extra): the core crypto verifier merely TOLERATES the field so an anchored receipt is not
# rejected as malformed — it never verifies the anchors here, so a bundle's crypto verdict is identical
# whether or not it carries `anchors`. Anchor verification is a separate, opt-in relying-party step
# (`proofbundle.anchors.verify_anchors` / `verify --require-anchor`), never part of this offline core.
_TOP_KEYS = {"schema", "payload_b64", "signature", "merkle", "sd_jwt_vc", "anchors"}
_SIG_KEYS = {"alg", "public_key_b64", "sig_b64"}
_MERKLE_KEYS = {"hash_alg", "leaf_index", "tree_size", "inclusion_proof_b64", "root_b64"}
_SD_KEYS = {"compact", "issuer_public_key_b64"}


def _sd_jwt_carries_eval_root_commitment(sd_payload) -> bool:
    """N1 (audit 2026-07-13; discriminator hardened after pre-land L1 review): True iff an SD-JWT issuer
    payload carries the eval-binding ROOT COMMITMENT (``receipt.root_b64``, a non-empty base64 string)
    that ``check_binds_bundle`` binds against — i.e. it CLAIMS to be anchored to a proofbundle merkle
    root. That commitment is the exact cross-receipt substitution vector, so it (NOT a heuristic
    word-match on generic keys like ``passed``/``suite``/``threshold``) is what marks an eval SD-JWT
    grafted onto a non-eval payload. `issue_sd_jwt` always writes ``receipt.root_b64`` always-open, so a
    genuine eval SD-JWT is caught even if its ``passed``/``threshold`` facts are moved into selective
    disclosures; a generic SD-JWT-VC (``iss``/``vct``, no receipt commitment) is not an eval graft and
    stays in scope (backward-compatible). Residual (documented, out of scope): a SELF-SIGNED credential
    that hides even ``receipt.root_b64`` in a disclosure asserts no always-open anchoring claim and cannot
    forge a trusted-issuer graft (the genuine emitter never does this)."""
    if not isinstance(sd_payload, dict):
        return False
    receipt = sd_payload.get("receipt")
    # Fire on the PRESENCE of a receipt.root_b64 string, INCLUDING "" (L1 pre-land audit F3): an empty root
    # commits nothing concrete, but "an eval-shaped commitment present yet evading N1" should not exist. A
    # generic SD-JWT-VC has no receipt object at all, so this never false-refuses one.
    return isinstance(receipt, dict) and isinstance(receipt.get("root_b64"), str)


def _canonical_signature_form(bundle):
    """The form every IDENTITY of ``bundle`` is computed over (finding D1): every signature that has
    a second valid spelling written in one of them. Today those are the ES256 signatures inside
    ``sd_jwt_vc.compact``, in the issuer JWT and in a Key Binding JWT
    (:func:`~proofbundle.sdjwt.canonical_sd_jwt_compact`); :func:`verify_bundle` accepts an issuer
    signature as ``(r, s)`` and as ``(r, n - s)``. The bundle's own Ed25519 ``signature.sig_b64``
    has one spelling (S < L is enforced, SPEC §4a, and the strict base64 decoders refuse any other
    spelling of its bytes).

    Only for computing an identity (the receipt anchor root, the identity of a pb1 token). Nothing
    proofbundle emits or returns is put into this form: those bytes belong to a foreign issuer, and a
    Key Binding JWT's ``sd_hash`` covers them as presented (owner decision, 2026-09-26). Returns a
    shallow copy when something changes and the same object otherwise; never mutates the caller's
    dict and never raises."""
    sd = bundle.get("sd_jwt_vc") if isinstance(bundle, dict) else None
    if not isinstance(sd, dict):
        return bundle
    compact = sd.get("compact")
    canonical = canonical_sd_jwt_compact(compact)
    if canonical is compact:
        return bundle
    return {**bundle, "sd_jwt_vc": {**sd, "compact": canonical}}


def _b64d(value: str, field: str) -> bytes:
    try:
        return decode_b64(value)
    except (ValueError, TypeError) as exc:
        raise BundleFormatError(f"field {field} is not valid base64") from exc


def _require(obj: dict, key: str, field: str):
    if key not in obj:
        raise BundleFormatError(f"missing field {field}")
    return obj[key]


def _require_dict(obj, field: str) -> dict:
    """The value must be a JSON object — a string/list/number is malformed, not a crash."""
    if not isinstance(obj, dict):
        raise BundleFormatError(f"field {field} must be a JSON object")
    return obj


def _require_int(obj: dict, key: str, field: str) -> int:
    """The value must be a JSON integer — reject floats (SPEC §2) and non-numeric strings/None."""
    val = _require(obj, key, field)
    if isinstance(val, bool) or not isinstance(val, int):   # bool is an int subclass; a float/str/None is not
        raise BundleFormatError(f"field {field} must be an integer, got {type(val).__name__}")
    # 6-lens gate L2-BDOS-01: bound the magnitude so an implausibly-large int (e.g. tree_size = 10**5000) can
    # never be str()-rendered in a detail message and trip CPython's int<->str conversion cap
    # (sys.get_int_max_str_digits, CVE-2020-10735) as a RAW ValueError out of verify_bundle(dict). The
    # loads_strict int-cap already fails closed on the str/file path; this restores parity on the direct-dict
    # path. A real leaf_index/tree_size is <= 2**64; an 8192-bit ceiling is astronomically generous.
    # ONE definition of the ceiling, read from the budget (2026-08-25). The literal 8192 lived here and
    # nowhere else, which is exactly why the three ARGUMENT-taking surfaces (verify_inclusion,
    # verify_consistency, verify_sample_opening) went without it for a month — a bound that lives inside
    # one function is not a bound anyone else can honour. The value is unchanged.
    from .budget import int_magnitude_ok  # noqa: PLC0415 - local import avoids an import cycle
    if not int_magnitude_ok(val):
        raise BundleFormatError(f"field {field} integer is implausibly large (fail-closed)")
    return val


def _reject_unknown(obj: dict, allowed: set, field: str) -> None:
    extra = set(obj) - allowed
    if extra:
        # deep gate 2026-09-05 (L3-600-03): `sorted(extra)` ordered the RAW keys, and two unknown keys of
        # incomparable types ({5: 1, "zzz": 1} on the direct-dict path) raised a raw TypeError BEFORE the
        # typed error that names them was built. Render first, sort the rendered names — never raises.
        raise BundleFormatError(f"unknown field(s) in {field}: {render_keys_safe(extra)}")


def _require_hash_alg(mk: dict) -> str:
    """``merkle.hash_alg`` is REQUIRED (v1.6+, SPEC.md §5) and its value MUST be the one supported
    algorithm: a silently-defaulted OR silently-accepted-arbitrary value is exactly where a future
    multi-alg version would hide an alg-confusion attack. The only realistic way to hit the
    missing-field case is a bundle emitted before v1.6 — every emitter since then always writes the
    field — so that error carries a migration hint rather than a bare "missing field". Shared by
    :func:`verify_bundle` and :func:`recompute_merkle_root_b64` so neither the presence check NOR
    the value check can drift apart between the two call sites (LOW finding, 2026-07-09: the value
    check used to be duplicated separately in each function)."""
    if "hash_alg" not in mk:
        raise BundleFormatError(
            "missing field merkle.hash_alg — REQUIRED since v1.6 (SPEC.md §5). Migrate a "
            'pre-v1.6 bundle by adding "hash_alg": "sha256-rfc6962" to its merkle object; '
            "every proofbundle emitter since v1.6 writes this field automatically.")
    hash_alg = mk["hash_alg"]
    if hash_alg != "sha256-rfc6962":
        # deep gate 2026-09-05 (L3-600-01): the rejection must not fail harder than the check — a huge int
        # here tripped the int->str cap inside this f-string as a raw ValueError. Bounded renderer instead.
        raise UnsupportedError(f"merkle hash_alg {render_safe(hash_alg)} not supported in v0.1")
    return hash_alg


@_ein_stand(aussen={"path": "pfad"})
def load_bundle(path: str) -> dict:
    """Read and JSON-parse a bundle file. Deeply-nested JSON overflows the parser's C-recursion; that
    is malformed input, so it is mapped to BundleFormatError (the documented exit-2 path) rather than
    escaping as a raw RecursionError traceback (verify-lens L3, 2026-07-09)."""
    # WP-C1: duplicate keys are rejected fail-closed (loads_strict) — the native bundle path silently kept
    # the LAST duplicate (e.g. a second `root_b64`/`sig_b64`), a classic parser differential across JSON
    # implementations. loads_strict ALSO owns the RecursionError -> BundleFormatError mapping for deep nesting.
    # 6-lens gate L3-01: this exported loader must honor the documented never-raise BundleFormatError contract
    # — a missing/directory/binary/embedded-NUL/BOM/invalid-UTF-8 path or an ordinary JSON syntax error
    # (loads_strict re-raises those as a bare ValueError/JSONDecodeError) is mapped to BundleFormatError, not a
    # raw OSError/UnicodeDecodeError/JSONDecodeError traceback. loads_strict's own BundleFormatError (a
    # ProofBundleError, not a ValueError) propagates unchanged.
    # 6-lens DEEP gate RT-04 (file/path class): the 8 MiB input_bytes budget was enforced only INSIDE
    # loads_strict, i.e. AFTER handle.read() had already slurped the whole file — so it was post-read and
    # inert on the FILE path. A character/block device (/dev/zero) made handle.read() grow until a RAW
    # MemoryError escaped (not OSError/ValueError), and a writer-less FIFO made open()/read() hang forever
    # (no verdict, no exit code). Both are a real memory-amplification / DoS on the shared host. Fix: stat
    # FIRST and refuse non-regular files (FIFO/char/block device) and oversized files BEFORE any read, then
    # do a BOUNDED read capped at the input_bytes budget, and map MemoryError to the typed contract too.
    cap = DEFAULT_BUDGET.input_bytes
    try:
        # 6-lens DEEP gate L3-01: a non-path argument (None/float/int) must be typed, not a raw TypeError —
        # and an int path would be misread by os.stat as a FILE DESCRIPTOR (os.stat(1) = fstat stdout). Reject
        # anything that is not a real path type up front.
        if not isinstance(path, (str, bytes, os.PathLike)):
            raise BundleFormatError(f"bundle path must be a path string, got {type(path).__name__} (fail-closed)")
        st = os.stat(path)   # metadata only — does NOT block on a FIFO and does NOT read a device
        if not stat.S_ISREG(st.st_mode):
            raise BundleFormatError("bundle path is not a regular file (fail-closed: FIFO/device/socket refused)")
        if st.st_size > cap:
            raise BundleFormatError(f"bundle file exceeds the {cap}-byte input_bytes budget (fail-closed)")
        with open(path, "rb") as handle:
            raw = handle.read(cap + 1)   # bounded: a device that lies about st_size cannot grow this unbounded
        if len(raw) > cap:
            raise BundleFormatError(f"bundle exceeds the {cap}-byte input_bytes budget (fail-closed)")
        geladen = loads_strict(raw.decode("utf-8"))
        if not isinstance(geladen, dict):
            # A-16 neighbour (2026-09-19): the annotation `-> dict` is a PROMISE to 11 call sites, and a
            # bundle FILE containing `[]`, `"x"` or `1` is perfectly valid JSON. Every caller then does
            # `bundle["payload_b64"]` or hands it to verify_bundle — a raw TypeError/AttributeError out of
            # a surface whose docstring says every malformed input becomes BundleFormatError. Enforced HERE,
            # at the producer, so no caller needs a guard of its own.
            raise BundleFormatError(
                f"bundle must be a JSON object, got {type(geladen).__name__} (fail-closed)")
        return geladen
    except BundleFormatError:
        raise
    except (OSError, ValueError, MemoryError, TypeError, ProofBundleError) as exc:
        # 6-lens DEEP gate L3-01: TypeError too — a non-str path argument (None/float) makes os.stat raise a
        # raw TypeError; the docstring promises TOTAL mapping to typed BundleFormatError (never-raise-wrap-all).
        # adversarial re-audit round 4: a node-heavy FILE (<8MiB but >json_nodes) passes the byte caps, then
        # loads_strict raises a SIBLING BudgetExceeded (a ProofBundleError, NOT BundleFormatError) — include the
        # BASE so it maps to the documented BundleFormatError, never a raw DoS traceback out of this load surface.
        raise BundleFormatError(f"bundle could not be read/parsed: {exc}") from exc


def _sd_jwt_issuer_fingerprint(sd) -> "str | None":
    """The algorithm-bound fingerprint of the key that verified the SD-JWT's issuer signature, or None
    (Nachtrag 32, the Critical; moved here in Nachtrag 38 as the shared issuer-trust primitive). Re-derived from
    the bundle's own ``sd_jwt_vc``: the key is attacker-chosen, so this value is only ever COMPARED to a pin the
    relying party supplied, never trusted on its own. Fail-closed — any decode or verification problem, or a
    signature that does not actually verify under that key, yields None, so the pin comparison fails."""
    if not isinstance(sd, dict):
        return None
    pub_b64, compact = sd.get("issuer_public_key_b64"), sd.get("compact")
    if not isinstance(pub_b64, str) or not isinstance(compact, str):
        return None
    try:
        pub = decode_b64(pub_b64)
    except (ValueError, TypeError):
        return None
    from .sdjwt import issuer_key_fingerprint  # noqa: PLC0415
    try:
        res = verify_sd_jwt(compact, pub)
    except (ProofBundleError, ValueError, KeyError, IndexError, TypeError):
        return None
    if res.get("sig_ok") is not True:
        return None
    return issuer_key_fingerprint(res.get("alg"), pub)


def _bundle_signer_fingerprint(bundle_signer_pub) -> "str | None":
    """The ``ed25519:<standard-base64>`` fingerprint of the key that signed THIS bundle — the key the
    ``ed25519-signature`` check verified the payload under, passed in as its already-decoded bytes — in the
    exact form ``decode_eval_claim`` binds the eval-claim's ``issuer`` to (``evalclaim._claim_of_verified``).
    None when no signer key is available, so a binding comparison fails closed rather than guessing a prefix."""
    if not isinstance(bundle_signer_pub, (bytes, bytearray)):
        return None
    return "ed25519:" + base64.b64encode(bytes(bundle_signer_pub)).decode("ascii")


def _sd_jwt_issuer_is_trusted(sd, result, issuer_key_pin, bundle_signer_pub=None) -> "tuple[bool, str]":
    """Whether a KB-JWT verdict (holder binding, and the audience/nonce equality folded into it) may be reported
    positive, as a class (Nachtrag 38, Z309 / PR 311 P1). The shared successor of the Nachtrag 36 policy helper,
    at the bundle.py level so the crypto verdict, the single-field contract and the exit code all honour it.

    A KB-JWT hangs on the ``cnf`` holder key declared INSIDE the issuer-signed SD-JWT, and that SD-JWT's verifying
    key (``sd_jwt_vc.issuer_public_key_b64``) is supplied OUTSIDE the bundle's signed payload — so a valid issuer
    signature alone is attacker-chosen (a self-signed SD-JWT with any cnf and a matching KB-JWT verifies). The
    verdict is trustworthy only when the issuer signature verified AND either the SD-JWT is bound to the signed
    payload AND verified under the BUNDLE-SIGNING key (the ``sd-jwt-bundle-binding`` check passed and the key
    that verified the SD-JWT is ``bundle_signer_pub``) OR its issuer key matches a pin the relying party supplied
    out of band (``issuer_key_pin``, algorithm-bound, from a trust policy's ``sd_jwt.issuer_key_pin`` or the
    ``verify_bundle`` argument). Otherwise fail-closed with a clear reason. Returns ``(trusted, detail)``.

    Nachtrag 44 (Z309 / PR 311 review 5409929917 P1) closed the gap in the binding path: payload binding alone
    was treated as trust, but it only matches the SD-JWT's disclosed ``issuer`` to the claim and (via
    ``sd-jwt-issuer-identity``) to the SD-JWT's own verifying key — it never tied that verifying key to the
    bundle signer. A payload signed by K_bundle whose ``issuer`` names K_issuer, with an SD-JWT self-signed by
    K_issuer != K_bundle, was reported positive although the bundle signer never authorized it. The binding path
    now requires the SD-JWT's verifying key to BE the bundle signer (``bundle_signer_pub``), the same binding
    ``decode_eval_claim`` makes on the claim's ``issuer`` (``evalclaim._claim_of_verified``)."""
    sig_check = next((c for c in result.checks if c.name == "sd-jwt-issuer-signature"), None)
    if sig_check is None or sig_check.ok is not True:
        return False, ("the SD-JWT issuer signature was never verified (supply "
                       "sd_jwt_vc.issuer_public_key_b64)")
    if issuer_key_pin is not None:
        pin = _zeichen_von(issuer_key_pin)   # one reading, by the characters the pin stores (round 12 discipline)
        fp = _sd_jwt_issuer_fingerprint(sd)
        if fp is not None and pin is not None and fp == pin:
            return True, "the SD-JWT issuer key matches the pinned issuer key"
        return False, "the SD-JWT issuer key does not match the pinned issuer key"
    binding_check = next((c for c in result.checks if c.name == "sd-jwt-bundle-binding"), None)
    if binding_check is not None and binding_check.ok is True:
        # Nachtrag 44 (Z309 / PR 311 review 5409929917 P1): payload binding alone is NOT the bundle signer's
        # authorization. sd-jwt-bundle-binding matches the SD-JWT's disclosed always-open fields (passed /
        # threshold / comparator / suite / issuer + receipt root) to the signed eval-claim, and
        # sd-jwt-issuer-identity ties that disclosed `issuer` to the SD-JWT's OWN verifying key — but nothing
        # tied that verifying key to the key that SIGNED THE BUNDLE. A payload signed by K_bundle whose `issuer`
        # names K_issuer, carrying an SD-JWT self-signed by K_issuer != K_bundle, satisfied the binding and read
        # the KB-JWT verdict positive, though the bundle signer never authorized that holder binding (K_issuer
        # did, and K_issuer is attacker-chosen outside the bundle signature). Require the SAME binding
        # decode_eval_claim enforces on the claim's issuer (evalclaim._claim_of_verified): the key that verified
        # the SD-JWT MUST be the bundle signer.
        fp = _sd_jwt_issuer_fingerprint(sd)
        signer_fp = _bundle_signer_fingerprint(bundle_signer_pub)
        if fp is not None and signer_fp is not None and fp == signer_fp:
            return True, "the SD-JWT is bound to the signed payload and verified under the bundle-signing key"
        return False, ("the SD-JWT is bound to the signed payload but its verifying key "
                       "(sd_jwt_vc.issuer_public_key_b64) is NOT the key that signed the bundle (reason: "
                       "binding-signer-mismatch — the eval-claim's issuer is a different key, so a valid SD-JWT "
                       "signature by it is not the bundle signer's authorization; this is the binding "
                       "decode_eval_claim enforces on the claim issuer). Pin the issuer key "
                       "(sd_jwt.issuer_key_pin in a --policy, or the verify_bundle sd_jwt_issuer_key_pin "
                       "argument), or sign the SD-JWT with the bundle-signing key")
    return False, ("nothing ties the SD-JWT to a trusted issuer — its verifying key "
                   "(sd_jwt_vc.issuer_public_key_b64) is supplied outside the bundle's signed payload, so a "
                   "self-signed SD-JWT would verify. Pin the issuer key (sd_jwt.issuer_key_pin in a --policy, or "
                   "the verify_bundle sd_jwt_issuer_key_pin argument), or use an eval receipt whose SD-JWT binds "
                   "to the signed payload")


@_ein_stand
def verify_bundle(bundle: Union[dict, str], *, expected_aud=None, expected_nonce=None,
                  expected_root_b64: Optional[str] = None,
                  expected_tree_size: Optional[int] = None,
                  sd_jwt_issuer_key_pin: Optional[str] = None,
                  now: Optional[int] = None,
                  max_age_seconds: Optional[int] = None) -> VerificationResult:
    """Verify an evidence bundle (a dict or a path to a JSON file).

    ``expected_aud`` / ``expected_nonce`` (v1.3): when the bundle carries a Key Binding JWT, these enforce
    RFC 9901 §7.3 replay/audience binding — the KB-JWT's ``aud`` MUST match ``expected_aud`` and its
    ``nonce`` MUST match ``expected_nonce``. If omitted, the KB-JWT signature + disclosure binding are still
    checked, but the relying party has NOT bound the presentation to itself/this transaction — a stale or
    cross-audience replay would still verify. A relying party doing challenge-response MUST pass both.

    ``sd_jwt_issuer_key_pin`` (Nachtrag 38, Z309 / PR 311 P1): a POSITIVE KB-JWT verdict — the holder binding
    and the ``expected_aud``/``expected_nonce`` equality folded into it — is reported only under a trusted
    issuer, because the SD-JWT's verifying key is supplied OUTSIDE the bundle signature (attacker-chosen). The
    issuer is trusted when the SD-JWT is bound to the signed payload (an eval receipt) OR its issuer key matches
    this pin (algorithm-bound, e.g. ``ed25519:<b64>`` — a relying-party value, from a policy's
    ``sd_jwt.issuer_key_pin`` or passed here directly). Without an anchor a KB-JWT presentation is NOT reported
    positive: ``sd-jwt-issuer-trust`` FAILS (fail-closed), so a self-signed SD-JWT can no longer read
    ``key_binding_ok``/``audience_ok``/``nonce_ok`` as true. Payload-bound eval receipts are unaffected.

    ``expected_root_b64`` / ``expected_tree_size`` (P0-A, Hardening 3.0.1 §6.2): RELYING-PARTY root
    authentication. The native Merkle root is NOT part of the signature input (SPEC §5), so the SAME
    signed payload verifies under DIFFERENT roots — a *coherent one-leaf rewrap* re-anchors the payload
    at index 0 of a 2-leaf tree with a foreign sibling, and inclusion still holds. Merkle inclusion alone
    therefore proves CONSISTENCY under the stated root, NOT that the root is authentic. When the relying
    party supplies an authenticated root / tree size (out of band: a pinned value, a signed checkpoint,
    the trusted_roots of a policy), these are enforced bit-exactly and a mismatch FAILS (adds the
    ``root-authenticity`` / ``tree-size`` checks). ``expected_root_b64`` is decoded and compared to the
    stated root's BYTES (canonicalization-agnostic). Absent, root authenticity stays NOT_EVALUATED and
    the crypto verdict is unchanged (backward-compatible) — see ``root_authenticity_summary``.

    ``now`` / ``max_age_seconds`` (Nachtrag 49b CX-04): the one evaluation time (POSIX seconds) for the KB-JWT
    iat freshness on this composed path. When the bundle carries a Key Binding JWT and ``now`` is given, the iat
    is judged against the presentation age — the default is 300 s with a 60 s future-clock-skew window; a
    non-negative ``max_age_seconds`` overrides the age, an invalid one falls back to the default (kbjwt). Without
    ``now`` the KB-JWT freshness is NOT judged (``fresh`` None), the behaviour before this Nachtrag (narrowing);
    the signature + disclosure + aud/nonce binding are checked either way.
    """
    return _verify_bundle(bundle, expected_aud=expected_aud, expected_nonce=expected_nonce,
                          expected_root_b64=expected_root_b64,
                          expected_tree_size=expected_tree_size,
                          sd_jwt_issuer_key_pin=sd_jwt_issuer_key_pin,
                          now=now, max_age_seconds=max_age_seconds)[0]


def _verify_bundle(bundle: Union[dict, str], *, expected_aud=None, expected_nonce=None,
                   expected_root_b64: Optional[str] = None,
                   expected_tree_size: Optional[int] = None,
                   sd_jwt_issuer_key_pin: Optional[str] = None,
                   now: Optional[int] = None,
                   max_age_seconds: Optional[int] = None) -> tuple[VerificationResult, bytes]:
    """`verify_bundle`, and the payload bytes its signature and inclusion checks read.

    For a reader of the payload (round 11, `evalclaim.decode_eval_claim`): it parses exactly the
    bytes that were verified, instead of decoding ``payload_b64`` a second time. This is the body of
    `verify_bundle`, which returns the first element: the same checks in the same order."""
    # The type is the object's own and a path its characters (round 12): `isinstance` read a caller's
    # `__class__` for every object that is no str.
    if issubclass(type(bundle), str):
        try:
            bundle = load_bundle(str.__str__(bundle))
        except (OSError, ValueError) as exc:
            # RE-GATE never-raise consistency: a `bundle` STR is a path to a JSON file; a bad / too-long /
            # unreadable path surfaces as the documented BundleFormatError this function already raises for
            # every malformed input, never a raw OSError. (A relying party that passed serialized bundle JSON
            # instead of a path gets a typed error, not an OS crash.) 6-lens gate L3-01: an embedded-NUL path
            # ('embedded null byte' -> ValueError) or a lone-surrogate path (UnicodeEncodeError -> ValueError)
            # also raises a ValueError from open(), so widen to (OSError, ValueError).
            raise BundleFormatError(f"bundle path could not be read: {exc}") from exc
    if not issubclass(type(bundle), dict):
        raise BundleFormatError("bundle must be a JSON object")

    # RT-09 (PB-2026-0718-16): the input_bytes + json_nodes + json_depth budget lives in loads_strict, which a
    # STR path funnels through (load_bundle -> loads_strict). A caller that hands an ALREADY-PARSED dict
    # bypasses that chokepoint, so the structural budget was INERT on the direct-dict path — an over-limit
    # hostile structure (a body/claim nested past json_depth, an over-wide node count) would be walked
    # unbounded and could surface as a raw RecursionError instead of a fail-closed budget verdict. Enforce the
    # same node-count + nesting-depth budget on the direct-dict input here (BudgetExceeded / BundleFormatError,
    # both ProofBundleError -> the never-raise callers absorb it).
    # adversarial re-audit round 4: enforce_structural_budget raises a SIBLING BudgetExceeded (over-width) which is
    # NOT BundleFormatError, so on the direct-dict path it escaped verify_bundle raw. Map it to the documented
    # BundleFormatError (over-depth already IS BundleFormatError and propagates unchanged).
    try:
        enforce_structural_budget(bundle)
    except BundleFormatError:
        raise
    except ProofBundleError as exc:
        raise BundleFormatError(f"bundle structure exceeds the verification budget: {exc}") from exc
    # ONE READING (round 11, class A): every check below reads the plain copy of what the caller's object
    # stores (`canonical._plain_for_jcs`, after the budget bounded its depth), never the object again.
    # Measured at fa555f13 with a dict subclass whose own `__getitem__`/`get` answer another receipt's
    # `payload_b64` and `merkle` from the second read on: the signature and the inclusion proof read the
    # first answer and the SD-JWT binding below the second, so an SD-JWT issued for receipt B (passed
    # True) grafted onto receipt A (passed False) verified ok=True. A value that is no JSON value is
    # refused here (BundleFormatError), and a tuple is read as the array JSON writes it. A parsed file
    # holds only plain JSON values, so nothing changes for one.
    bundle = _plain_for_jcs(bundle, BundleFormatError)
    if type(bundle) is not dict:   # an object whose `__class__` claimed dict, holding another type
        raise BundleFormatError("bundle must be a JSON object")

    schema = bundle.get("schema")
    if schema != SCHEMA:
        # deep gate 2026-09-05 (L2-BDOS-RENDER-NEIGHBOURS-01): render the untrusted value bounded, never raw.
        raise UnsupportedError(f"unsupported schema {render_safe(schema)}, expected {SCHEMA!r}")
    _reject_unknown(bundle, _TOP_KEYS, "bundle")
    # WP-A7: the anchors field stays UNVERIFIED here (crypto verdict identical with/without it),
    # but its STRUCTURE follows the published JSON Schema — in a v0.1 bundle `target` is the enum
    # receipt|preRegistration only (SPEC §7i: `statement` is exclusively for DETACHED decision
    # evidence). The docs promised "rejected as malformed (exit 2)"; the code now matches them.
    anchors_field = bundle.get("anchors")
    if anchors_field is not None:
        if not isinstance(anchors_field, list):
            raise BundleFormatError("field anchors must be a list")
        for i, entry in enumerate(anchors_field):
            if not isinstance(entry, dict):
                raise BundleFormatError(f"anchors[{i}] must be a JSON object")
            tgt = entry.get("target")
            if tgt not in ("receipt", "preRegistration"):
                raise BundleFormatError(
                    f"anchors[{i}].target {render_safe(tgt)} is not allowed in a proofbundle/v0.1 bundle "
                    "(receipt|preRegistration only; 'statement' is for detached decision evidence)")

    result = VerificationResult()
    payload = _b64d(_require(bundle, "payload_b64", "payload_b64"), "payload_b64")

    # 1. signature over the payload
    sig = _require_dict(_require(bundle, "signature", "signature"), "signature")
    _reject_unknown(sig, _SIG_KEYS, "signature")
    alg = sig.get("alg")
    if alg != "ed25519":
        raise UnsupportedError(f"signature alg {render_safe(alg)} not supported in v0.1")
    pub = _b64d(_require(sig, "public_key_b64", "signature.public_key_b64"), "signature.public_key_b64")
    raw_sig = _b64d(_require(sig, "sig_b64", "signature.sig_b64"), "signature.sig_b64")
    # SPEC section 4b (6.6.1): the bundle's own key is judged by the same rule as every other Ed25519 key.
    # Until 6.6.0 it kept the bare section 4a profile, because trust in it comes from a policy pin that has
    # the rule. Without a pin, a forgery under a key of small order, made with no private key, then read
    # "payload signed by stated key" (exit 0), in Python and in pb_verify_rs alike (measured 2026-11-19 for
    # all fourteen 32-byte encodings of the eight points). A refused key verifies nothing, as section 4b says
    # of every refused key; a key of another length stays the "invalid signature" it was.
    schwaeche = ed25519_trust_anchor_weakness(pub)
    sig_ok = verify_ed25519_pinned(pub, raw_sig, payload)
    if schwaeche not in (None, "malformed"):   # every named class; a key of another length stays "invalid signature"
        detail = f"public key refused ({schwaeche}): {TRUST_ANCHOR_REFUSAL[schwaeche]}"
    else:
        detail = "payload signed by stated key" if sig_ok else "invalid signature"
    result.add("ed25519-signature", sig_ok, detail)
    # Nachtrag 46 (Z309, 6.2.0): record WHAT this verification actually verified — the signing key and the
    # payload digest — but ONLY when the signature verified (sig_ok is exactly True). A downstream caller that
    # holds a result and a bundle separately (policy.evaluate_policy) binds the two with these, so a good result
    # of bundle A cannot validate a different bundle B (F2). Left None on a failed/absent signature.
    if sig_ok is True:
        result.verified_signer_pub = pub
        result.verified_payload_digest = hashlib.sha256(payload).hexdigest()

    # 2. merkle inclusion of the payload
    mk = _require_dict(_require(bundle, "merkle", "merkle"), "merkle")
    _reject_unknown(mk, _MERKLE_KEYS, "merkle")
    _require_hash_alg(mk)   # presence + value both enforced by the shared helper
    leaf_index = _require_int(mk, "leaf_index", "merkle.leaf_index")
    tree_size = _require_int(mk, "tree_size", "merkle.tree_size")
    proof_list = _require(mk, "inclusion_proof_b64", "merkle.inclusion_proof_b64")   # required per SPEC §5
    if not isinstance(proof_list, list):
        raise BundleFormatError("field merkle.inclusion_proof_b64 must be a list")
    # DIE KAPPE VOR DER ARBEIT, auch auf dem zentralen Entrypoint (Owner-Entscheid 2026-08-18,
    # Hausstandard wie 2c52596). `merkle.verify_inclusion` setzt merkle_path intern durch — aber
    # erst, nachdem die Zeile darunter die GANZE Liste dekodiert hat. Gemessen an DIESER Flaeche:
    # n=195000 ergab 195004 `_b64d`-Aufrufe und 410 ms bzw. 5418 ms bei 32- bzw. 3200-Byte-Elementen,
    # jeweils vor der Ablehnung. Ein Beweis ueber der Kappe kann per Konstruktion nie verifizieren,
    # das Verdikt aendert sich also nicht — nur die davor geleistete Arbeit entfaellt.
    from .budget import DEFAULT_BUDGET as _BUDGET  # noqa: PLC0415 - local import avoids an import cycle
    if len(proof_list) > _BUDGET.merkle_path:
        result.add("merkle-inclusion", False,
                   f"audit path has {len(proof_list)} steps (> merkle_path={_BUDGET.merkle_path}) "
                   "— refused before decoding")
        proof, root = [], _b64d(_require(mk, "root_b64", "merkle.root_b64"), "merkle.root_b64")
    else:
        proof = [_b64d(p, "merkle.inclusion_proof_b64[]") for p in proof_list]
        root = _b64d(_require(mk, "root_b64", "merkle.root_b64"), "merkle.root_b64")
        incl_ok = merkle.verify_inclusion(payload, leaf_index, tree_size, proof, root)
        # 6.6.1 (RFC 9942 tree-size thread): the same path verifies under a whole interval of tree sizes
        # (merkle.verify_inclusion docstring), so `tree_size` is only the bundle's CLAIM unless the relying
        # party bound it (`expected_tree_size`, an explicit flag or the size of a verified checkpoint) and
        # it matches. For distinct entries, fixing the size also fixes the index; inclusion alone does not
        # identify a unique occurrence when entries repeat (a repeated entry can verify under two indices of
        # the same tree). An unbound pair is labelled at the value, not only by the root caveat behind it.
        # The line names both integers, so it is built on the passing path only, as in 6.6.0, and writes them
        # through the bounded renderer. `_require_int` admits an integer of up to 2,467 digits and a host may
        # lower the int-to-str limit to 640 digits, so a plain f-string here raised a raw ValueError out of
        # verify_bundle(dict): for every such bundle while the line was built before the verdict was known,
        # and on the passing path in 6.6.0 as well (the last leaf of a tree of 2**2200 + 1 entries has an
        # audit path of one step, so inclusion holds under a tree size of 663 digits).
        if incl_ok:
            size_bound = type(expected_tree_size) is int and expected_tree_size == tree_size
            index_text, size_text = render_safe(leaf_index), render_safe(tree_size)
            anchored = (f"anchored at index {index_text} of {size_text}" if size_bound
                        else f"anchored at stated index {index_text} of stated tree size {size_text}")
            incl_detail = f"{anchored} (Merkle-consistent under the STATED root)"
        else:
            incl_detail = "inclusion proof failed"
        result.add("merkle-inclusion", incl_ok, incl_detail)
        # Addendum R6a-2 (Z309): record the Merkle root this inclusion check passed under (origin-covered),
        # set only on a passing bundle signature AND a passing inclusion. A downstream judge that authenticates
        # a pinned/expected/checkpoint root (policy.evaluate_policy) confirms the result proved inclusion UNDER
        # that exact root — a pin authenticates a root but is no inclusion proof for THIS bundle's data, so a
        # copy that only relabels merkle.root_b64 to a pinned foreign root is refused. Left None otherwise.
        if sig_ok is True and incl_ok is True:
            result.verified_inclusion_root = root
            # 6.2.1 R6b-1/R6b-2 (Z309): and the whole context it passed under (hash algorithm, leaf index,
            # tree size, audit path, root), origin-covered. The same root holds under another leaf index or
            # audit path, so a judge adopting this inclusion verdict compares the passed bundle's context.
            result.verified_inclusion_context = merkle._inclusion_context_digest(
                mk.get("hash_alg"), leaf_index, tree_size, proof, root)

    # 2b. P0-A (§6.2): relying-party root authentication. The stated root is NOT signed, so inclusion
    # alone does not authenticate it; only a bit-exact match against a root/size the relying party
    # obtained out of band does. Adds a check ONLY when the RP supplies an expectation — absent, root
    # authenticity is NOT_EVALUATED and the verdict is unchanged (backward-compatible).
    if expected_root_b64 is not None:
        exp_root = _b64d(expected_root_b64, "expected_root_b64")
        root_ok = hmac.compare_digest(root, exp_root)
        result.add("root-authenticity", root_ok,
                   "stated root matches the expected authenticated root" if root_ok
                   else "stated root does NOT match the expected root — possible root/rewrap substitution")
        # Nachtrag 46b (Z309): record the exact stated root this root-authenticity check verified, but only
        # on a passing bundle signature AND a passing root check. The stated Merkle root is NOT in the signed
        # payload, so payload+signer equality does not pin it; a downstream judge that adopts a positive
        # root-authenticity (policy.evaluate_policy) must confirm the result verified THIS bundle's root, not
        # a different one re-anchoring the same payload (the review's root/rewrap case). Left None otherwise.
        if sig_ok is True and root_ok is True:
            result.verified_merkle_root = root
    if expected_tree_size is not None:
        # strict: a real int only — reject bool (1==True) and float (1==1.0), matching _require_int.
        # type() and not isinstance(): isinstance believes an object's own __class__, and the == below then ran
        # that object's __eq__, so an expectation that only claimed to be an int passed the tree-size check
        # (measured), and one whose __class__ raised escaped verify_bundle raw. type(x) is int also rejects bool.
        size_ok = type(expected_tree_size) is int and tree_size == expected_tree_size
        # 6-lens gate L2-BDOS-EXPECTED-TREE-SIZE: expected_tree_size is RP-supplied and NOT routed through
        # _require_int, so str()-rendering an absurd int (e.g. 10**5000) in the mismatch detail tripped
        # CPython's int<->str cap (sys.get_int_max_str_digits, CVE-2020-10735) as a RAW ValueError out of this
        # never-raise API. Keep the established fail-closed contract (bool/float/huge/ill-typed -> recorded
        # tree-size FAIL, never a raise) but render the raw expectation ONLY when it is a bounded int; a huge
        # or ill-typed expectation gets a safe generic detail (no str() of the raw value).
        # The stated tree size goes through the bounded renderer as well: it is an integer `_require_int`
        # admitted, and under a lowered host limit a plain f-string raised here in each of the three branches.
        size_text = render_safe(tree_size)
        if size_ok:
            detail = f"tree_size {size_text} matches the expected size"
        elif type(expected_tree_size) is int and expected_tree_size.bit_length() <= 8192:
            detail = (f"tree_size {size_text} != expected {render_safe(expected_tree_size)} "
                      "— possible tree-size substitution")
        else:
            detail = (f"tree_size {size_text} != expected (ill-typed or out-of-range expectation) "
                      "— possible tree-size substitution")
        result.add("tree-size", size_ok, detail)

    # 3. optional SD-JWT selective disclosure credential
    sd = bundle.get("sd_jwt_vc")
    kb_binding_checked = False   # F4: did a KB-JWT (the aud/nonce carrier) actually get verified?
    if sd is not None:
        sd = _require_dict(sd, "sd_jwt_vc")
        _reject_unknown(sd, _SD_KEYS, "sd_jwt_vc")
        compact = _require(sd, "compact", "sd_jwt_vc.compact")
        if not isinstance(compact, str):   # malformed input → BundleFormatError, never a raw traceback
            raise BundleFormatError("field sd_jwt_vc.compact must be a string")
        # Addendum R6a-1 (Z309): record the exact sd_jwt_vc.compact this result verified (origin-covered),
        # set on a passing bundle signature. The sd_jwt_vc block is OUTSIDE the signed payload, so a copy that
        # changes only the KB-JWT signature (same signer and payload) would otherwise let policy.evaluate_policy
        # adopt this result's sd-jwt-key-binding / nonce verdict for a DIFFERENT presentation; the policy binds
        # the passed bundle's compact to this. Set here (before the sd-jwt checks run) so it always reflects the
        # block the result's sd-jwt checks describe, verified issuer signature or not.
        if sig_ok is True:
            result.verified_sd_jwt_vc_compact = compact
        issuer_pub = None
        if sd.get("issuer_public_key_b64"):
            issuer_pub = _b64d(sd["issuer_public_key_b64"], "sd_jwt_vc.issuer_public_key_b64")
        sd_res = verify_sd_jwt(compact, issuer_pub)
        result.add("sd-jwt-disclosures", sd_res["structure_ok"], sd_res["detail"])
        if sd_res["sig_checked"]:
            result.add(
                "sd-jwt-issuer-signature",
                sd_res["sig_ok"],
                "issuer signature valid" if sd_res["sig_ok"] else "issuer signature invalid",
            )
        else:
            # WP-C2 (6-lens review, Owner-GO breaking / secure-by-default): sd_jwt_vc sits OUTSIDE
            # payload_b64, so the bundle's Ed25519 signature does NOT cover it. A present sd_jwt_vc whose
            # ISSUER SIGNATURE was never verified (no sd_jwt_vc.issuer_public_key_b64) carries disclosures
            # anyone could have authored — previously .ok could still be True over attacker-chosen
            # "disclosed" values. Now a FAILING check makes .ok False (reason: unsigned); there is no
            # opt-out. Supply issuer_public_key_b64 to authenticate the disclosures.
            result.add(
                "sd-jwt-issuer-signature", False,
                "sd_jwt_vc present but no issuer_public_key_b64 — its disclosures are unauthenticated "
                "(reason: unsigned; the bundle signature does not cover sd_jwt_vc). Supply the issuer key.")
        # v1.2/v1.3, fail-closed: a KB-JWT that is PRESENT must verify (RFC 9901 §4.3), AND if the issuer
        # bound a `cnf` holder key (proof-of-possession REQUIRED) a presentation with NO KB-JWT is a bearer
        # downgrade — anyone who sees the disclosed SD-JWT could replay it — so that MUST fail. expected_aud/
        # expected_nonce (v1.3) enforce RFC 9901 §7.3 replay/audience binding when the relying party supplies
        # them. Where `_holder_binding_asked` finds no `cnf` and there is no KB-JWT, this check asks for nothing.
        #
        # The holder-binding check is only MEANINGFUL when the issuer signature was actually verified: the `cnf`
        # holder key is declared INSIDE the issuer-signed JWT, so without a checked issuer signature an attacker
        # could forge the whole SD-JWT (issuer JWT + cnf + matching KB-JWT). Only run it when the issuer
        # public key was supplied AND its signature verified (release-review HIGH fix) — otherwise the SD-JWT is
        # unauthenticated and no holder-binding claim over it can be trusted.
        if sd_res.get("sig_checked") and sd_res.get("sig_ok"):
            sd_part, kb = split_key_binding(compact)
            if kb is not None:
                # Nachtrag 49b CX-04: the one evaluation time reaches the KB-JWT iat freshness on the composed
                # path too. Without `now` the freshness is not judged (fresh None), the N49 behaviour (narrowing);
                # with `now` the iat is judged against the presentation age (default 300 s, 60 s future skew).
                kb_res = verify_key_binding(compact, expected_aud=expected_aud, expected_nonce=expected_nonce,
                                            now=now, max_age_seconds=max_age_seconds)
                result.add("sd-jwt-key-binding", kb_res["ok"], kb_res["detail"])
                kb_binding_checked = True
            elif _issuer_requires_holder_binding(sd_part):
                result.add(
                    "sd-jwt-key-binding", False,
                    "issuer bound a holder key (cnf) but the presentation carries NO Key Binding JWT — "
                    "required proof-of-possession is missing (bearer downgrade, RFC 9901 §4.3)")
        elif not sd_res.get("sig_checked"):
            # v1.6 fail-closed (external review, CRITICAL): gating holder-binding on issuer
            # verification opened a KEY-OMISSION downgrade — strip the KB-JWT AND drop
            # issuer_public_key_b64, and a cnf-bound credential silently passed as a bearer
            # token. A `cnf`-carrying SD-JWT whose issuer cannot be verified is REFUSED, never
            # "structure-only passed". SD-JWTs without `cnf` keep the documented no-key
            # backward-compat path unchanged.
            sd_part, _ = split_key_binding(compact)
            asked = _holder_binding_asked(sd_part)
            if asked == "cnf" and issuer_pub is None:
                result.add(
                    "sd-jwt-key-binding", False,
                    "SD-JWT declares a cnf holder key but NO issuer key was supplied — holder "
                    "binding is unverifiable, refusing (fail-closed; supply "
                    "sd_jwt_vc.issuer_public_key_b64)")
            elif asked is not None:
                # The payload could not be read, or an issuer key was supplied and the SD-JWT was refused before
                # its signature check. The sentence above would name a cnf nobody read, or a key as missing
                # that was supplied.
                result.add(
                    "sd-jwt-key-binding", False,
                    "a holder key bound to the SD-JWT (cnf) cannot be ruled out and its issuer signature was "
                    "not verified (the issuer-signed payload cannot be read, or the SD-JWT was refused before "
                    "the signature check) — holder binding is unverifiable, refusing (fail-closed)")

        # WP-C1 (6-lens review, Owner-GO): bind the sd_jwt_vc to THIS bundle. sd_jwt_vc is outside the
        # signed payload, so an issuer-VALID SD-JWT from bundle B can be swapped into bundle A (cross-receipt
        # credential substitution) — its always-open claims (passed/threshold/comparator/suite/issuer +
        # receipt root) must match A's own signed claim + merkle root, else the disclosures do NOT belong to
        # this bundle. Only meaningful once the issuer signature verified (an unsigned SD-JWT already fails C2).
        if sd_res.get("sig_checked") and sd_res.get("sig_ok"):
            from .sdjwt_issue import _jwt_payload as _sd_payload  # noqa: PLC0415
            from .sdjwt_issue import check_binds_bundle  # noqa: PLC0415
            try:
                _sd_p = _sd_payload(compact)
            except (ProofBundleError, ValueError, KeyError, IndexError):
                # F12: a duplicate-key payload yields {} here → the issuer-identity check is skipped, but the
                # bundle already fails at the sd-jwt-disclosures structure gate (verify_sd_jwt rejects the
                # duplicate) and check_binds_bundle returns False → net fail-closed.
                _sd_p = {}

            # WP-C1 (2nd-lens fix): the issuer signature verifies under sd_jwt_vc.issuer_public_key_b64,
            # but that key is ATTACKER-CHOSEN — it lives outside the bundle signature. A self-signed SD-JWT
            # that NAMES a trusted issuer in its always-open `issuer` claim while being signed by a DIFFERENT
            # key is a forged identity (valid signature, wrong signer). Bind the verifying key to the claimed
            # issuer: fingerprint(issuer_pub) MUST equal the disclosed `issuer`. Only when an issuer is
            # actually disclosed (an SD-JWT with no issuer claim asserts no identity to forge).
            _disc_issuer = _sd_p.get("issuer") if isinstance(_sd_p, dict) else None
            if _disc_issuer is not None and issuer_pub is not None:
                # Finding 20 / issue #27 (PB-2026-07-15): the fingerprint prefix names the algorithm
                # that actually verified — hardcoding "ed25519:" was correct while EdDSA was the only
                # supported issuer-signature alg, but became a latent bug the moment ES256 support
                # landed in sdjwt.py: an ES256-signed sd_jwt_vc that discloses an "issuer" claim would
                # always mismatch (false REJECT of a genuinely valid credential), never a false accept
                # (fail-safe direction), but still an honesty/No-Fake bug worth closing alongside the
                # new primitive. sd_res["alg"] is the literal alg sdjwt.verify_sd_jwt actually verified
                # under (set from the SAME header_b64 the signature covers — see sdjwt.py), so this
                # stays exactly as strict for EdDSA and adds no new algorithm-confusion surface.
                _verified_alg = sd_res.get("alg")
                _fp_prefix = {"EdDSA": "ed25519:", "ES256": "es256:"}.get(_verified_alg, "ed25519:") \
                    if isinstance(_verified_alg, str) else "ed25519:"
                _verifying_fp = _fp_prefix + base64.b64encode(issuer_pub).decode("ascii")
                result.add(
                    "sd-jwt-issuer-identity", _disc_issuer == _verifying_fp,
                    "SD-JWT issuer key matches the disclosed issuer" if _disc_issuer == _verifying_fp else
                    "sd_jwt_vc issuer signature verifies under a key that is NOT the disclosed issuer "
                    "(reason: issuer-key-mismatch — forged identity: a valid signature by the wrong signer)")

            _claim_refused = None
            try:
                # PB-2026-0718-11: the strict parser owns RecursionError (deep nesting) so a hostile claim
                # payload maps to a clean None here, never a raw RecursionError traceback out of verify.
                _claim = loads_strict(decode_b64(bundle["payload_b64"]).decode("utf-8"))
            except ProofBundleError as exc:
                # The strict reader refused the signed payload (a duplicate key, NaN, an integer outside I-JSON,
                # a number with no finite double, the node budget). Whether it is an eval claim cannot be read,
                # so it must not read as "no claim": that skipped the binding below and verified the bundle
                # (counter-reading of 1d96dec0, F1). Demand the binding and fail it, as
                # _issuer_requires_holder_binding and hf_evals treat the same refusal.
                _claim, _claim_refused = None, exc
            except (ValueError, KeyError, TypeError):
                _claim = None
            _root = _as_dict(bundle.get("merkle")).get("root_b64")
            # only an eval-claim bundle carries the always-open fields check_binds_bundle compares; a
            # non-eval payload with an sd_jwt_vc is out of scope for this binding (nothing to bind against).
            if _claim_refused is not None:
                result.add(
                    "sd-jwt-bundle-binding", False,
                    "the signed payload is refused by the strict JSON reader, so whether it is an eval claim "
                    "that sd_jwt_vc must bind cannot be read (reason: unreadable claim, refused fail-closed: "
                    f"{str(_claim_refused)[:200]})")
            elif isinstance(_claim, dict) and _claim.get("schema") == "proofbundle/eval-claim/v0.1" and _root:
                bound = check_binds_bundle(compact, _claim, _root)
                result.add(
                    "sd-jwt-bundle-binding", bound,
                    "sd_jwt_vc always-open claims + receipt root match this bundle" if bound else
                    "sd_jwt_vc disclosures do NOT bind this bundle (reason: unbound/mismatch — cross-receipt "
                    "substitution; the SD-JWT's passed/threshold/comparator/suite/issuer/root differ from the "
                    "signed claim)")
            elif _sd_jwt_carries_eval_root_commitment(_sd_p):
                # N1 (audit 2026-07-13, L1 live PoC; discriminator hardened after pre-land L1 review): an
                # EVAL SD-JWT (issue_sd_jwt writes the always-open root commitment receipt.root_b64) MUST
                # bind to a proofbundle/eval-claim/v0.1 payload — check_binds_bundle above is the only
                # binding for it. Grafted onto a NON-eval payload it has nothing to bind against, so
                # previously the exact same issuer-valid eval SD-JWT verified CRYPTO: OK on ANY
                # opaque-payload bundle (cross-receipt substitution, sd_jwt_ok stayed true, zero operator
                # signal). Fail-closed (Reifegradpolitik §0.6: never a silent PASS for insecure legacy
                # behaviour). Keying on receipt.root_b64 (the real substitution vector) rather than a
                # word-match on generic keys catches a graft even when passed/threshold are moved into
                # disclosures, and never false-refuses a GENERIC SD-JWT-VC (iss/vct, no receipt commitment,
                # e.g. examples/example_bundle.json), which carries no eval anchoring claim and is out of
                # scope (backward-compatible).
                result.add(
                    "sd-jwt-bundle-binding", False,
                    "sd_jwt_vc carries an eval-claim root commitment (receipt.root_b64) but the signed "
                    "payload is not a proofbundle/eval-claim/v0.1 claim, so that anchoring claim cannot be "
                    "bound to this bundle (reason: unbindable eval SD-JWT — a valid issuer signature does not "
                    "make an unbound eval anchoring claim belong to this receipt; refused fail-closed)")

    # F4 (v1.9.2, fail-closed): supplying expected_aud/expected_nonce asks for RFC 9901 §7.3
    # replay/audience binding. A bundle with no verifiable KB-JWT (no sd_jwt_vc at all, or an
    # sd_jwt_vc without a Key Binding JWT) carries nothing to bind to — returning OK anyway is a
    # downgrade trap: the verifier believes the presentation was bound to its aud/nonce when it was
    # not. Refuse the binding it asked for but cannot be enforced. Verifiers that pass no expected_*
    # are unaffected (backward-compatible: the check only fires when a binding was actually requested).
    if (expected_aud is not None or expected_nonce is not None) and not kb_binding_checked:
        result.add(
            "sd-jwt-key-binding", False,
            "expected_aud/expected_nonce were supplied but the bundle carries no verifiable Key "
            "Binding JWT — the requested replay/audience binding cannot be enforced (fail-closed)")

    # N38 (Z309 / PR 311 P1, Owner card OA-44d4a016e9 Wahl B): a POSITIVE KB-JWT verdict — the holder binding,
    # and the expected_aud/expected_nonce equality folded into it — is reported only under a trusted issuer. The
    # cnf holder key lives inside the issuer-signed SD-JWT, whose verifying key (sd_jwt_vc.issuer_public_key_b64)
    # is supplied outside the bundle signature, so a self-signed SD-JWT + matching KB-JWT otherwise read
    # key_binding_ok/audience_ok/nonce_ok as true with no pin or payload binding (the direct-option sibling of the
    # Nachtrag 36 policy class). When a KB-JWT verdict is positive, gate it on issuer trust (payload binding or the
    # relying party's pin); without an anchor, sd-jwt-issuer-trust FAILS (fail-closed). Payload-bound eval receipts
    # and pinned issuers are unaffected.
    kb_ok = next((c.ok for c in result.checks if c.name == "sd-jwt-key-binding"), None)
    if kb_binding_checked and kb_ok is True:
        # Nachtrag 44: `pub` is the key the ed25519-signature check verified the payload under (the bundle
        # signer); the binding path trusts the SD-JWT only when its verifying key is that same key.
        # Nachtrag 46 (Z309, 6.2.0, F1): the binding path may use `pub` as the bundle signer ONLY when the
        # bundle signature actually verified under it (sig_ok is exactly True). A bundle whose ed25519
        # signature failed (e.g. a flipped signature byte with public_key_b64 unchanged) is NOT signed by
        # `pub`, so passing it would let the binding path read a self-signed SD-JWT as bundle-authorized and
        # keep key_binding_ok / audience_ok / nonce_ok positive although the bundle is unsigned. On a failed
        # signature the signer is None, the binding path fails closed, and sd-jwt-issuer-trust is reported False.
        trusted, trust_detail = _sd_jwt_issuer_is_trusted(sd, result, sd_jwt_issuer_key_pin,
                                                          bundle_signer_pub=(pub if sig_ok is True else None))
        if not trusted:
            result.add(
                "sd-jwt-issuer-trust", False,
                "a Key Binding JWT verdict (holder binding / audience / nonce) was reported, but " + trust_detail)

    # Nachtrag 46b/46c (Z309): stamp the ORIGIN token over the captured verified state (signer, payload digest,
    # Merkle root) AND the result's checks (Nachtrag 46c), once, only on a passing bundle signature — after the
    # last check is added. A downstream judge recomputes it from the result's recorded fields and checks and
    # refuses a result that was not produced by this process's verifier, or whose checks were changed after
    # stamping (a hand-built or mutated result) — aptly-filled result fields are no proof (review). Addendum
    # R6a (Z309): the token ALSO covers verified_inclusion_root (R6a-2) and verified_sd_jwt_vc_compact (R6a-1),
    # both recorded above — reviewer round 6a disproved the earlier claim that the verified signer alone bound
    # the sd_jwt_vc block and the via_trusted root, so each now has its own origin-covered field.
    if sig_ok is True:
        result.stamp_origin()

    return result, payload


def _checks_passed(result) -> "tuple[bool, list[str]]":
    """Whether a caller's crypto result passed, counted only on exact bools.

    Returns ``(passed, not_bool)``. ``passed`` is True only when every check's ``ok``, read once, is the
    exact ``True`` and ``result.ok`` is the exact ``True``; ``not_bool`` names every one of these values
    that is not a bool (``checks['<name>'].ok`` or ``ok``). ``VerificationResult.ok`` folds its checks
    by their truth, so a caller-built ``Check("root-authenticity", "false")`` made it True; it is read
    here only after every check is known to be a bool, so the caller's ``__bool__`` never runs. Shared
    by :func:`root_authenticity_summary` and ``policy.evaluate_policy``: the summary and the policy's
    crypto gate count one crypto result by one rule.

    ``checks`` is read by what it stores: a ``list`` or ``tuple``, a subclass included, through the base
    type's own iterator (``list.__iter__`` / ``tuple.__iter__``), so a subclass's ``__iter__`` never runs.
    3a8074fc asked ``type(raw) is list``, so a duck-typed result whose checks sat in a list subclass skipped
    the per-check test, and ``Check("root-authenticity", "false")`` in it passed the gate on the result's own
    ``ok`` (measured), while the same check in a plain list did not."""
    raw: Any = getattr(result, "checks", None)
    if issubclass(type(raw), list):
        checks = list(list.__iter__(raw))
    elif issubclass(type(raw), tuple):
        checks = list(tuple.__iter__(raw))
    else:
        checks = []
    # ONE READ PER CHECK, AND THE VERDICT COMES FROM IT (Codex on pull request 293, round three). The
    # type test read each `ok` and the verdict then came from `result.ok`, which reads every `ok` again:
    # a check whose `ok` answers True, then False, then True passed the type test with False and the
    # verdict with True, and `root_authenticity_summary` gave `safeForAutomation` True (measured).
    not_bool: list[str] = []
    gelesen: list = []
    for c in checks:
        wert = getattr(c, "ok", None)
        gelesen.append(wert)
        if type(wert) is not bool:
            name = getattr(c, "name", None)
            not_bool.append(f"checks[{name!r}].ok" if type(name) is str else "checks[?].ok")
    if not_bool:
        return False, not_bool
    ok = getattr(result, "ok", False)
    if type(ok) is not bool:
        return False, ["ok"]
    return ok is True and all(w is True for w in gelesen), []


@_ein_stand
def root_authenticity_summary(result: VerificationResult, *,
                              policy_authenticated_root: Optional[bool] = None,
                              policy_ok: Optional[bool] = None,
                              anchor_ok: Optional[bool] = None,
                              signer_trusted: Optional[bool] = None,
                              policy_warnings: Optional[list] = None,
                              policy_expired: Optional[bool] = None,
                              policy_not_yet_valid: Optional[bool] = None,
                              requires_identity_overlay: Optional[bool] = None,
                              public_transparency_ok: Optional[bool] = None,
                              replay_ok: Optional[bool] = None,
                              tree_context_authenticated: Optional[bool] = None,
                              checkpoint_authenticity: Optional[str] = None) -> dict:
    """Structured root-authenticity verdicts (P0-A §6.3), derived from a completed VerificationResult.

    Separates what Merkle inclusion actually proves from what it does NOT, as three-state strings so a
    consumer never mistakes 'not checked' for 'passed':

      payloadSignature   PASS/FAIL         — the payload is signed by the stated key
      merkleConsistency  PASS/FAIL         — the payload is Merkle-consistent under the STATED root
      rootAuthenticity   PASS/FAIL/NOT_EVALUATED — was the stated root authenticated against a
                         relying-party value (``expected_root``, or a policy's ``trusted_roots``)?
      publicTransparency NOT_EVALUATED     — a public-log receipt is the separate §10 profile
      safeForAutomation  bool              — True ONLY if the whole crypto verdict passed, the root was
                                             affirmatively authenticated, AND a supplied trust policy
                                             PASSED with a real signer pin (P0-B, audit 2026-07-13)
      automationBlockers list[str]         — every reason safeForAutomation is false, so a consumer
                                             keying off the flag sees exactly WHY (fail-closed)

    ``policy_authenticated_root`` folds the policy layer's root verdict in when no explicit
    ``root-authenticity`` check ran (e.g. the root matched a policy ``trusted_roots`` entry).
    ``policy_ok`` / ``anchor_ok`` are the relying-party gate verdicts (True/False/None=not-evaluated).
    P0-B: ``safeForAutomation`` is a GLOBAL trust verdict, so ``policy_ok`` must be True (a policy that
    passed) — ``None`` (no policy evaluated) can never make it true. ``policy_warnings`` (the vacuous
    'attributes to nobody' lint) forces it false too: a policy that pins no signer authorises no
    identity, so a crypto-valid, root-pinned receipt under it is NOT automation-safe.

    EVERY VERDICT AND FLAG COUNTS ONLY AS A BOOL. A check's ``ok`` passes only as the exact ``True``;
    a gate verdict (``policy_ok``, ``anchor_ok``, ``public_transparency_ok``, ``replay_ok``) blocks
    unless it is ``None`` or the exact ``True``; a blocker flag (``policy_expired``,
    ``policy_not_yet_valid``, ``requires_identity_overlay``) blocks unless it is ``None`` or the
    exact ``False``; ``policy_warnings`` counts as empty only when it is ``None`` or an empty list
    or tuple. These used to be read by their truth or only on the one exact value that blocks, so
    ``Check("root-authenticity", "false")``, ``policy_ok="false"``, ``anchor_ok="false"`` and
    ``policy_expired="true"`` each left ``safeForAutomation`` true. A value that is not a bool never
    passes, its own methods never run, and the result then carries ``notBooleanInputs``, the names
    of those values (absent when every input is a bool, so the shape is unchanged for them).
    """
    # The checks by name, read as `_checks_passed` reads them, never by attribute access that can raise: since
    # deep gate run 6 a value of the caller's own class reaches this body as a stand-in that holds nothing
    # (`canonical._fremdkoerper`), a check or a result among them, and `c.name` raised AttributeError out of
    # this summary for a caller's check object (tests/test_a_caller_verdict_counts_only_as_a_bool.py). A check
    # without a text name names no row and fails the crypto verdict in `_checks_passed`.
    roh: Any = getattr(result, "checks", None)
    gelistet = (list(list.__iter__(roh)) if issubclass(type(roh), list)
                else list(tuple.__iter__(roh)) if issubclass(type(roh), tuple) else [])
    by = {}
    for c in gelistet:
        name = getattr(c, "name", None)
        if type(name) is str:
            by[name] = getattr(c, "ok", None)
    crypto_passed, not_bool = _checks_passed(result)
    for _name, _value in (("policy_authenticated_root", policy_authenticated_root), ("policy_ok", policy_ok),
                          ("anchor_ok", anchor_ok), ("signer_trusted", signer_trusted),
                          ("policy_expired", policy_expired), ("policy_not_yet_valid", policy_not_yet_valid),
                          ("requires_identity_overlay", requires_identity_overlay),
                          ("public_transparency_ok", public_transparency_ok), ("replay_ok", replay_ok),
                          ("tree_context_authenticated", tree_context_authenticated)):
        if _value is not None and type(_value) is not bool:
            not_bool.append(_name)

    def _tri(name: str) -> str:
        return "PASS" if by.get(name) is True else ("FAIL" if name in by else "NOT_EVALUATED")

    if "root-authenticity" in by:
        root_auth = "PASS" if by["root-authenticity"] is True else "FAIL"
    elif policy_authenticated_root is True:
        root_auth = "PASS"
    elif policy_authenticated_root is False:
        root_auth = "FAIL"
    else:
        root_auth = "NOT_EVALUATED"

    # A-P0-1 §5.3: the differentiated tree-context verdicts. `root_auth` above is the root-BYTES
    # verdict; TREE_CONTEXT_AUTHENTICITY additionally requires that root and tree_size were
    # authenticated ATOMICALLY from one source (a signed checkpoint, a policy trusted_checkpoints
    # match, or an RP-supplied root+size PAIR). A naked root pin reaches at most
    # ROOT_BYTES_AUTHENTICITY: PASS — never TREE_CONTEXT_AUTHENTICITY: PASS (§5.5).
    if tree_context_authenticated is True:
        tree_context = "PASS"
    elif tree_context_authenticated is False:
        tree_context = "FAIL"
    else:
        tree_context = "NOT_EVALUATED"
    # A plain str only: `in ("PASS", "FAIL")` and `== "PASS"` below ran the caller's own __eq__, and an
    # object answering True reached rootTrustLevel CHECKPOINT (measured). Anything else is NOT_EVALUATED.
    cp_auth = checkpoint_authenticity if (type(checkpoint_authenticity) is str
                                          and checkpoint_authenticity in ("PASS", "FAIL")) \
        else "NOT_EVALUATED"
    if tree_context == "PASS" and cp_auth == "PASS":
        root_trust_level = "CHECKPOINT"
    elif tree_context == "PASS":
        root_trust_level = "ROOT_AND_TREE_SIZE_PINNED"
    elif root_auth == "PASS":
        root_trust_level = "ROOT_BYTES_ONLY"
    else:
        root_trust_level = "NONE"
    # P0-B (audit 2026-07-13): the former `policy_ok is not False` let policy_ok=None (no policy
    # evaluated) through → a crypto-valid, root-pinned receipt looked automation-safe though NO trusted
    # signer was ever authorised. safeForAutomation is now a GLOBAL trust verdict: policy_ok must be True
    # AND carry no vacuous 'attributes to nobody' warning. Every failed condition is surfaced in
    # automationBlockers (fail-closed, so the flag is never a silent yes).
    # P0-B / AP-1 §5 (audit 2026-07-13): safeForAutomation is a GLOBAL trust verdict. Variant A (strict):
    # true ONLY when crypto passed, the root was authenticated, a supplied policy PASSED (policy_ok is
    # True — None/no-policy never qualifies), that policy actually PINS a trusted signer (signer_trusted),
    # and no required anchor / public-transparency / replay gate FAILED. automationBlockers enumerates
    # every reason it is false (fail-closed, never a silent yes). NOTE for 3.1.1: public_transparency_ok
    # and replay_ok are relying-party gates that are None (not-requested) on the current core — the §10
    # public-transparency policy section is 3.2.0, and replay (aud/nonce) already fails the crypto verdict
    # (CRYPTO_FAILED) when a required KB-JWT is absent — so these two blockers are defined for forward
    # compatibility and stay dormant unless a future policy layer supplies a False verdict.
    # A gate verdict passes only as the exact True, a blocker flag is cleared only by the exact False; the
    # former `is False` / `is True` reads let "false" and "true" through the one side that does not block.
    def _gate_failed(verdict) -> bool:
        return verdict is not None and verdict is not True

    def _flag_raised(flag) -> bool:
        return flag is not None and flag is not False

    overlay = _flag_raised(requires_identity_overlay)
    warnings_present = policy_warnings is not None and not (
        (type(policy_warnings) is list or type(policy_warnings) is tuple) and len(policy_warnings) == 0)
    blockers: list[str] = []
    if not crypto_passed:
        blockers.append("CRYPTO_FAILED")
    if root_auth != "PASS":
        blockers.append("ROOT_NOT_AUTHENTICATED")
    if tree_context != "PASS":
        # A-P0-1 §5.4: safeForAutomation requires the ATOMIC (root, tree_size) authentication —
        # root bytes alone cannot detect the 2→3-leaf relabel, so they never authorise automation.
        blockers.append("TREE_CONTEXT_NOT_AUTHENTICATED")
    if policy_ok is None:
        blockers.append("POLICY_NOT_EVALUATED")
    elif policy_ok is not True:
        blockers.append("POLICY_FAILED")
    elif signer_trusted is not True and not overlay:
        blockers.append("SIGNER_NOT_PINNED")   # policy passed but pins no trusted identity (attributes to nobody)
    elif signer_trusted is True and warnings_present:
        blockers.append("POLICY_WARNINGS_PRESENT")   # signer pinned yet the policy still warns (forward-compat)
    if overlay:
        # AP-2 §6.2 (L2 pre-land audit): a RAW template (requiresIdentityOverlay:true) is never automation-safe
        # — reported as its OWN blocker, not SIGNER_NOT_PINNED, which would be factually wrong when the template
        # actually does match a signer (the real reason is the un-cleared template-lifecycle flag). Independent
        # of the policy_ok chain since A-P0-2: the eval path now FAILS a raw template (policy:not_template →
        # POLICY_FAILED), and the honest template blocker must still be reported alongside it.
        blockers.append("TEMPLATE_NOT_INSTANTIATED")
    # AP-2 §6.4 lifecycle: an EXPIRED policy is unsafe to automate on even if it otherwise passed (a stale
    # signer pin the relying party has since rotated away from). Independent of the signer/warning chain so
    # it is reported alongside, never in place of, another reason.
    if _flag_raised(policy_expired):
        blockers.append("POLICY_EXPIRED")
    # A-P0-2 not-before mirror (Lens-2/3/4/6 review): a policy whose valid_from is in the FUTURE at the
    # real current time is not in force, so a crypto-valid receipt under it is not automation-safe even
    # when historically verified — the symmetric case to POLICY_EXPIRED. Reported at current time.
    if _flag_raised(policy_not_yet_valid):
        blockers.append("POLICY_NOT_YET_VALID")
    if _gate_failed(anchor_ok):
        blockers.append("ANCHOR_REQUIRED_FAILED")
    if _gate_failed(public_transparency_ok):
        blockers.append("PUBLIC_TRANSPARENCY_REQUIRED_FAILED")
    if _gate_failed(replay_ok):
        blockers.append("REPLAY_BINDING_REQUIRED_FAILED")
    extra = {"notBooleanInputs": not_bool} if not_bool else {}
    return {
        "payloadSignature": _tri("ed25519-signature"),
        "merkleConsistency": _tri("merkle-inclusion"),
        # A-P0-1 §5.3: differentiated statuses. `rootAuthenticity` is kept as a WIRE-COMPAT ALIAS of
        # the root-BYTES verdict (it never asserted more than bytes); the undifferentiated reading
        # of it as full root trust is retired — automation keys off treeContextAuthenticity.
        "rootAuthenticity": root_auth,
        "rootBytesAuthenticity": root_auth,
        "treeContextAuthenticity": tree_context,
        "checkpointAuthenticity": cp_auth,
        "rootTrustLevel": root_trust_level,
        "publicTransparency": "NOT_EVALUATED",
        "safeForAutomation": not blockers,
        "automationBlockers": blockers,
        **extra,
    }


@_ein_stand
def recompute_merkle_root_b64(bundle: Union[dict, str]) -> dict:
    """Recompute the Merkle root from the bundle's own payload + inclusion proof (v1.2, issue #2).

    Debugging aid for ``proofbundle verify --verbose``: returns
    ``{"stated_b64": ..., "recomputed_b64": ...}`` where ``recomputed_b64`` is None when the
    proof cannot be evaluated (e.g. index out of range, proof too short/long). Performs the
    same strict format validation as :func:`verify_bundle` — malformed input raises
    ``BundleFormatError``, never a raw traceback.
    """
    # The type is the object's own and a path its characters (round 12): `isinstance` read a caller's
    # `__class__` for every object that is no str.
    if issubclass(type(bundle), str):
        try:
            bundle = load_bundle(str.__str__(bundle))
        except (OSError, ValueError) as exc:
            # RE-GATE never-raise consistency: a `bundle` STR is a path to a JSON file; a bad / too-long /
            # unreadable path surfaces as the documented BundleFormatError this function already raises for
            # every malformed input, never a raw OSError. (A relying party that passed serialized bundle JSON
            # instead of a path gets a typed error, not an OS crash.) 6-lens gate L3-01: an embedded-NUL path
            # ('embedded null byte' -> ValueError) or a lone-surrogate path (UnicodeEncodeError -> ValueError)
            # also raises a ValueError from open(), so widen to (OSError, ValueError).
            raise BundleFormatError(f"bundle path could not be read: {exc}") from exc
    if not issubclass(type(bundle), dict):
        raise BundleFormatError("bundle must be a JSON object")
    # 6-lens gate L2-BDOS-01: mirror verify_bundle's direct-dict structural budget here — this exported
    # surface (and `verify --verbose`) walked an already-parsed dict without it, so json_nodes/json_depth/
    # string_len never fired on the recompute path.
    # adversarial re-audit round 4: same sibling map as verify_bundle — BudgetExceeded (over-width) is not a
    # BundleFormatError, so on the direct-dict path it escaped this surface raw; map it to BundleFormatError.
    try:
        enforce_structural_budget(bundle)
    except BundleFormatError:
        raise
    except ProofBundleError as exc:
        raise BundleFormatError(f"bundle structure exceeds the verification budget: {exc}") from exc
    # ONE READING, as in verify_bundle (round 12): the plain copy of what the bundle stores, so the root
    # recomputed and the root stated come from the same reading and not from the bundle's own `get`.
    bundle = _plain_for_jcs(bundle, BundleFormatError)
    if type(bundle) is not dict:   # an object whose `__class__` claimed dict, holding another type
        raise BundleFormatError("bundle must be a JSON object")
    payload = _b64d(_require(bundle, "payload_b64", "payload_b64"), "payload_b64")
    mk = _require_dict(_require(bundle, "merkle", "merkle"), "merkle")
    # Validate hash_alg the SAME way verify_bundle does — REQUIRED, not silently defaulted, and the value
    # checked (release-review #13: the docstring claimed strict-as-verify_bundle but this defaulted a
    # missing hash_alg; the shared `_require_hash_alg` helper above keeps both call sites' presence AND
    # value checks from drifting apart).
    _require_hash_alg(mk)
    leaf_index = _require_int(mk, "leaf_index", "merkle.leaf_index")
    tree_size = _require_int(mk, "tree_size", "merkle.tree_size")
    proof_list = _require(mk, "inclusion_proof_b64", "merkle.inclusion_proof_b64")
    if not isinstance(proof_list, list):
        raise BundleFormatError("field merkle.inclusion_proof_b64 must be a list")
    # Display the stated root in CANONICAL base64 (re-encode from the decoded bytes), so a non-canonical but
    # byte-equal stated root does not read as a spurious mismatch next to the canonical recomputed root (LOW #10/#15).
    stated_b64 = base64.b64encode(_b64d(_require(mk, "root_b64", "merkle.root_b64"), "merkle.root_b64")).decode("ascii")
    from .budget import DEFAULT_BUDGET  # noqa: PLC0415 - local import avoids an import cycle
    # DIE KAPPE VOR DER ARBEIT (Owner-Entscheid 2026-08-18, Hausstandard wie 2c52596). Der Check
    # stand vorher UNTER der Dekodier-Zeile und zaehlte `len(proof)` — also die bereits geleistete
    # Arbeit. Gemessen an dieser Flaeche: n=195000 Elemente ergaben 195002 `_b64d`-Aufrufe und
    # 365 ms / 942 ms / 5714 ms bei Proof-Elementen von 32 / 320 / 3200 Byte, jeweils VOR der
    # Ablehnung. `len(proof_list)` ist ohne das Dekodieren berechenbar und exakt gleich `len(proof)`,
    # die Owner-Ausnahme greift also nicht.
    if len(proof_list) > DEFAULT_BUDGET.merkle_path:
        # 6-lens gate L2-BDOS-01: cap the audit-path STEP count exactly as merkle.verify_inclusion does, so a
        # >256-step inclusion_proof_b64 cannot drive an uncapped per-step SHA-256 walk (measured multi-second
        # DoS) on this public surface. Fail-closed (an over-length proof's recomputed root was never accepted).
        return {"stated_b64": stated_b64, "recomputed_b64": None,
                "detail": "inclusion proof exceeds merkle_path budget (DoS guard)"}
    proof = [_b64d(p, "merkle.inclusion_proof_b64[]") for p in proof_list]
    try:
        recomputed = merkle.root_from_inclusion(
            leaf_index, tree_size, merkle.leaf_hash(payload), proof)
        recomputed_b64 = base64.b64encode(recomputed).decode("ascii")
    except ValueError as exc:
        return {"stated_b64": stated_b64, "recomputed_b64": None, "detail": str(exc)}
    return {"stated_b64": stated_b64, "recomputed_b64": recomputed_b64, "detail": ""}
