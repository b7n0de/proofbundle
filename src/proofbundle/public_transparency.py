"""Public Transparency profile — 3.2.0 O3 (EXPERIMENTAL).

A relying-party policy layer over the existing C2SP checkpoint primitives (``checkpoint.py``): it composes
signature / origin / root / tree-context / consistency / witness-quorum checks into ONE unified verdict with
named statuses, so a public-log claim is evaluated against an explicit policy rather than ad hoc.

Named statuses (each PASS / FAIL / NOT_EVALUATED):

  LOG_ORIGIN                the checkpoint origin is on the policy's trusted-origin allowlist
  CHECKPOINT_SIGNATURE      the checkpoint is signed by a trusted log key (verify_checkpoint)
  ROOT_BYTES_AUTHENTICITY   the checkpoint root equals a root the relying party supplied from its own source
  TREE_CONTEXT_AUTHENTICITY the checkpoint tree size equals a size the relying party supplied
  CONSISTENCY               a consistency proof was required and verified on this path (append-only, no fork)
  WITNESS_QUORUM            >= threshold distinct witnesses cosigned (witness_quorum)
  PUBLIC_TRANSPARENCY       aggregate: every REQUIRED status PASS and none FAIL

Fail-closed (§O3): a REQUIRED check whose material is missing is FAIL, never NOT_EVALUATED / SKIP — a
requested guarantee that cannot be enforced is a failure. An OPTIONAL check the policy did not request is
NOT_EVALUATED and stays VISIBLE in the output (anchors-present-but-not-evaluated is never silently omitted).

No-Overclaim: PUBLIC_TRANSPARENCY: PASS attests that the named checks held against this policy — never a
general SCITT/RFC-9943 conformance claim without interop vectors, and never that the logged claim is true.
"""
from __future__ import annotations

import binascii
from dataclasses import dataclass
from typing import Any

from .canonical import (_ein_stand, _folge_von, _ganzzahl_von, _plain_for_jcs, _pruefkopie, _zeichen_von)
from .errors import ProofBundleError
from ._membership import is_member, stored_str_items
from .signature import TRUST_ANCHOR_REFUSAL, ed25519_trust_anchor_weakness
from ._wire_b64 import decode_b64, decode_b64_c2sp

_STATUS_NAMES = (
    "LOG_ORIGIN", "CHECKPOINT_SIGNATURE", "ROOT_BYTES_AUTHENTICITY",
    "TREE_CONTEXT_AUTHENTICITY", "CONSISTENCY", "WITNESS_QUORUM",
)
_POLICY_KEYS = {"requireSignedCheckpoint", "trustedLogOrigins", "trustedLogKeys",
                "requireConsistencyProof", "witnessQuorum"}


#: An expected tree size that is no integer (round 12): it equals no size, as a str or an object did.
_NIE_GLEICH = object()


class PublicTransparencyError(ProofBundleError):
    """A public-transparency policy is malformed (fail-closed)."""


@dataclass(frozen=True)
class ConsistencyVerificationResult:
    """A relying party's (or independent monitor's) OWN result of checking an RFC 9162 §2.1.4 consistency
    proof (``merkle.verify_consistency``) between two checkpoints of the SAME log: the *old* (first,
    smaller) checkpoint the caller previously trusted, and the *new* (second, larger) checkpoint currently
    being evaluated by ``evaluate_public_transparency``.

    Finding 10: a bare ``consistency_confirmed: bool`` is an UNBOUND plaintext claim — it says nothing
    about WHICH checkpoint pair was checked, so a ``True`` computed for one (old, new) pair is trivially
    replayable onto a different, unrelated ``new`` checkpoint. Carrying the checkpoint identities INSIDE
    the result lets ``evaluate_public_transparency`` bind ``new_origin`` / ``new_tree_size`` /
    ``new_root_b64`` to the EXACT checkpoint under evaluation before it ever accepts ``confirmed``.

    ``proof_digest`` / ``verifier_version`` / ``policy_digest`` are provenance (which consistency-proof
    bytes were actually checked, by which verifier build, under which policy) — evidence the check really
    ran, not merely a hand-typed ``confirmed=True`` (No-Fake omission floor); ``validate()`` requires them
    non-empty. ``validate()`` also rejects a STRUCTURALLY impossible pair regardless of ``confirmed`` — in
    particular the same tree size claiming two different roots, which is the signature of a log SPLIT VIEW
    (a fork), never a valid consistency claim (RFC 9162: equal size implies equal root)."""

    old_origin: str
    old_tree_size: int
    old_root_b64: str
    new_origin: str
    new_tree_size: int
    new_root_b64: str
    proof_digest: str
    verifier_version: str
    policy_digest: str
    confirmed: bool

    def validate(self) -> list[str]:
        """Fail-closed structural validation (empty list = valid). Never raises on malformed field types —
        every comparison is guarded so a caller-constructed or deserialized result cannot crash this."""
        errors: list[str] = []

        def _str(name: str, val: Any) -> bool:
            ok = isinstance(val, str) and val != ""
            if not ok:
                errors.append(f"{name} must be a non-empty string")
            return ok

        def _size(name: str, val: Any) -> bool:
            ok = isinstance(val, int) and not isinstance(val, bool) and val >= 0
            if not ok:
                errors.append(f"{name} must be a non-negative integer")
            return ok

        origin_ok = _str("old_origin", self.old_origin) and _str("new_origin", self.new_origin)
        root_ok = _str("old_root_b64", self.old_root_b64) and _str("new_root_b64", self.new_root_b64)
        _str("proof_digest", self.proof_digest)
        _str("verifier_version", self.verifier_version)
        _str("policy_digest", self.policy_digest)
        size_ok = _size("old_tree_size", self.old_tree_size) and _size("new_tree_size", self.new_tree_size)
        if not isinstance(self.confirmed, bool):
            errors.append("confirmed must be a boolean")

        if size_ok and self.old_tree_size > self.new_tree_size:
            errors.append(
                "old_tree_size exceeds new_tree_size — a consistency proof only orders old -> new, "
                "never the reverse")
        if size_ok and root_ok and self.old_tree_size == self.new_tree_size \
                and self.old_root_b64 != self.new_root_b64:
            errors.append(
                "old_tree_size == new_tree_size but the roots differ — a split view / fork, never a "
                "valid consistency claim (RFC 9162: identical tree size implies an identical root)")
        if origin_ok and self.old_origin != self.new_origin:
            errors.append(
                "old_origin and new_origin differ — a consistency proof is only meaningful within one "
                "log's own history")
        return errors


@dataclass(frozen=True)
class ConsistencyProof:
    """The material to VERIFY consistency between the older state a relying party holds and the checkpoint
    ``evaluate_public_transparency`` evaluates (issue 557). Until 6.6.1 CONSISTENCY was PASS on a caller's
    statement; now it is PASS only when this proof verifies on that path.

    The older side is the relying party's own: ``old_origin``, ``old_tree_size`` and ``old_root_b64`` of a
    checkpoint it verified before. The newer side is never taken from here: origin, tree size and root are
    the ones the evaluation parses from the signed note, so both sizes the proof is checked for are bound to
    their roots by data the relying party holds or that is signed (the point of erratum eid9317 to RFC 9942).

    Exactly one form:

    - ``proof_b64``: an RFC 6962 / RFC 9162 consistency path, each hash in standard base64, checked with
      ``merkle.verify_consistency(old_tree_size, <checkpoint size>, path, old root, <checkpoint root>)``;
    - ``ccf_receipt``: the bytes of a CCF consistency receipt, checked with
      ``scitt_ccf.verify_consistency_receipt`` against the older root with ``ccf_issuer`` and the relying
      party's ``ccf_rp_trust``, with ``older_size=old_tree_size`` and ``newer_size=<checkpoint size>``. Only
      the status ``confirmed`` counts, and the receipt's newer root must be the checkpoint's root. Where the
      receipt's protected header names a tree size (its ``ccf.v1`` txid), the receipt verifier compares it
      with the checkpoint size, and a mismatch is a failure (``consistency_newer_size_mismatch``)."""

    old_origin: str
    old_tree_size: int
    old_root_b64: str
    proof_b64: Any = None
    ccf_receipt: Any = None
    ccf_issuer: Any = None
    ccf_rp_trust: Any = None


def _wurzel_aus_b64(text: Any, *, aus_der_note: bool = False) -> "bytes | None":
    """A root in base64 as its 32 bytes, None for anything else. Never raises. A value of the caller is read
    canonically (`_wire_b64.decode_b64`); the root of the signed note (``aus_der_note``) is read as `checkpoint`
    reads a note field (`_wire_b64.decode_b64_c2sp`), so this path and the signature check agree on its bytes."""
    if type(text) is not str:
        return None
    try:
        roh = decode_b64_c2sp(text) if aus_der_note else decode_b64(text)
    except (binascii.Error, ValueError, TypeError):
        return None
    return roh if len(roh) == 32 else None


def _konsistenz_bewiesen(beweis: Any, origin: Any, tree_size: Any, root: Any) -> "tuple[bool, list[str]]":
    """(verified, errors) for a ``ConsistencyProof`` against the checkpoint parsed from the note. It calls the
    existing verifiers and writes no Merkle code of its own. Never raises."""
    if type(beweis) is not ConsistencyProof:
        return False, ["consistency_proof is not a ConsistencyProof (fail-closed)"]
    if type(beweis.old_origin) is not str or beweis.old_origin != origin:
        return False, ["consistency proof: old_origin is not the origin of the checkpoint being evaluated — a "
                       "consistency proof only relates two states of one log"]
    alt_groesse = beweis.old_tree_size
    if type(alt_groesse) is not int or alt_groesse < 1:
        return False, ["consistency proof: old_tree_size must be an integer >= 1"]
    if type(tree_size) is not int:
        return False, ["consistency proof: the checkpoint has no tree size to verify against"]
    # THE MAGNITUDE, NOT JUST THE TYPE (Codex review round 1 on PR 559, finding 2). At 5c5d5672 an
    # old_tree_size of 10**5000 with an otherwise well-formed path reached the failure message below, and
    # rendering it raised ValueError (Python's integer-string digit limit) out of a surface that answers every
    # proof with a verdict; 2**8193 gave a message of 2613 characters. Both sizes are bounded here, before
    # either proof form and before any message renders them, by the ceiling `merkle` and `bundle` share.
    from .budget import int_magnitude_ok  # noqa: PLC0415
    if not int_magnitude_ok(alt_groesse):
        return False, ["consistency proof: old_tree_size exceeds the integer budget (fail-closed)"]
    if not int_magnitude_ok(tree_size):
        return False, ["consistency proof: the checkpoint's tree size exceeds the integer budget (fail-closed)"]
    alt_wurzel, neu_wurzel = _wurzel_aus_b64(beweis.old_root_b64), _wurzel_aus_b64(root, aus_der_note=True)
    if alt_wurzel is None:
        return False, ["consistency proof: old_root_b64 is not 32 bytes in canonical standard base64"]
    if neu_wurzel is None:
        return False, ["consistency proof: the checkpoint root is not 32 bytes in standard base64"]
    hat_pfad, hat_receipt = beweis.proof_b64 is not None, beweis.ccf_receipt is not None
    if hat_pfad == hat_receipt:
        return False, ["consistency proof: give exactly one of proof_b64 (RFC 6962) and ccf_receipt (CCF)"]
    if hat_pfad:
        pfad = beweis.proof_b64
        if type(pfad) not in (list, tuple) or not all(type(p) is str for p in pfad):
            return False, ["consistency proof: proof_b64 must be a list of base64 strings"]
        hashes = []
        for p in pfad:
            try:
                roh = decode_b64(p)
            except (binascii.Error, ValueError, TypeError):
                return False, ["consistency proof: a hash of proof_b64 is not canonical standard base64"]
            # EVERY PATH ELEMENT IS A SHA-256 NODE (Codex review round 1 on PR 559, finding 1). Canonical base64
            # says nothing about the length, and `merkle.verify_consistency` checks none: at 5c5d5672 a held
            # size-1 root h, a signed size-2 checkpoint with root SHA-256(0x01 || h) and the path [""] gave
            # CONSISTENCY and PUBLIC_TRANSPARENCY PASS. The inclusion-proof reader in `tlogproof` holds the same
            # boundary.
            if len(roh) != 32:
                return False, ["consistency proof: a hash of proof_b64 is not 32 bytes (an RFC 6962 SHA-256 node)"]
            hashes.append(roh)
        from . import merkle  # noqa: PLC0415
        if merkle.verify_consistency(alt_groesse, tree_size, hashes, alt_wurzel, neu_wurzel) is True:
            return True, []
        # Both sizes bounded (deep gate D for 7.0.0, C700R3-L6-01, P1): the integer budget above is no writability
        # bound, and under a limit a host lowered to 640 an old_tree_size of 663 digits raised the raw ValueError
        # out of this verdict surface right here. The text explains the failure, so it is written bounded.
        from .budget import render_safe  # noqa: PLC0415
        return False, [f"consistency proof (RFC 6962) from size {render_safe(alt_groesse)} to the checkpoint's size "
                       f"{render_safe(tree_size)} does not verify against the held old root and the checkpoint root "
                       "(fail-closed)"]
    from . import scitt_ccf  # noqa: PLC0415
    pruefung = scitt_ccf.verify_consistency_receipt(
        beweis.ccf_receipt, older_root=alt_wurzel, older_issuer=beweis.ccf_issuer, rp_trust=beweis.ccf_rp_trust,
        older_size=alt_groesse, newer_size=tree_size)
    if pruefung.status != scitt_ccf.CONFIRMED:
        return False, [f"consistency receipt (CCF) is not confirmed: {pruefung.status}: {pruefung.detail}"]
    if pruefung.newer_root != neu_wurzel:
        return False, ["consistency receipt (CCF) is confirmed for another newer root than the checkpoint's "
                       "(fail-closed)"]
    return True, []


def _dieselbe_alte_seite(ergebnis: Any, beweis: ConsistencyProof) -> bool:
    """Whether a typed result names the older state of the proof beside it. Never raises: a field that cannot be
    read, or one of another type, names no state."""
    try:
        felder = [getattr(ergebnis, f, None) for f in ("old_origin", "old_tree_size", "old_root_b64")]
    except Exception:  # noqa: BLE001 - an object that cannot be read names no state
        return False
    erwartet = [beweis.old_origin, beweis.old_tree_size, beweis.old_root_b64]
    return all(type(a) is type(b) and a == b for a, b in zip(felder, erwartet))


def _log_key_weakness(vkey: Any) -> "str | None":
    """The answer of the trust-anchor rule for the Ed25519 key (type byte 0x01) of a C2SP log vkey, or None."""
    parts = vkey.split("+", 2) if type(vkey) is str else []
    try:
        material = decode_b64_c2sp(parts[2]) if len(parts) == 3 else b""
    except (ValueError, TypeError):
        return None
    return ed25519_trust_anchor_weakness(material[1:]) if material[:1] == b"\x01" else None


@_ein_stand
def validate_public_transparency_policy(policy: Any) -> list[str]:
    """Fail-closed validation of a public-transparency policy object (empty = valid)."""
    try:
        policy = _pruefkopie(policy)   # one reading, by what it stores (round 12)
    except ValueError as exc:
        # The boolean fields keep the message PR 291 gives them, an object whose `__class__` says bool
        # included, read from what the policy stores (`stored_str_items` runs no code of the caller).
        gespeichert = stored_str_items(policy)
        return [f"policy is not a JSON value: {exc}"] + [
            f"{b} must be a boolean" for b in ("requireSignedCheckpoint", "requireConsistencyProof")
            if b in gespeichert and type(gespeichert[b]) is not bool]
    errors: list[str] = []
    if not isinstance(policy, dict):
        return ["policy must be a JSON object"]
    for k in policy:
        if not is_member(k, _POLICY_KEYS):
            errors.append(f"unknown policy key {k!r}")
    # type(), not isinstance(): an object whose __class__ says bool passed and then switched a requirement
    # off with its own __bool__ (policy._require_bool had the same hole).
    if "requireSignedCheckpoint" in policy and type(policy["requireSignedCheckpoint"]) is not bool:
        errors.append("requireSignedCheckpoint must be a boolean")
    if "requireConsistencyProof" in policy and type(policy["requireConsistencyProof"]) is not bool:
        errors.append("requireConsistencyProof must be a boolean")
    for lk in ("trustedLogOrigins", "trustedLogKeys"):
        if lk in policy and not (isinstance(policy[lk], list) and all(isinstance(x, str) for x in policy[lk])):
            errors.append(f"{lk} must be a list of strings")
    # A pinned log key gets the rule of a pinned key where it is pinned (SPEC 4b). A vkey that does not parse, or whose
    # type byte names no Ed25519 key, has no such key to judge and is refused where it is used.
    if isinstance(policy.get("trustedLogKeys"), list):
        for i, vk in enumerate(policy["trustedLogKeys"]):
            weakness = _log_key_weakness(vk)
            if weakness is not None:
                errors.append(f"trustedLogKeys[{i}] is refused as a trusted key ({weakness}): "
                              f"{TRUST_ANCHOR_REFUSAL[weakness]}")
    # A KEY ALLOWLIST THAT NO CHECK READS (deep gate run 7 at 1a3cd672, L3-620v7-T18-PUBLIC-TRANSPARENCY-TRUSTEDLOGKEYS-
    # DROPPED-01, P2): `trustedLogKeys` is read only by the checkpoint signature check, which runs only under
    # `requireSignedCheckpoint`. With a witness quorum as the anchor, a checkpoint of a log the allowlist does not name
    # gave PUBLIC_TRANSPARENCY PASS. A rule given and applied by nothing is refused, as in the trust policy.
    if isinstance(policy.get("trustedLogKeys"), list) and policy["trustedLogKeys"] \
            and policy.get("requireSignedCheckpoint") is not True:
        errors.append("trustedLogKeys is set but requireSignedCheckpoint is not true: the allowlist is read only by "
                      "the checkpoint signature check, so it would be applied by nothing (set requireSignedCheckpoint, "
                      "or drop trustedLogKeys)")
    wq = policy.get("witnessQuorum")
    if "witnessQuorum" in policy:
        if not isinstance(wq, dict) or "threshold" not in wq:
            errors.append("witnessQuorum must be an object with a 'threshold'")
        else:
            th = wq.get("threshold")
            # A neighbour of Codex finding 2 on PR 559, same class: at 5c5d5672 a threshold of 10**5000 passed
            # here, and the evaluation raised ValueError when its "quorum not met" message rendered it. A
            # threshold past the shared integer ceiling is an invalid policy.
            from .budget import int_magnitude_ok  # noqa: PLC0415
            if not (isinstance(th, int) and not isinstance(th, bool) and th >= 1):
                errors.append("witnessQuorum.threshold must be an integer >= 1")
            elif not int_magnitude_ok(th):
                errors.append("witnessQuorum.threshold exceeds the integer budget")
            for k in wq:
                if k not in ("threshold",):
                    errors.append(f"witnessQuorum.{k} is not an allowed field")
    return errors


@dataclass
class _KonsistenzStand:
    """A consistency result read once at the call of `evaluate_public_transparency`: the answer of its own
    ``validate()`` and the fields the evaluation compares, each read one time (verify lane V2 on 6d674973; the three
    old_* fields since issue 557, compared with the older state of a ``ConsistencyProof``).
    The evaluation read the caller's object at five places; one whose fields are computed on each access passed
    with the root of one state and the confirmation of another, where each state fails. A dataclass of this
    package, so `canonical._stand` compares two readings of it field by field (`canonical._derselbe`)."""
    _befund: list
    new_origin: Any
    new_tree_size: Any
    new_root_b64: Any
    confirmed: Any
    old_origin: Any = None
    old_tree_size: Any = None
    old_root_b64: Any = None

    def validate(self) -> list:
        return list(self._befund)


def _konsistenz_stand(wert: Any) -> Any:
    """The boundary reader of ``consistency_result`` (`canonical._ein_stand`). None, and an object without
    ``validate``, are handed on unchanged for the evaluation to judge as before; so is an object whose
    ``validate()`` answer is no list or whose fields cannot be read, which the evaluation then reads as before. The
    object can only be read through its own code, so `canonical._stand` runs this reader before its first collect and
    after its second and compares the two answers field by field: a gc callback between two of its reads, or one
    that changes it and another argument together, cannot pair two states. Asking for ``validate`` runs the object's
    own attribute lookup, so it stands inside the same guard: until NR1 of 6.3.1 an object whose ``__getattr__``
    raised let the caller's exception escape `evaluate_public_transparency`, which answers every input with a
    verdict (the sweep of the never-raise surfaces at 22aa954e)."""
    if wert is None:
        return wert
    try:
        if not hasattr(wert, "validate"):
            return wert
    except RecursionError:
        raise   # as below
    except Exception:  # noqa: BLE001 - an object that cannot be asked is read by the evaluation as before
        return wert
    felder = ("new_origin", "new_tree_size", "new_root_b64", "confirmed",
              "old_origin", "old_tree_size", "old_root_b64")

    def lesen() -> list:
        befund = wert.validate()
        if type(befund) is not list:
            raise TypeError("validate() answered no list")
        return [list(befund)] + [getattr(wert, feld) for feld in felder]
    try:
        gelesen = lesen()
    except RecursionError:
        raise   # the stack ran out: `canonical._stand` raises it as it is (verify lane V10 on d58be0b8, F3)
    except Exception:  # noqa: BLE001 - an object that cannot be read here is read by the evaluation as before
        return wert
    return _KonsistenzStand(*gelesen)


@_ein_stand(consistency_result=_konsistenz_stand)
def evaluate_public_transparency(
    signed_note: str, policy: dict, *, log_vkey: str | None = None,
    witness_vkeys: list | None = None, expected_root_b64: str | None = None,
    expected_tree_size: int | None = None, consistency_confirmed: bool | None = None,
    consistency_result: "ConsistencyVerificationResult | None" = None,
    strict_consistency: bool = False, consistency_proof: "ConsistencyProof | None" = None,
) -> dict:
    """Evaluate a signed checkpoint against a public-transparency policy → unified named-status verdict.

    ``consistency_proof`` (issue 557): the ``ConsistencyProof`` between the older state the relying party holds
    and this checkpoint. When the policy requires consistency, CONSISTENCY is PASS only when this proof verifies
    on this call, by ``merkle.verify_consistency`` for an RFC 6962 path or by
    ``scitt_ccf.verify_consistency_receipt`` for a CCF consistency receipt. Without it CONSISTENCY is FAIL: a
    required check whose material is missing is FAIL (module docstring, the fail-closed rule).

    ``consistency_confirmed`` and ``consistency_result`` are a caller's statement about a check made elsewhere.
    Until 6.6.1 either one alone gave PASS; since issue 557 neither does. They are kept so existing calls still
    run, and they still count where they say no: ``consistency_confirmed=False`` is FAIL, a
    ``consistency_confirmed`` that is no boolean and not None is FAIL too (C700-L2-05), and a typed result
    that does not validate, does not bind to this checkpoint, does not name the older state of the proof, or
    is not ``confirmed`` is FAIL beside a verified proof too. ``strict_consistency=True`` keeps its meaning:
    a bare ``consistency_confirmed`` without a typed result is refused. Read PUBLIC_TRANSPARENCY — never an
    individual status alone."""
    from . import checkpoint as cp  # noqa: PLC0415
    # ONE READING of every input, by what it holds (round 12): the note as its characters, read once
    # for the parse, the signature check and the quorum; the policy as the plain copy of what it
    # stores; the log key, the expected root and the witness roster as their characters; the expected
    # size as its integer. At cd5d39f4 each comparison asked the caller's own `__eq__` (a `str`
    # subclass expected root answered PASS for another root), and the policy was read through its own
    # `get` once per check.
    signed_note = _zeichen_von(signed_note)
    if signed_note is None:
        # RE-GATE never-raise: a non-str signed_note is malformed input — coerce to "" so every checkpoint
        # parse below fails gracefully (all statuses FAIL, a fail-closed verdict), never a raw AttributeError
        # from an early string op on this dict-returning evaluate surface.
        signed_note = ""
    if issubclass(type(policy), dict):
        policy = _plain_for_jcs(policy, lambda text: PublicTransparencyError(
            f"invalid public-transparency policy: {text}"))
    if log_vkey is not None and _zeichen_von(log_vkey) is not None:
        log_vkey = _zeichen_von(log_vkey)
    # The expected root by its characters; a pin that is no string is still a pin, and it never
    # matches (the status is FAIL, as before).
    wurzel_gepinnt = expected_root_b64 is not None
    expected_root_b64 = _zeichen_von(expected_root_b64)
    # The expected size as an exact int; an exact bool or float is compared as before, and a value of
    # any other type never matches (an object claiming int through `__class__` answered `==`), a
    # subclass of int included (PR 293's rule for a number; round 12 read the integer it stores).
    erwartete_groesse: Any = expected_tree_size
    if expected_tree_size is not None and type(expected_tree_size) not in (bool, float):
        groesse = _ganzzahl_von(expected_tree_size)
        erwartete_groesse = groesse if groesse is not None else _NIE_GLEICH
    if witness_vkeys is not None and not issubclass(type(witness_vkeys), (str, bytes, bytearray)) \
            and hasattr(type(witness_vkeys), "__iter__"):
        witness_vkeys = [_zeichen_von(w) if _zeichen_von(w) is not None else w for w in _folge_von(witness_vkeys)]

    perrs = validate_public_transparency_policy(policy)
    if perrs:
        raise PublicTransparencyError("invalid public-transparency policy: " + "; ".join(perrs))

    statuses: dict[str, str] = {n: "NOT_EVALUATED" for n in _STATUS_NAMES}
    errors: list[str] = []

    # Parse the checkpoint once (origin/tree_size/root need at least a parseable note). A malformed note is a
    # hard structural failure across every check that reads it.
    parsed_ok = True
    origin = tree_size = root = None
    try:
        # verify_checkpoint parses AND checks the signature; when no log_vkey is available we still want the
        # parsed origin/size/root, so parse defensively via a trivial re-parse of the note text.
        # DIESELBE kanonische Rahmung wie verify_checkpoint (L1-600-NOTE-FRAMING-01). Sonst berichtet
        # diese Flaeche Ursprung/Groesse/Wurzel aus dem ERSTEN Tripel einer Note, deren Signatur ueber
        # einen ANDEREN Text laeuft — zwei Rahmungen an einer Note sind zwei Wahrheiten, und die
        # Statusfelder ROOT_BYTES_AUTHENTICITY / TREE_CONTEXT_AUTHENTICITY haengen genau daran.
        # AND THE SAME RULES FOR THE BODY (deep gate D for 7.0.0, C700R2-L2-04): the size was read with
        # int(), which takes "+7", " 7", "07" and the Arabic-Indic digit seven, so a note the checkpoint verifier
        # refuses as malformed got CONSISTENCY and TREE_CONTEXT_AUTHENTICITY PASS here. The body is read by the
        # checkpoint module's own validated framing, and the size by its one rule.
        note_text = cp._note_body_and_sigs(signed_note)[0]
        lines = note_text.split("\n")
        origin = lines[0]
        tree_size = cp._baumgroesse_der_note(lines[1])
        root = lines[2]  # base64 root as-is
    except (ProofBundleError, ValueError, IndexError):
        parsed_ok = False
        errors.append("checkpoint note is malformed (cannot parse origin/tree_size/root)")

    require_sig = bool(policy.get("requireSignedCheckpoint"))
    trusted_origins = policy.get("trustedLogOrigins")
    trusted_keys = policy.get("trustedLogKeys")

    # CHECKPOINT_SIGNATURE
    if require_sig:
        if not parsed_ok:
            statuses["CHECKPOINT_SIGNATURE"] = "FAIL"
        elif not log_vkey:
            statuses["CHECKPOINT_SIGNATURE"] = "FAIL"
            errors.append("requireSignedCheckpoint but no log vkey supplied (fail-closed)")
        # 6.2.1 key identity Fund 3 (Z309): a PRESENT allowlist is an allowlist, also when it is empty. An
        # empty `trustedLogKeys` was read like an absent one, so any log key that matched the signature passed.
        # A present empty list allows no key.
        elif isinstance(trusted_keys, list) and log_vkey not in trusted_keys:
            statuses["CHECKPOINT_SIGNATURE"] = "FAIL"
            errors.append("supplied log vkey is not on the policy's trustedLogKeys allowlist")
        else:
            try:
                res = cp.verify_checkpoint(signed_note, log_vkey)
                statuses["CHECKPOINT_SIGNATURE"] = "PASS" if res.get("ok") else "FAIL"
                if not res.get("ok"):
                    errors.append("checkpoint signature did not verify against the supplied log vkey")
            except ProofBundleError:
                statuses["CHECKPOINT_SIGNATURE"] = "FAIL"
                errors.append("checkpoint signature check raised (malformed note/vkey)")

    # LOG_ORIGIN
    # 6.2.1 Fund 3, sibling: a present empty `trustedLogOrigins` allows no origin (it was not evaluated, and
    # the aggregate passed for any origin).
    if isinstance(trusted_origins, list):
        if parsed_ok and origin in trusted_origins:
            statuses["LOG_ORIGIN"] = "PASS"
        else:
            statuses["LOG_ORIGIN"] = "FAIL"
            errors.append(f"checkpoint origin {origin!r} is not on the trustedLogOrigins allowlist")

    # ROOT_BYTES_AUTHENTICITY — only when the relying party supplied a reference root (else NOT_EVALUATED,
    # honestly: consistency under the STATED root is not authenticity of the root itself).
    if wurzel_gepinnt:
        statuses["ROOT_BYTES_AUTHENTICITY"] = ("PASS" if (parsed_ok and expected_root_b64 is not None
                                                          and root == expected_root_b64) else "FAIL")
        if statuses["ROOT_BYTES_AUTHENTICITY"] == "FAIL":
            errors.append("checkpoint root does not equal the relying party's expected root")

    # TREE_CONTEXT_AUTHENTICITY
    if expected_tree_size is not None:
        statuses["TREE_CONTEXT_AUTHENTICITY"] = "PASS" if (parsed_ok and tree_size == erwartete_groesse) else "FAIL"
        if statuses["TREE_CONTEXT_AUTHENTICITY"] == "FAIL":
            errors.append("checkpoint tree size does not equal the relying party's expected tree size")

    # CONSISTENCY — PASS only for a proof verified on this call (issue 557); required and not verified → FAIL
    # (fail-closed, the rule of the module docstring for a required check without its material). Until 6.6.1 a
    # bare consistency_confirmed=True, or a typed consistency_result with confirmed=True bound to the new
    # checkpoint, was PASS, and no proof was checked here. Both are still read where they say no.
    if bool(policy.get("requireConsistencyProof")):
        befund: list[str] = []
        if consistency_result is not None and not hasattr(consistency_result, "validate"):
            # adversarial re-audit r5: consistency_result kwarg muss ein ConsistencyVerificationResult sein; ein
            # Nicht-Objekt (int/str/list/dict) crasht sonst .validate() — fail-closed statt roh.
            befund.append("consistency result is not a valid ConsistencyVerificationResult (fail-closed)")
        elif consistency_result is not None:
            cerrs = consistency_result.validate()
            if cerrs:
                befund.extend(f"consistency result invalid: {e}" for e in cerrs)
            elif not (parsed_ok and consistency_result.new_origin == origin
                      and consistency_result.new_tree_size == tree_size
                      and consistency_result.new_root_b64 == root):
                befund.append(
                    "consistency result does not bind to this checkpoint (new_origin/new_tree_size/"
                    "new_root_b64 do not match the checkpoint being evaluated) — wrong checkpoint pair, "
                    "fail-closed")
            elif consistency_result.confirmed is not True:
                befund.append("consistency result is bound to this checkpoint but confirmed is not True")
            elif type(consistency_proof) is ConsistencyProof and not _dieselbe_alte_seite(consistency_result,
                                                                                         consistency_proof):
                befund.append("consistency result names another older state than the consistency proof "
                              "(old_origin/old_tree_size/old_root_b64), fail-closed")
        elif strict_consistency and consistency_confirmed is not None:
            befund.append(
                "requireConsistencyProof with strict_consistency=True refuses a bare consistency_confirmed "
                "boolean — it is an unbound plaintext claim (fail-closed)")
        if consistency_confirmed is False:
            befund.append("consistency_confirmed is False: the relying party's own check did not confirm "
                          "consistency")
        elif consistency_confirmed is not None and consistency_confirmed is not True:
            # Deep gate of 7.0.0, C700-L2-05: a statement of another form (0, "False", "no", 0.0) was dropped without
            # a word beside a verified proof, where False is a FAIL; the policy flag of this surface refuses every
            # value that is no boolean, and so does this statement now.
            befund.append(f"consistency_confirmed must be True, False or None, got a value of type "
                          f"{type(consistency_confirmed).__name__} (fail-closed)")
        if consistency_proof is None:
            befund.append(
                "requireConsistencyProof but no consistency_proof supplied: a consistency_confirmed boolean or a "
                "typed consistency_result alone is a statement, not a verified proof (issue 557, fail-closed)")
        elif not parsed_ok:
            befund.append("consistency proof cannot be checked: the checkpoint note is malformed")
        else:
            bewiesen, beweis_fehler = _konsistenz_bewiesen(consistency_proof, origin, tree_size, root)
            befund.extend(beweis_fehler)
            if not bewiesen and not beweis_fehler:
                befund.append("consistency proof did not verify (fail-closed)")
        statuses["CONSISTENCY"] = "FAIL" if befund else "PASS"
        errors.extend(befund)

    # WITNESS_QUORUM
    if isinstance(policy.get("witnessQuorum"), dict):
        th = policy["witnessQuorum"].get("threshold")
        if not (isinstance(th, int) and not isinstance(th, bool) and th >= 1):
            statuses["WITNESS_QUORUM"] = "FAIL"
        elif not witness_vkeys:
            statuses["WITNESS_QUORUM"] = "FAIL"
            errors.append("witnessQuorum required but no witness vkeys supplied (fail-closed)")
        elif log_vkey is not None and cp._log_key_material_of(log_vkey) is None:
            # DEEP-GATE re-gate F-9: THREE states, not two. A log_vkey was supplied but is unusable
            # (malformed / surrogate name) — that is "not measurable", NOT "no log context". Treating it
            # as no-context (log_key_material=None) silently switches the key-material exclusion off and
            # lets the log vote in its own quorum under an alias with errors=[]. A relying party that
            # SUPPLIED log context and had it silently dropped is exactly the hidden fail-open; fail-closed.
            statuses["WITNESS_QUORUM"] = "FAIL"
            errors.append("witnessQuorum: a log_vkey was supplied but is unusable (malformed) — the "
                          "self-witness key-material exclusion cannot be applied, fail-closed")
        else:
            try:
                # DEEP-GATE F-2: when a log_vkey is known, pass its key material so the audited log's own
                # signing key never counts toward the quorum, whatever name a cosignature line claims
                # (origin-quorum rule). log_vkey may be absent here (optional param) — then the name test
                # still applies, and this surface is EXPERIMENTAL/unwired anyway.
                log_km = cp._log_key_material_of(log_vkey) if log_vkey else None
                ok, _ = cp.witness_quorum(signed_note, witness_vkeys, th, log_key_material=log_km)
                statuses["WITNESS_QUORUM"] = "PASS" if ok else "FAIL"
                if not ok:
                    # Bounded (7.0.0): a threshold within the integer budget can still have more digits than a
                    # lowered int-to-str limit lets CPython write; `{th}` raised ValueError for 10**700 there.
                    from .budget import render_safe  # noqa: PLC0415 - local import as at the policy check above
                    errors.append(f"witness quorum not met (need {render_safe(th)} distinct witnesses)")
            except ProofBundleError:
                statuses["WITNESS_QUORUM"] = "FAIL"
                errors.append("witness quorum check raised (malformed witness vkey)")

    # Aggregate: PASS requires (a) at least one status evaluated, (b) no status FAIL, AND (c) the checkpoint's
    # authenticity is CRYPTOGRAPHICALLY anchored — at least one of CHECKPOINT_SIGNATURE / WITNESS_QUORUM == PASS
    # (release-review #5, fail-closed). Without a signature or witness quorum the origin/root/tree-size are just
    # PLAINTEXT claims parsed from an unsigned note an attacker could author, so a green LOG_ORIGIN/ROOT_BYTES/
    # TREE_CONTEXT on such a note must NOT aggregate to PASS. Enforced even though the module is EXPERIMENTAL/
    # unwired, so the aggregate name can never mislead once it is wired.
    any_fail = any(v == "FAIL" for v in statuses.values())
    any_eval = any(v != "NOT_EVALUATED" for v in statuses.values())
    crypto_anchored = statuses.get("CHECKPOINT_SIGNATURE") == "PASS" or statuses.get("WITNESS_QUORUM") == "PASS"
    public_transparency = "PASS" if (any_eval and not any_fail and crypto_anchored) else "FAIL"
    if not any_eval:
        errors.append("no public-transparency check was requested by the policy (nothing evaluated)")
    elif not any_fail and not crypto_anchored:
        errors.append(
            "public-transparency is not cryptographically anchored: neither CHECKPOINT_SIGNATURE nor "
            "WITNESS_QUORUM verified — origin/root/tree-size are plaintext claims from an unsigned note, so the "
            "aggregate cannot PASS (fail-closed)")

    return {
        "PUBLIC_TRANSPARENCY": public_transparency,
        "statuses": statuses,
        "origin": origin, "tree_size": tree_size,
        "errors": errors,
    }
