"""Trust policy (v0.1) — a relying party's machine-readable, fail-closed trust decision, applied
OVER a completed crypto verification (WP-B3).

`verify` on its own makes NO trust decision: it proves authenticity + integrity of the bytes. A trust
policy is where the relying party states, explicitly and offline, *which* signer, schema, algorithm,
audience, freshness and assurance it will accept. Without a policy `verify` says `POLICY:
NOT_EVALUATED`; with one, the policy result is a separate `policy_ok` and exit code 3 on failure —
never conflated with a crypto failure (exit 1).

Design invariants:
  - **snake_case**, versioned (`schema: proofbundle/trust-policy/v0.1`), consistent with the bundle.
  - **fail-closed**: unknown fields are a parse error (additionalProperties: false); an enabled
    requirement that this verify path cannot evaluate (status, which needs a snapshot input v0.1 does
    not carry) fails closed with a clear reason rather than silently passing.
  - **offline**: no network; trust comes only from the policy file.
  - crypto FIRST, policy over the crypto result — a policy is never evaluated on unverified bytes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from datetime import datetime, timezone
from typing import Union, cast

from ._strict_json import enforce_structural_budget, loads_strict
from .budget import (DEFAULT_BUDGET, int_magnitude_ok, render_key_list, render_keys_safe, render_safe,
                     render_text)
from .canonical import (KEIN_ZEITPUNKT, _ein_stand, _plain_for_jcs, _pruefkopie, _zeichen_von,
                        _zeitpunkt_von)
from .errors import BundleFormatError, ProofBundleError
from .evalclaim import ASSURANCE_LEVELS, check_freshness, decode_eval_claim
from .kbjwt import split_key_binding, verify_key_binding
from .signature import (TRUST_ANCHOR_REFUSAL, _certificate_key_refusal, _panic_is_an_error,
                        _require_readable_certificate, ed25519_trust_anchor_weakness)
from ._wire_b64 import decode_b64, decode_b64_c2sp
from .merkle import _inclusion_context_digest

__all__ = ["POLICY_SCHEMA", "POLICY_PURPOSES", "PolicyError", "load_policy", "evaluate_policy",
           "explain_policy", "lint_policy", "policy_warnings", "policy_expired",
           "policy_not_yet_valid"]

POLICY_SCHEMA = "proofbundle/trust-policy/v0.1"
POLICY_SCHEMA_V0_2 = "proofbundle/trust-policy/v0.2"
# v0.2 adds ONE additive section (decision_receipt) for the decision-receipt/v0.1 predicate. A v0.1 policy is
# valid unchanged under the v0.2 parser (only additive; fail-closed preserved). The decision_receipt section is
# accepted ONLY when schema == v0.2 (a decision_receipt under a v0.1 schema is a fail-closed error).
_SUPPORTED_SCHEMAS = (POLICY_SCHEMA, POLICY_SCHEMA_V0_2)


def _as_dict(v):
    """adversarial re-audit r5 class-fix: ein Config-Sub-Feld als dict, sonst {} — schliesst das systemische
    ``_as_dict(x.get(k))``-Loch, das nur FALSY ersetzte und einen truthy Nicht-Container durchliess."""
    return v if isinstance(v, dict) else {}


def _as_list(v):
    """Ein Config-Sub-Feld als Liste/Tupel, sonst [] (dito fuer ``or []``)."""
    return v if isinstance(v, (list, tuple)) else []


def _nennen(value) -> str:
    """A caller's value in a policy message: a ``str`` as its ``repr``, as the messages always named it (the Rust
    policy reader words it the same way), and any other value bounded by :func:`budget.render_safe`, because
    ``repr`` of an int beyond CPython's 4300-digit limit raises a raw ``ValueError`` where the message was meant
    to explain a refusal."""
    return repr(value) if type(value) is str else render_safe(value)


class PolicyError(ProofBundleError):
    """The trust policy JSON is missing fields, malformed, or carries unknown fields (fail-closed)."""


def _validate_pinned_ed25519_pubkey(b64: str, ctx: str) -> None:
    """Fail-closed check for a PINNED trusted Ed25519 public key. Must decode to 32 bytes, be a CANONICAL
    encoding (y < p), NOT be a low-order point, NOT be a point of mixed order and decode to a point of the
    curve at all (since 7.0.1: 32 bytes that decode to no point were loaded and then verified nothing). The library behind the
    verifier accepts small-order, mixed-order and non-canonical keys (SPEC §4a, "Taming the Many EdDSAs");
    pinning a small-order one as a trusted identity would let a signature made with no private key verify for
    many (for the identity encodings, ALL) messages — forgery of a trusted identity without a secret. A
    non-canonical one is refused because a trusted key has exactly one encoding (only y = p and y = p + 1
    also spell points of small order). A mixed-order one (a point of order L plus a torsion component) gives
    no forgery, but its owner can sign under eight variants of the one key and so fill several seats of a
    quorum (``ed25519_trust_anchor_weakness``); it is refused HERE since the choice of 2026-12-18 (SPEC §4b),
    and ``signature.verify_ed25519`` refuses it at the signature check as well (SPEC §4a: a key must have
    order L), so a key that got in some other way verifies nothing. Rejects the whole low-order class by the
    y-value (sign-independent) plus the non-canonical (y >= p) class, so no encoding variant slips past.
    Raises PolicyError.

    The rule itself is :func:`proofbundle.signature.ed25519_trust_anchor_weakness`, shared with every
    other place that takes a trusted key; this function only turns its answer into a PolicyError."""
    try:
        raw = decode_b64(b64)
    except Exception as exc:  # noqa: BLE001
        raise PolicyError(f"{ctx} public_key_b64 is not valid base64") from exc
    if len(raw) != 32:
        raise PolicyError(f"{ctx} public_key_b64 must decode to 32 bytes, got {len(raw)}")
    weakness = ed25519_trust_anchor_weakness(raw)
    if weakness == "non-canonical":
        raise PolicyError(
            f"{ctx} public_key_b64 is a non-canonical Ed25519 encoding (y >= p) — rejected: "
            f"{TRUST_ANCHOR_REFUSAL[weakness]}")
    if weakness == "mixed-order":
        raise PolicyError(
            f"{ctx} public_key_b64 is a mixed-order Ed25519 point — rejected: "
            f"{TRUST_ANCHOR_REFUSAL[weakness]}, so it cannot be a trusted identity")
    if weakness == "non-point":
        raise PolicyError(
            f"{ctx} public_key_b64 is no point of the Ed25519 curve — rejected: "
            f"{TRUST_ANCHOR_REFUSAL[weakness]}, so it cannot be a trusted identity")
    if weakness is not None:
        raise PolicyError(
            f"{ctx} public_key_b64 is a low-order Ed25519 point — rejected: "
            f"{TRUST_ANCHOR_REFUSAL[weakness]}, so it cannot be a trusted identity")


def _pinned_certificate_refusal(b64: str) -> "str | None":
    """Why a pinned certificate can never grant trust, or None. One that cannot be read is refused here with that
    reason, as the command refuses ``--trusted-tsa-root``: until 7.0.1 the loader took it without a word, and the
    anchor it was pinned for failed later. Only the reading stands in the ``try``: the rule for the key answers for every
    certificate, one whose key cannot be read included."""
    from cryptography import x509  # noqa: PLC0415
    try:
        raw = decode_b64(b64)
        with _panic_is_an_error():
            cert = x509.load_der_x509_certificate(raw)
    except Exception as exc:  # noqa: BLE001 - whatever the decoder or the certificate reader raises
        return f"it is no base64 DER X.509 certificate ({type(exc).__name__})"
    try:
        _require_readable_certificate(cert)
    except ValueError as exc:
        return str(exc)
    return _certificate_key_refusal(cert)


def _pinned_key_refusal(b64: str, ctx: str = "pinned key") -> "str | None":
    """Why a pinned key must never grant trust, in the words ``load_policy`` uses, or None when it may.
    Non-raising, for the EVALUATION layer. One source for the reason: the evaluation layer used to write
    its own sentence here (gate run 2, iteration 3, R2I3B-02), and now it says what the loader says,
    which reads ``signature.TRUST_ANCHOR_REFUSAL``."""
    try:
        _validate_pinned_ed25519_pubkey(b64, ctx)
        return None
    except PolicyError as exc:
        return str(exc)


def _pinned_key_forgeable(b64: str) -> bool:
    """True iff the pinned key is a low-order / non-canonical / malformed encoding that must never grant
    trust. Non-raising defense-in-depth for the EVALUATION layer (fix-review Finding 2): load_policy
    already rejects such keys, but evaluate_policy / evaluate_decision_policy are public and a caller
    could hand them a policy dict that never went through load_policy — a matched pinned key that fails
    the trust-anchor rule must not yield signer_trusted=True there either. (The name predates the
    measurement that most non-canonical spellings admit no forgery; the rule refuses them all.)"""
    return _pinned_key_refusal(b64) is not None


_TOP_KEYS = {"schema", "policy_id", "allowed_schema_versions", "allowed_issuers", "signature",
             "merkle", "sd_jwt", "status", "assurance", "decision_receipt", "anchors", "relations",
             "deploymentReady", "requiresIdentityOverlay",   # AP-2 §6.2 template metadata
             "valid_until",                                  # AP-2 §6.4 lifecycle expiry
             "valid_from",                                   # A-P0-2 §6 lifecycle not-before
             "policyPurpose",                                # A-P0-4 §8 purpose binding
             "generatedFromTemplate"}                        # A-P0-5 §9.2 template provenance

# A-P0-4 §8.1: a policy is bound to exactly ONE verifier path. The eval verify path accepts only
# "eval", the decision path only "decision"; "outcome" / "trust-pack" / "public-transparency" are
# reserved for the 3.2.0 verifiers (a policy declaring them is refused by BOTH current paths).
POLICY_PURPOSES = ("eval", "decision", "outcome", "trust-pack", "public-transparency")


def _parse_iso_utc(s):
    """Parse an ISO-8601 string to an aware UTC datetime, or None if unparseable. A naive value is
    assumed UTC. A trailing ``Z`` is normalised to ``+00:00`` first so this works on Python 3.10
    (whose ``datetime.fromisoformat`` does not accept ``Z``) as well as 3.11+."""
    if not isinstance(s, str):
        return None
    norm = s[:-1] + "+00:00" if s.endswith("Z") else s
    # RT-06 (deep gate 2026-09-05, L3-600-07): ``fromisoformat`` is only half of the parse. A value that
    # PARSES but whose UTC instant lies before year 1 (``0001-01-01T00:00:00+23:00``) raises OverflowError
    # from ``astimezone`` — a raw traceback out of ``policy lint``, ``verify --policy``,
    # ``--verification-time`` and every decision/outcome/relation ``--policy`` path, all of which promise
    # a typed PolicyError / exit 2. The whole stdlib failure family of the two calls is one "unparseable".
    try:
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
_ANCHORS_KEYS = {"require_anchor", "require_anchor_target", "allow_pending",
                 "trusted_tsa_roots", "bitcoin_block_headers", "trusted_tsa_policy_oids"}
_ANCHOR_TARGETS = ("receipt", "preRegistration", "statement")
# OQ-19: a height of the relying party's Bitcoin header map is ASCII digits and a root 64 hex digits, as
# `--bitcoin-header` takes them; `str.isdigit()` also held for the digits of other scripts that the Unicode database
# of the interpreter knows ("٣", "８", "²") and a root was only measured, so a policy carried what the command
# line refuses. An explicit class, because `\d` reads every decimal digit (category Nd) and `isdigit` every digit
# (Numeric_Type Digit or Decimal, "²" among them, which `\d` does not read) that the Unicode database of the
# interpreter knows, two sets that grow with the Python version (twelfth delta reading of deep gate E for 7.0.0,
# finding C700ED12-L3-05; thirteenth, finding L6E13-02: this sentence named the two as one set).
_BITCOIN_HEIGHT = re.compile(r"[0-9]+")
_BITCOIN_ROOT = re.compile(r"[0-9a-fA-F]{64}")
# relation/v0.1 (EXPERIMENTAL, 3.3.0 → 3.5.0): the lineage policy section. relation_signer (WP-A,
# WHO may replace) and require_relation_target (WP-A2, WHICH parent) are LIVE since 3.4.0 —
# reject_retracted (3.5.0, relation-statement standalone) turns a verified retracts statement over the
# target into an exit-3 block, mirroring reject_superseded for the retracts relation. An unknown key
# here stays fail-closed, so a future field cannot silently no-op.
_RELATIONS_KEYS = {"require_relation_resolution", "reject_superseded", "reject_retracted",
                   "relation_signer", "require_relation_target"}
_RELATION_NAMES = ("supersedes", "revises", "corrects", "retracts", "renews", "derivedFrom", "amends")
_RELATION_SIGNER_MODES = ("same-key", "pinned")
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
_DECISION_KEYS = {"trusted_decision_makers", "allowed_decision_types", "allowed_verdicts",
                  "required_evidence_relations", "accepted_predicate_types", "require_policy_digest",
                  "require_external_anchor", "allow_pending", "require_audience", "require_nonce",
                  "require_not_checked", "require_decision_change_conditions", "require_trace_context",
                  "allow_raw_inputs"}
# The decision_receipt boolean knobs (§7.5 / addendum §2.2). allow_raw_inputs defaults FALSE (fail-closed:
# a receipt with privacy.rawInputsIncluded=true is rejected unless the relying party opts in).
_DECISION_BOOL_KEYS = ("require_policy_digest", "require_external_anchor", "allow_pending", "require_audience",
                       "require_nonce", "require_not_checked", "require_decision_change_conditions",
                       "require_trace_context", "allow_raw_inputs")
_DECISION_MAKER_KEYS = {"id", "public_key_b64", "kid"}
_DECISION_TYPES = {"preActionAuthorization", "postHocReview", "humanEscalation", "policySimulation"}
_VERDICTS = {"ALLOW", "DENY", "REFUSE", "ESCALATE", "DEFER", "OBSERVE"}
_ISSUER_KEYS = {"issuer", "public_key_b64", "kid"}
_SIG_KEYS = {"allowed_algs", "require_expected_signer"}
_MERKLE_KEYS = {"required_hash_alg", "require_authenticated_root", "trusted_roots",
                "trusted_checkpoints"}
# A-P0-1 §5.2: a trusted checkpoint pins the SIGNED (origin, treeSize, root) triple ATOMICALLY —
# never root bytes alone. `checkpointSigner` is a §7c C2SP vkey; `signature` is the base64
# (keyID ‖ Ed25519 signature) blob of the checkpoint's signature line; `validUntil` is enforced.
_CHECKPOINT_KEYS = {"origin", "root", "treeSize", "hashAlg", "checkpointSigner",
                    "issuedAt", "validUntil", "signature"}
_CHECKPOINT_REQUIRED = ("origin", "root", "treeSize", "hashAlg", "checkpointSigner", "signature")
_SDJWT_KEYS = {"require_key_binding_when_cnf_present", "expected_aud", "require_nonce",
               "max_iat_age_seconds", "expected_vct", "issuer_key_pin"}
#: sd_jwt policy keys that trust a value read from the issuer-signed SD-JWT or from a KB-JWT bound to its cnf
#: (Nachtrag 36, Z309 / PR 311 P1). Every one of these MUST go through ``_sd_jwt_issuer_trusted``: the KB-JWT
#: hangs on the SD-JWT's cnf, and the SD-JWT's verifying key is supplied outside the bundle's signed payload,
#: so a value here means nothing until the issuer is pinned or the SD-JWT binds to the signed payload.
_SDJWT_KEYS_NEED_ISSUER_TRUST = frozenset({
    "require_key_binding_when_cnf_present", "require_nonce", "expected_aud", "expected_vct"})
#: sd_jwt policy keys that do NOT trust an SD-JWT/KB-JWT value: ``issuer_key_pin`` IS the trust anchor the
#: relying party sets independently of the bundle, and ``max_iat_age_seconds`` bounds the issuer-bound eval
#: claim's OWN timestamp through ``decode_eval_claim`` (a separate trust path), never a KB-JWT value.
_SDJWT_KEYS_NO_ISSUER_TRUST = frozenset({"issuer_key_pin", "max_iat_age_seconds"})
#: The algorithm prefixes a trust policy's ``sd_jwt.issuer_key_pin`` may carry (Nachtrag 32, the Critical).
#: The pin is algorithm-bound: ``"<alg>:<standard-base64 of the raw issuer public key>"``, matched byte-exact
#: against the fingerprint of the key that actually verified the SD-JWT issuer signature.
_ISSUER_KEY_PIN_PREFIXES = ("ed25519:", "es256:")
_STATUS_KEYS = {"reject_self_issued", "allowed_status_authorities"}
_ASSURANCE_KEYS = {"minimum_level", "reject_self_attested_without_prereg"}


def _reject_unknown(obj: dict, allowed: set, where: str) -> None:
    extra = set(obj) - allowed
    if extra:
        raise PolicyError(f"unknown field(s) in {where}: {render_keys_safe(extra)} (trust policy is fail-closed)")


def _require_dict(value, where: str) -> dict:
    if not isinstance(value, dict):
        raise PolicyError(f"{where} must be a JSON object")
    return value


def _huelle_relations(rel) -> None:
    """Die Huelle der ``relations``-Sektion — eigene Funktion, weil
    :func:`proofbundle.relation.evaluate_relations_policy` NUR diese Sektion bekommt und sie mit
    derselben Regel pruefen muss wie ``load_policy``. A section that is no dict is no error here:
    ``load_policy`` reports its type where it reads it, and ``evaluate_relations_policy`` refuses it before
    this call (deep gate at 7409b123: read as empty, every rule of the section was dropped)."""
    if not isinstance(rel, dict):
        return
    _reject_unknown(rel, _RELATIONS_KEYS, "relations")
    rs = rel.get("relation_signer")
    if isinstance(rs, dict):
        for relname, rule in rs.items():
            if isinstance(rule, dict):
                _reject_unknown(rule, {"mode", "keys"}, f"relations.relation_signer[{relname}]")


def _huelle_pruefen(policy: dict) -> None:
    """Die HUELLE einer Policy auf JEDER Ebene: kein unbekannter Schluessel, nirgends.

    LAUF 14, LINSE L4, F1 (11.09.2026, P1 am ausgelieferten Wheel). ``load_policy`` warb mit
    "a typo that silently weakens a policy is impossible" — und hielt das nur fuer den EINEN
    Aufrufer, der ``load_policy`` ruft. Die drei Auswerter, die jede verify_*-Flaeche tatsaechlich
    ruft (``evaluate_policy``, ``evaluate_decision_policy``,
    ``relation.evaluate_relations_policy``), lasen ihre Schalter per ``.get(name)`` und pruefen die
    Huelle selbst nie. Gemessen: ``{"signature": {"require_expected_signerr": true}}`` (ein r zu
    viel) ergab ``policy_ok: True, checks: []`` fuer ein Bundle, dessen Signierer der Text
    "any-attacker-key-at-all" ist; korrekt geschrieben ergab dieselbe Policy ``policy_ok: False``.
    Die CLI war nie betroffen (sie ruft an allen sieben Stellen ``load_policy`` zuerst), die
    Bibliothek schon — und ``evaluate_policy``/``evaluate_decision_policy`` stehen in ``__all__``.

    DIE KLASSE: ein ``require_*``/``reject_*``-Schalter, dessen ABWESENHEIT der laxe Pfad ist,
    verliert bei einem Tippfehler lautlos genau die Bindung, die er herstellen sollte. Lauf 13
    schloss dieselbe Klasse im Rust-Zweitverifizierer (``policy_huelle_pruefen``, main.rs).

    EINE REGEL, ZWEI AUFRUFER-ARTEN: ``load_policy`` ruft diese Funktion statt seiner frueheren
    elf einzelnen ``_reject_unknown``-Aufrufe, die Auswerter rufen sie am Eintritt. Eine zweite
    Schluesselliste im Auswerter waere die naechste Drift. Nur die HUELLE wird hier geprueft
    (unbekannte Felder); Pflichtfelder und Typen bleiben Sache von ``load_policy`` — die Auswerter
    nehmen seit jeher auch Teil-Policies ohne ``schema``/``policy_id`` an, und das aendert dieser
    Fix nicht. Nicht-dict-Sektionen werden uebersprungen: ihren Typ meldet ``load_policy``, die
    Auswerter behandeln sie als leer (``_as_dict``). Wirft :class:`PolicyError`."""
    _reject_unknown(policy, _TOP_KEYS, "trust policy")
    for issuer in _as_list(policy.get("allowed_issuers")):
        if isinstance(issuer, dict):
            _reject_unknown(issuer, _ISSUER_KEYS, "allowed_issuers[]")
    for name, keys in (("signature", _SIG_KEYS), ("merkle", _MERKLE_KEYS), ("sd_jwt", _SDJWT_KEYS),
                       ("status", _STATUS_KEYS), ("assurance", _ASSURANCE_KEYS),
                       ("anchors", _ANCHORS_KEYS), ("decision_receipt", _DECISION_KEYS)):
        sect = policy.get(name)
        if isinstance(sect, dict):
            _reject_unknown(sect, keys, name)
    mk = policy.get("merkle")
    if isinstance(mk, dict):
        for i, entry in enumerate(_as_list(mk.get("trusted_checkpoints"))):
            if isinstance(entry, dict):
                _reject_unknown(entry, _CHECKPOINT_KEYS, f"merkle.trusted_checkpoints[{i}]")
    dr = policy.get("decision_receipt")
    if isinstance(dr, dict):
        for dm in _as_list(dr.get("trusted_decision_makers")):
            if isinstance(dm, dict):
                _reject_unknown(dm, _DECISION_MAKER_KEYS, "trusted_decision_makers[]")
    _huelle_relations(policy.get("relations"))


def _require_bool(obj: dict, key: str, where: str) -> None:
    """A present flag MUST be a real JSON boolean — a string like "false" is truthy and would
    silently flip a fail-closed toggle (the schema declares these boolean). ``type()``, not
    ``isinstance()``: ``isinstance`` also believes an object's own ``__class__``, and an object whose
    ``__class__`` says ``bool`` passed this check and later decided the flag with its own ``__bool__``.
    ``bool`` cannot be subclassed, so for every honest value the two tests agree."""
    if key in obj and type(obj[key]) is not bool:
        raise PolicyError(f"{where}.{key} must be a boolean (true/false)")


#: Every boolean field of a trust policy, by section (``None`` is the top level), in the words
#: ``load_policy`` names them. The evaluators check these with the loader's own ``_require_bool`` at
#: entry (:func:`_check_bool_fields`), so a policy dict handed straight to ``evaluate_policy`` or
#: ``evaluate_decision_policy`` is judged by the rule ``load_policy`` applies. A contract test holds this
#: table equal to the set of fields ``load_policy`` refuses as "must be a boolean".
_BOOL_FIELDS: tuple = (
    (None, ("deploymentReady", "requiresIdentityOverlay")),
    ("signature", ("require_expected_signer",)),
    ("merkle", ("require_authenticated_root",)),
    ("sd_jwt", ("require_key_binding_when_cnf_present", "require_nonce")),
    ("status", ("reject_self_issued",)),
    ("assurance", ("reject_self_attested_without_prereg",)),
    ("anchors", ("allow_pending",)),
    ("relations", ("reject_superseded", "reject_retracted")),
    ("decision_receipt", _DECISION_BOOL_KEYS),
)


def _check_bool_fields(policy: dict) -> None:
    """Refuse a policy whose boolean field is not a bool, with the message ``load_policy`` gives.

    THE DEFECT, measured on the library path (``verify_decision_receipt(policy=<dict>)`` and
    ``evaluate_policy`` without ``load_policy``): the evaluators read these fields by their truth or
    with ``is True``. ``decision_receipt.allow_raw_inputs: "false"`` and ``allow_pending: "false"``
    were read as True and gave ``policy_ok``, ``ok`` and ``safeForAutomation`` all true;
    ``requiresIdentityOverlay: "true"`` was read as False, so a raw template authorised a decision;
    and ``require_*: 0`` switched a requirement off. ``load_policy`` refuses every one of these, and
    :func:`_huelle_pruefen` left types to it, so the two paths disagreed. A section that is not a dict
    is skipped here, as in :func:`_huelle_pruefen`: its type is ``load_policy``'s to report. Raises
    :class:`PolicyError`."""
    for section, keys in _BOOL_FIELDS:
        obj = policy if section is None else policy.get(section)
        if not isinstance(obj, dict):
            continue
        for key in keys:
            _require_bool(obj, key, "trust policy" if section is None else section)


def _bool_field_refusal_as_stored(policy: object) -> "str | None":
    """The message of :func:`_check_bool_fields` for a policy that holds a value that is no JSON value,
    read from what the policy stores, or None.

    The evaluators read a policy once, into its plain copy, and refuse a policy the copy cannot make
    (round 12 of PR 300). PR 291 lands before it and refuses a boolean field that is not a bool with the
    loader's own message, an object whose ``__class__`` says bool included; the copy refused such a
    policy with its own message first. When the copy refuses, the boolean fields are read here from the
    stored items of the policy and of each section (`_membership.stored_str_items`, whose reading runs
    no code of the caller), and the loader's message is the one given."""
    from ._membership import stored_str_items  # noqa: PLC0415 - local, as the module's peers
    top = stored_str_items(policy)
    for section, keys in _BOOL_FIELDS:
        obj = top if section is None else stored_str_items(top.get(section))
        for key in keys:
            if key in obj and type(obj[key]) is not bool:
                return f"{'trust policy' if section is None else section}.{key} must be a boolean (true/false)"
    return None


def _require_str_or_null(obj: dict, key: str, where: str) -> None:
    if key in obj and obj[key] is not None and not isinstance(obj[key], str):
        raise PolicyError(f"{where}.{key} must be a string or null")


def _require_list_of_str(obj: dict, key: str, where: str) -> None:
    """A present list field MUST be a JSON array of strings — a bare string would degrade Python's
    ``in`` from set-membership to SUBSTRING matching in evaluate_policy, a real bypass (verify-lens
    L1/L3/L4, 2026-07-09: allowed_algs="xed25519y" matched "ed25519")."""
    if key in obj:
        val = obj[key]
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise PolicyError(f"{where}.{key} must be a list of strings")


def _validate_root_b64(value, where: str) -> None:
    """A-P0-5 §9.1: a pinned Merkle root MUST be valid standard base64 decoding to exactly 32 bytes
    (SHA-256) — a malformed pin is its OWN loud error at load time, never a silent never-matches.
    (The evaluate layer's skip-on-malformed stays as defense-in-depth for dicts that bypassed
    load_policy; a loaded policy can no longer carry one.)"""
    if not isinstance(value, str):
        raise PolicyError(f"{where} must be a base64 string")
    try:
        raw = decode_b64(value)
    except (ValueError, TypeError) as exc:
        raise PolicyError(f"{where} is not valid standard base64 — a trusted_roots/checkpoint root "
                          "pin must be well-formed (fail-closed, own error, never a silent "
                          "non-match)") from exc
    if len(raw) != 32:
        raise PolicyError(f"{where} must decode to exactly 32 bytes (SHA-256 root), got {len(raw)}")


def _validate_checkpoint_entry(entry, idx: int) -> None:
    """A-P0-1 §5.2 structural validation of one merkle.trusted_checkpoints[] entry (fail-closed).
    Signature VERIFICATION happens in evaluate_policy (it needs `now` for validUntil); here every
    field's shape is pinned so a typo cannot silently weaken the atomic tree-context pin."""
    where = f"merkle.trusted_checkpoints[{idx}]"
    entry = _require_dict(entry, where)
    _reject_unknown(entry, _CHECKPOINT_KEYS, where)
    for req in _CHECKPOINT_REQUIRED:
        if req not in entry:
            raise PolicyError(f"{where} is missing required field {req!r}")
    origin = entry["origin"]
    if not isinstance(origin, str) or not origin or "+" in origin \
            or any(c.isspace() for c in origin):
        raise PolicyError(f"{where}.origin must be a non-empty schemeless id without "
                          "whitespace or '+'")
    _validate_root_b64(entry["root"], f"{where}.root")
    ts = entry["treeSize"]
    if isinstance(ts, bool) or not isinstance(ts, int) or ts < 0:
        raise PolicyError(f"{where}.treeSize must be a non-negative integer")
    if not (isinstance(entry["hashAlg"], str) and entry["hashAlg"]):
        raise PolicyError(f"{where}.hashAlg must be a non-empty string")
    if not (isinstance(entry["checkpointSigner"], str)
            and entry["checkpointSigner"].count("+") >= 2):
        raise PolicyError(f"{where}.checkpointSigner must be a C2SP vkey "
                          "(name+hexKeyID+base64KeyMaterial)")
    try:
        keymat = decode_b64_c2sp(entry["checkpointSigner"].split("+", 2)[2])
    except ValueError:
        keymat = b""   # no key to judge; the vkey is refused where it is used, as before
    if len(keymat) == 33 and keymat[0] == 1:   # the C2SP type byte of an Ed25519 log key
        _validate_pinned_ed25519_pubkey(base64.b64encode(keymat[1:]).decode("ascii"), f"{where}.checkpointSigner")
    sig = entry["signature"]
    if not isinstance(sig, str) or not sig:
        raise PolicyError(f"{where}.signature must be a non-empty base64 string")
    try:
        decode_b64(sig)
    except (ValueError, TypeError) as exc:
        raise PolicyError(f"{where}.signature is not valid base64") from exc
    for tkey in ("issuedAt", "validUntil"):
        if tkey in entry and entry[tkey] is not None:
            if not isinstance(entry[tkey], str) or _parse_iso_utc(entry[tkey]) is None:
                raise PolicyError(f"{where}.{tkey} must be an ISO-8601 timestamp string")


@_ein_stand
def load_policy(source: Union[str, dict]) -> dict:
    """Parse and structurally validate a trust policy, fail-closed. ``source`` is a path or a dict.

    Every section is checked for unknown fields (a typo that silently weakens a policy is impossible),
    the schema version is pinned, and ``policy_id`` is required. No network, no I/O beyond reading the
    file. Raises :class:`PolicyError` on anything malformed."""
    # The type is the object's own and a path its characters (round 12): `isinstance` read a caller's
    # `__class__` for every source that is no str.
    if issubclass(type(source), str):
        source = str.__str__(source)
        try:
            import os  # noqa: PLC0415
            import stat as _stat  # noqa: PLC0415
            # adversarial re-audit round 5: stat-guard BEFORE open() — the round-4 byte cap stopped /dev/zero but a
            # FIFO with no writer blocks open() forever (a DoS hang the cap can never reach). os.stat reads
            # metadata only and never blocks; refuse anything that is not a regular file (mirrors load_bundle).
            _st = os.stat(source)
            if not _stat.S_ISREG(_st.st_mode):
                raise BundleFormatError(
                    "policy path is not a regular file (fail-closed: FIFO/device/socket refused)")
            with open(source, encoding="utf-8") as handle:
                # WP-C1: a duplicated key in a policy is a differential in the TRUST DECISION
                # itself (two parsers could enforce different allowed_issuers) — reject.
                # Bug-hunt adversarial re-audit (3.6.2, P1): bound the read at the input_bytes budget BEFORE
                # loads_strict — its cap only applies AFTER the whole file is in memory, so `policy lint
                # --policy /dev/zero` (a source path is untrusted, reachable from 7 CLI sites) would OOM
                # first. A too-large policy is fail-closed via BundleFormatError (caught below → PolicyError).
                _cap = DEFAULT_BUDGET.input_bytes
                _raw = handle.read(_cap + 1)
                if len(_raw) > _cap:
                    raise BundleFormatError(f"policy file exceeds the {_cap}-byte input_bytes budget (fail-closed)")
                policy = loads_strict(_raw)
        except (OSError, ValueError, ProofBundleError) as exc:
            # adversarial re-audit (3.6.2): catch the BASE ProofBundleError, not just BundleFormatError — a
            # wide-but-small or oversized-string policy trips loads_strict's SIBLING BudgetExceeded
            # (json_nodes / string_len, ProofBundleError-derived but not BundleFormatError), which would
            # otherwise escape load_policy's "raises PolicyError on anything malformed" contract.
            raise PolicyError(f"cannot read trust policy: {exc}") from exc
    else:
        # adversarial re-audit round 5: the str/file path bounds nesting via loads_strict (json_depth), but the
        # symmetric dict overload ran copy.deepcopy on an unbounded structure → a raw RecursionError escaped
        # the "raises PolicyError on anything malformed" contract. Enforce the same structural budget BEFORE
        # the deepcopy so a deeply-nested / node-heavy dict fails closed as PolicyError (over-depth is
        # BundleFormatError, over-width BudgetExceeded — both ProofBundleError, mapped here).
        try:
            enforce_structural_budget(source)
        except ProofBundleError as exc:
            raise PolicyError(f"trust policy structure exceeds the verification budget: {exc}") from exc
        # defensive copy (verify-lens L4): a caller who validates a dict then mutates the SAME object
        # before evaluate_policy must not be able to bypass these checks — evaluate the copy.
        # THE PLAIN COPY, not `copy.deepcopy` (round 12): deepcopy rebuilds a dict subclass as that
        # subclass, so its own `get` kept answering every check after the load. `_plain_for_jcs` reads
        # what the policy stores into exact built-in types and runs no code of the caller; a policy
        # holding a value that is no JSON value is PolicyError, as a malformed file is.
        policy = _plain_for_jcs(source, lambda text: PolicyError(f"trust policy is not a JSON object: {text}"))
    policy = _require_dict(policy, "trust policy")

    if policy.get("schema") not in _SUPPORTED_SCHEMAS:
        raise PolicyError(
            f"unsupported trust policy schema {_nennen(policy.get('schema'))}, expected one of "
            f"{list(_SUPPORTED_SCHEMAS)}")
    _huelle_pruefen(policy)   # EINE Huelle fuer alle Ebenen — dieselbe Regel wie in den Auswertern
    # decision_receipt is a v0.2-only additive section; under v0.1 it is a fail-closed error.
    if "decision_receipt" in policy and policy.get("schema") != POLICY_SCHEMA_V0_2:
        raise PolicyError("decision_receipt section requires schema proofbundle/trust-policy/v0.2")
    if not (isinstance(policy.get("policy_id"), str) and policy["policy_id"]):
        raise PolicyError("trust policy requires a non-empty string policy_id")
    _felder_pruefen(policy, schema_gate=True)   # the same field rule the evaluators apply
    return policy


def _felder_pruefen(policy: dict, *, schema_gate: bool) -> None:
    """Every rule ``load_policy`` applies to a field that is PRESENT, as one function.

    THE DEFECT (deep gate of the 6.2.0 release preparation at 7409b123, a P1 confirmed by three of three
    blind jurors): ``evaluate_decision_policy`` read ``decision_receipt.trusted_decision_makers`` with
    ``_as_list``, so a value of another type became ``[]``, which pins nobody, and ``verify_decision_receipt``
    reported ``ok`` True for a receipt signed by a key the policy does not trust. ``load_policy`` refuses that
    policy. The evaluators applied the hull (:func:`_huelle_pruefen`, round 14) and the boolean fields
    (:func:`_check_bool_fields`, pull request 291) and left "required fields and types" to the loader, so every
    other field of another type was read as empty, and empty is no constraint: the same held for
    ``allowed_issuers``, ``allowed_algs``, ``trusted_roots``, ``trusted_checkpoints``, the relation rules and a
    whole section of another type.

    ONE RULE, TWO KINDS OF CALLER: ``load_policy`` calls this after its own checks of ``schema`` and
    ``policy_id``, and the evaluators (``evaluate_policy``, ``evaluate_decision_policy``, ``lint_policy``) call it
    at entry, so the library path judges a present field by the loader's rule and message. ``schema_gate``
    keeps what only a loaded policy knows: the evaluators take a partial policy without ``schema`` since they
    exist, so the v0.2-only sections are gated on the schema only in ``load_policy``. Raises
    :class:`PolicyError`."""
    # AP-2 §6.2: template metadata. `deploymentReady`/`requiresIdentityOverlay` are optional additive
    # booleans (a hand-written production policy omits them); when present they MUST be real booleans.
    for _meta in ("deploymentReady", "requiresIdentityOverlay"):
        if _meta in policy:
            _require_bool(policy, _meta, "trust policy")
    # A-P0-5 §9.2: contradictory template metadata is refused — "deployment-ready" and "still a raw
    # template needing its identity overlay" cannot both be true.
    if policy.get("deploymentReady") is True and policy.get("requiresIdentityOverlay") is True:
        raise PolicyError("contradictory template metadata: deploymentReady:true together with "
                          "requiresIdentityOverlay:true (a raw template is never deployment-ready)")
    # AP-2 §6.4 / A-P0-2 §6: optional ISO-8601 lifecycle window. A present value MUST parse to a real
    # timestamp (fail-closed); expiry/not-before are then ENFORCED by evaluate_policy /
    # evaluate_decision_policy (POLICY: FAIL, exit 3), and `policy lint` fails an expired policy.
    for _tkey in ("valid_until", "valid_from"):
        if _tkey in policy and policy[_tkey] is not None:
            if not isinstance(policy[_tkey], str) or _parse_iso_utc(policy[_tkey]) is None:
                raise PolicyError(
                    f"{_tkey} must be an ISO-8601 timestamp string (e.g. 2027-01-01T00:00:00Z)")
    _vf, _vu = _parse_iso_utc(policy.get("valid_from")), _parse_iso_utc(policy.get("valid_until"))
    if _vf is not None and _vu is not None and _vf > _vu:
        raise PolicyError("valid_from is after valid_until — an empty validity window can never "
                          "authorise anything (fail-closed)")
    # A-P0-4 §8.1: purpose binding. A present, non-null value MUST be one of the registered purposes;
    # the verifier paths enforce the match (eval path accepts only "eval", decision only "decision").
    # An explicit ``null`` is treated EXACTLY like absent (the transitional legacy default) — matching
    # the schema's nullable enum and the sibling nullable fields valid_until/valid_from/
    # generatedFromTemplate, so a policy that validates against the schema also loads (Lens-4 F1).
    if policy.get("policyPurpose") is not None:
        if policy["policyPurpose"] not in POLICY_PURPOSES:
            raise PolicyError(
                f"policyPurpose must be one of {list(POLICY_PURPOSES)} or null, "
                f"got {_nennen(policy['policyPurpose'])}")
    # A-P0-5 §9.2: template provenance is a string (stamped by `policy instantiate`), display/audit only.
    _require_str_or_null(policy, "generatedFromTemplate", "trust policy")

    # Every declared field's TYPE is enforced (verify-lens L4/L3), not just its presence — the schema
    # declares these types and the hand-rolled parser must match it, or a mistyped field silently
    # weakens the policy (the substring-match bug for a string-not-list allowed_algs).
    _require_list_of_str(policy, "allowed_schema_versions", "trust policy")
    if "allowed_issuers" in policy and not isinstance(policy["allowed_issuers"], list):
        raise PolicyError("allowed_issuers must be a list")
    for issuer in _as_list(policy.get("allowed_issuers", [])):
        issuer = _require_dict(issuer, "allowed_issuers[]")
        if not (isinstance(issuer.get("public_key_b64"), str) and issuer["public_key_b64"]):
            raise PolicyError("each allowed_issuers[] entry needs a non-empty public_key_b64")
        _validate_pinned_ed25519_pubkey(issuer["public_key_b64"], "allowed_issuers[]")
        _require_str_or_null(issuer, "issuer", "allowed_issuers[]")
        _require_str_or_null(issuer, "kid", "allowed_issuers[]")
    if "signature" in policy:
        sig = _require_dict(policy["signature"], "signature")
        _require_list_of_str(sig, "allowed_algs", "signature")
        _require_bool(sig, "require_expected_signer", "signature")
    if "merkle" in policy:
        mk = _require_dict(policy["merkle"], "merkle")
        _require_str_or_null(mk, "required_hash_alg", "merkle")
        _require_bool(mk, "require_authenticated_root", "merkle")   # P0-A §6.2
        _require_list_of_str(mk, "trusted_roots", "merkle")          # base64 roots the RP trusts, out of band
        # A-P0-5 §9.1: every pinned root is hard-validated at load (base64, 32 bytes) — its OWN error.
        for i, tr in enumerate(_as_list(mk.get("trusted_roots"))):
            _validate_root_b64(tr, f"merkle.trusted_roots[{i}]")
        # A-P0-1 §5.2: structured trusted checkpoints (atomic root+treeSize pins).
        if "trusted_checkpoints" in mk:
            if not isinstance(mk["trusted_checkpoints"], list):
                raise PolicyError("merkle.trusted_checkpoints must be a list")
            for i, entry in enumerate(mk["trusted_checkpoints"]):
                _validate_checkpoint_entry(entry, i)
    if "sd_jwt" in policy:
        sdj = _require_dict(policy["sd_jwt"], "sd_jwt")
        _require_bool(sdj, "require_key_binding_when_cnf_present", "sd_jwt")
        _require_str_or_null(sdj, "expected_aud", "sd_jwt")
        _require_bool(sdj, "require_nonce", "sd_jwt")
        mia = sdj.get("max_iat_age_seconds")
        if mia is not None and (isinstance(mia, bool) or not isinstance(mia, int) or mia < 0):
            raise PolicyError("sd_jwt.max_iat_age_seconds must be a non-negative integer or null")
        # Finding 20 / issue #27 (PB-2026-07-15): the RP verifier flag issue #27 asked for — "require a
        # specific vct" — pinned directly in the trust policy (complementing sdjwt_vc.py's standalone
        # vctAllowlist, which is a separate entry point for a bare compact SD-JWT, not a proofbundle
        # bundle). An opaque type-identifier string, matched exactly, never dereferenced (SSRF-safe by
        # construction, same as sdjwt_vc.py — see evaluate_policy for the "verified vs. merely present"
        # gating this field requires).
        _require_str_or_null(sdj, "expected_vct", "sd_jwt")
        # Nachtrag 32 (the Critical): the issuer key the SD-JWT is verified under
        # (sd_jwt_vc.issuer_public_key_b64) lives OUTSIDE the bundle's signed payload, so it is
        # attacker-chosen. expected_vct is trustworthy only when that key is pinned here, independently of
        # the bundle, or when the SD-JWT binds to the signed payload. The pin is algorithm-bound:
        # "<alg>:<standard-base64 of the raw issuer public key>", matched byte-exact at evaluation time.
        _require_str_or_null(sdj, "issuer_key_pin", "sd_jwt")
        _pin = sdj.get("issuer_key_pin")
        if isinstance(_pin, str):
            _pref = next((p for p in _ISSUER_KEY_PIN_PREFIXES if _pin.startswith(p)), None)
            if _pref is None:
                raise PolicyError(
                    "sd_jwt.issuer_key_pin must start with an algorithm prefix, one of "
                    f"{list(_ISSUER_KEY_PIN_PREFIXES)} (algorithm-bound), e.g. 'ed25519:<base64 key>'")
            try:
                if not decode_b64(_pin[len(_pref):]):
                    raise ValueError("empty key")
            except (ValueError, TypeError) as exc:
                raise PolicyError(
                    "sd_jwt.issuer_key_pin must carry a non-empty base64 public key after its algorithm "
                    f"prefix ({exc})") from exc
            if _pin.startswith("ed25519:"):
                _validate_pinned_ed25519_pubkey(_pin[len("ed25519:"):], "sd_jwt.issuer_key_pin")
    if "status" in policy:
        st = _require_dict(policy["status"], "status")
        _require_bool(st, "reject_self_issued", "status")
        _require_list_of_str(st, "allowed_status_authorities", "status")
    if "assurance" in policy:
        asr = _require_dict(policy["assurance"], "assurance")
        lvl = asr.get("minimum_level")
        if lvl is not None and lvl not in ASSURANCE_LEVELS:
            raise PolicyError(f"assurance.minimum_level must be one of {list(ASSURANCE_LEVELS)} or null")
        _require_bool(asr, "reject_self_attested_without_prereg", "assurance")
    if "anchors" in policy:
        # WP-A1: the anchor requirement as a POLICY key (v0.2-gated like decision_receipt) — so a
        # relying party pins "must carry a verifying preRegistration anchor" in the policy file
        # instead of remembering CLI flags.
        if schema_gate and policy.get("schema") != POLICY_SCHEMA_V0_2:
            raise PolicyError("anchors section requires schema proofbundle/trust-policy/v0.2")
        anc = _require_dict(policy["anchors"], "anchors")
        _require_str_or_null(anc, "require_anchor", "anchors")
        rt = anc.get("require_anchor_target")
        if rt is not None and rt not in _ANCHOR_TARGETS:
            raise PolicyError(f"anchors.require_anchor_target must be one of {list(_ANCHOR_TARGETS)} or null")
        _require_bool(anc, "allow_pending", "anchors")
        # WP-A1: relying-party anchor TRUST material carried in the policy file (self-contained, no file
        # paths). trusted_tsa_roots = list of base64 DER cert strings; bitcoin_block_headers = {height(str):
        # merkleRootHex}; trusted_tsa_policy_oids = list of dotted-decimal strings. All optional + fail-closed.
        if "trusted_tsa_roots" in anc:
            roots = anc["trusted_tsa_roots"]
            if not isinstance(roots, list) or not all(isinstance(r, str) and r for r in roots):
                raise PolicyError("anchors.trusted_tsa_roots must be a list of base64 DER certificate strings")
            for i, r in enumerate(roots):
                refusal = _pinned_certificate_refusal(r)
                if refusal is not None:
                    raise PolicyError(f"anchors.trusted_tsa_roots[{i}] is refused as a trusted certificate: {refusal}")
        if "trusted_tsa_policy_oids" in anc:
            oids = anc["trusted_tsa_policy_oids"]
            if not isinstance(oids, list) or not all(isinstance(o, str) and o for o in oids):
                raise PolicyError("anchors.trusted_tsa_policy_oids must be a list of dotted-decimal strings")
        if "bitcoin_block_headers" in anc:
            hdrs = anc["bitcoin_block_headers"]
            if not isinstance(hdrs, dict) or not all(
                    isinstance(k, str) and _BITCOIN_HEIGHT.fullmatch(k) and isinstance(v, str)
                    and _BITCOIN_ROOT.fullmatch(v)
                    for k, v in hdrs.items()):
                raise PolicyError("anchors.bitcoin_block_headers must map a decimal height string to a "
                                  "64-char hex merkle root")
    if "relations" in policy:
        # relation/v0.1 lineage requirements (v0.2-gated like decision_receipt/anchors).
        if schema_gate and policy.get("schema") != POLICY_SCHEMA_V0_2:
            raise PolicyError("relations section requires schema proofbundle/trust-policy/v0.2")
        _relations_felder_pruefen(_require_dict(policy["relations"], "relations"))
    if "decision_receipt" in policy:
        dr = _require_dict(policy["decision_receipt"], "decision_receipt")
        if "trusted_decision_makers" in dr and not isinstance(dr["trusted_decision_makers"], list):
            raise PolicyError("decision_receipt.trusted_decision_makers must be a list")
        for dm in _as_list(dr.get("trusted_decision_makers", [])):
            dm = _require_dict(dm, "trusted_decision_makers[]")
            if not (isinstance(dm.get("public_key_b64"), str) and dm["public_key_b64"]):
                raise PolicyError("each trusted_decision_makers[] entry needs a non-empty public_key_b64")
            _validate_pinned_ed25519_pubkey(dm["public_key_b64"], "trusted_decision_makers[]")
            _require_str_or_null(dm, "id", "trusted_decision_makers[]")
            _require_str_or_null(dm, "kid", "trusted_decision_makers[]")
        for key in ("allowed_decision_types", "allowed_verdicts", "required_evidence_relations",
                    "accepted_predicate_types"):
            if key in dr:
                _require_list_of_str(dr, key, "decision_receipt")
        # AN ALLOW-LIST THAT ADMITS NOTHING IS NO DEACTIVATION (the closed world of owner point 6 of 2026-10-01, the
        # review before run 7): the three sibling lists read an empty list as no rule, while an empty
        # accepted_predicate_types accepted no predicate type and failed every receipt (measured at fda55f98: decision
        # verify exit 3). A restriction that can never be met is refused where the policy is read, with its reason.
        if dr.get("accepted_predicate_types") == []:
            raise PolicyError("decision_receipt.accepted_predicate_types is an empty list: an allow-list that admits no "
                              "predicate type refuses every receipt and is no deactivation; omit the key to accept "
                              "every predicate type")
        for key in _DECISION_BOOL_KEYS:
            if key in dr:
                _require_bool(dr, key, "decision_receipt")


def _abgelehnt_vom_loader(policy: dict) -> str | None:
    """The loader's refusal of a policy that is a plain JSON object, as its message, or None when the loader's
    rule for present fields passes (``schema`` and ``policy_id`` are the loader's own business).

    The one entry rule of every surface that takes a whole policy: ``evaluate_policy`` and
    ``evaluate_decision_policy``, and the outcome and relation statement verifiers, which judge only the
    ``relations`` section of it. Those two read a typo in a top-level key (``"relationz"``) as no relations
    section and judged an attached retraction with no rule, where ``load_policy`` and the decision verifier
    refuse the policy (verify lens on the cross-check fix at bc3d275f, 2026-09-29)."""
    try:
        _huelle_pruefen(policy)
        _check_bool_fields(policy)   # a boolean field that is not a bool: the loader's rule and message
        _felder_pruefen(policy, schema_gate=False)   # every other present field: the loader's rule too
    except PolicyError as exc:
        return str(exc)
    return None


#: Every rule a trust policy can set, as (its section, or None for the top level, its key). The metadata (``schema``,
#: ``policy_id``, ``deploymentReady``, ``generatedFromTemplate``) set no rule.
_REGELN = frozenset(
    {(None, k) for k in ("allowed_schema_versions", "allowed_issuers", "valid_until", "valid_from", "policyPurpose",
                         "requiresIdentityOverlay")}
    | {(abschnitt, k) for abschnitt, keys in (("signature", _SIG_KEYS), ("merkle", _MERKLE_KEYS),
                                              ("sd_jwt", _SDJWT_KEYS), ("status", _STATUS_KEYS),
                                              ("assurance", _ASSURANCE_KEYS), ("anchors", _ANCHORS_KEYS),
                                              ("decision_receipt", _DECISION_KEYS),
                                              ("relations", _RELATIONS_KEYS)) for k in keys})
#: The shared fields, which every receipt path applies (owner point 6 of 2026-10-01).
_GEMEINSAME_REGELN = frozenset({(None, "valid_until"), (None, "valid_from"), (None, "policyPurpose"),
                                (None, "requiresIdentityOverlay")})
_EVAL_REGELN = frozenset({(None, "allowed_schema_versions"), (None, "allowed_issuers")}
                         | {r for r in _REGELN if r[0] in ("signature", "merkle", "sd_jwt", "status", "assurance")})
_ANKER_REGELN = frozenset(r for r in _REGELN if r[0] == "anchors")
#: The part of the anchors section `decision verify` applies, beside ``--anchors`` only: the relying party's trust.
_ANKER_VERTRAUEN = frozenset({("anchors", "trusted_tsa_roots"), ("anchors", "bitcoin_block_headers"),
                              ("anchors", "trusted_tsa_policy_oids")})
_ENTSCHEIDUNGS_REGELN = frozenset(r for r in _REGELN if r[0] == "decision_receipt")
#: The relations rules the decision and outcome paths apply; ``reject_retracted`` judges a statement's own
#: assertion and is applied by the relation-statement path only (`relation.evaluate_relations_policy`).
_RELATIONS_REGELN = frozenset(r for r in _REGELN if r[0] == "relations") - {("relations", "reject_retracted")}

#: The rules each check path applies (T16 after F2 of the review before run 7, owner point 4 of 2026-10-01): "For
#: every verify command each policy rule it is given is handled by the contract of that command." The CLI paths name
#: the command, the library paths the function. The CLI applies the anchors section itself (`verify`, and the trust
#: material beside `decision verify --anchors`) and hands the library the policy without it.
ANGEWANDTE_REGELN: dict = {
    "verify": _EVAL_REGELN | _ANKER_REGELN | _GEMEINSAME_REGELN,
    "evaluate_policy": _EVAL_REGELN | _GEMEINSAME_REGELN,
    "decision verify": _ENTSCHEIDUNGS_REGELN | _RELATIONS_REGELN | _GEMEINSAME_REGELN,
    "decision verify --anchors": _ENTSCHEIDUNGS_REGELN | _RELATIONS_REGELN | _GEMEINSAME_REGELN | _ANKER_VERTRAUEN,
    "verify_decision_receipt": _ENTSCHEIDUNGS_REGELN | _RELATIONS_REGELN | _GEMEINSAME_REGELN,
    "evaluate_decision_policy": _ENTSCHEIDUNGS_REGELN | _GEMEINSAME_REGELN,
    "outcome": _RELATIONS_REGELN | _GEMEINSAME_REGELN,
    "relation_statement": _RELATIONS_REGELN | {("relations", "reject_retracted")} | _GEMEINSAME_REGELN,
}


#: A permission that acts only beside the requirement it relaxes, by (section, key) -> the requirement's (section, key).
#: Deep gate run 7 at 1a3cd672 (L3-620v7-T18-SET-RULE-NOT-APPLIED-AT-VERIFY-01, P2, a neighbour of the P1 below):
#: `decision verify` took ``decision_receipt.allow_pending: true`` without ``require_external_anchor`` and printed
#: POLICY: OK, although no anchor was checked and the permission relaxed nothing. Set without its requirement, the
#: permission is applied by no check, so `_ungehandhabte_regeln` names it. The anchors section has the same shape at
#: `verify`, where the requirement may also come from a command line flag; the CLI refuses that case itself.
_ERLAUBNIS_BRAUCHT: dict = {("decision_receipt", "allow_pending"): ("decision_receipt", "require_external_anchor")}


def _setzt(wert) -> bool:
    """Whether a value of a policy field sets its rule. Absence, None, False, an empty list and an empty object set
    none: the absence and the deactivations the loader allows. Every other value sets the rule, a permission such as
    ``allow_pending: true`` included."""
    return not (wert is None or wert is False or ((type(wert) is list or type(wert) is dict) and not wert))


def _ungehandhabte_regeln(policy: dict, pfad: str) -> list:
    """The rules a plain, loader-checked ``policy`` sets that the check path ``pfad`` does not apply, by name
    (``decision_receipt.allow_pending``), sorted. A permission set without the requirement it relaxes
    (`_ERLAUBNIS_BRAUCHT`) is applied by no check either and is named with that reason."""
    angewandt = ANGEWANDTE_REGELN[pfad]
    gefunden = []
    for abschnitt, schluessel in _REGELN:
        quelle = policy if abschnitt is None else policy.get(abschnitt)
        if not isinstance(quelle, dict) or schluessel not in quelle:
            continue
        if not _setzt(quelle[schluessel]):
            continue
        name = schluessel if abschnitt is None else f"{abschnitt}.{schluessel}"
        if (abschnitt, schluessel) not in angewandt:
            gefunden.append(name)
            continue
        braucht = _ERLAUBNIS_BRAUCHT.get((abschnitt, schluessel))
        if braucht is not None:
            b_quelle = policy if braucht[0] is None else policy.get(braucht[0])
            if not (isinstance(b_quelle, dict) and _setzt(b_quelle.get(braucht[1]))):
                gefunden.append(f"{name} (it relaxes {braucht[0]}.{braucht[1]}, which the policy does not set)")
    return sorted(gefunden)


def _regelfehler(policy: dict, pfad: str) -> "str | None":
    """The refusal of a policy that sets a rule the check path does not apply, or None.

    THE DEFECT (deep gate run 6 at fda55f98, L3-620v6-T16-RELATIONS-RULE-NOT-APPLIED-01, three of three jurors P1; F2 of
    the review before run 7): a command took a policy, applied the rules it knows and dropped the others in silence.
    `outcome verify` printed POLICY: OK over an attached, verified retraction under a policy whose only rule was
    ``reject_retracted``, and beside an applied rule the same policy passed at `outcome verify` and ended like no
    policy at `decision verify` (measurement 1 of 2026-10-01). POLICY: OK requires that no requirement given is left
    unattended, so such a policy is refused: exit 2 at the CLI, policy_ok False in the library."""
    fehlend = _ungehandhabte_regeln(policy, pfad)
    if not fehlend:
        return None
    return (f"the policy sets {len(fehlend)} rule(s) this check does not apply ({', '.join(fehlend)}); every rule "
            "a policy sets must be applied by the check it is given to, so the policy is refused (fail-closed)")


def _gemeinsame_fehler(policy: dict, zweck: "str | None", now=None) -> list:
    """The shared fields of a plain policy (validity, purpose, the raw-template flag), one message for each that fails
    on a receipt path whose purpose is ``zweck`` (None: no declared purpose fits the path, the relation statements
    have none). Owner point 6 of 2026-10-01: they belong to every receipt command's contract. Measured at fda55f98:
    `outcome verify` and `relation-statement verify` passed an expired policy, one not yet valid, one for another
    path and a raw template, where `verify` and `decision verify` fail each."""
    fehler = []
    # 6.2.1 ZT-01 (Z309): one wall-clock reading for the whole lifecycle, so valid_from and valid_until are judged
    # at the same instant (each helper read its own clock, and two readings could straddle valid_until).
    if now is None:
        now = datetime.now(timezone.utc)
    if policy.get("requiresIdentityOverlay") is True:
        fehler.append("policy is a raw template (requiresIdentityOverlay:true) — instantiate it before using it "
                      "to authorise anything")
    if policy_expired(policy, now=now):
        fehler.append(f"policy valid_until {policy.get('valid_until')!r} is in the past — expired")
    if policy_not_yet_valid(policy, now=now):
        fehler.append(f"policy valid_from {policy.get('valid_from')!r} is in the future — not yet valid")
    if policy.get("policyPurpose") is not None and policy["policyPurpose"] != zweck:   # null == absent
        fehler.append(f"policyPurpose {_nennen(policy['policyPurpose'])} — this policy is not for this verify path "
                      "(wrong purpose, fail-closed)")
    return fehler


def _relations_felder_pruefen(rel: dict) -> None:
    """The loader's rule for the fields of a ``relations`` section that is a dict, the one rule for
    ``load_policy`` (through :func:`_felder_pruefen`) and for :func:`proofbundle.relation.evaluate_relations_policy`,
    which receives the section alone. A ``require_relation_resolution`` that is not a list, a ``relation_signer``
    or ``require_relation_target`` that is not a dict, a relation name out of the registry: each was read as no
    rule by the evaluator, and the loader refuses each. Raises :class:`PolicyError`."""
    if "require_relation_resolution" in rel:
        rr = rel["require_relation_resolution"]
        if (not isinstance(rr, list) or not rr
                or not all(isinstance(x, str) and x in _RELATION_NAMES for x in rr)):
            raise PolicyError("relations.require_relation_resolution must be a non-empty list of "
                              f"relation names out of {list(_RELATION_NAMES)}")
    _require_bool(rel, "reject_superseded", "relations")
    _require_bool(rel, "reject_retracted", "relations")
    # WP-A relation_signer (WHO may replace): map relation -> {mode:same-key} | {mode:pinned,keys:[b64…]}.
    # Fail-closed: unknown relation, unknown mode, extra field, non-b64/low-order key, empty keys list.
    if "relation_signer" in rel:
        rs = _require_dict(rel["relation_signer"], "relations.relation_signer")
        for relname, rule in rs.items():
            if relname not in _RELATION_NAMES:
                raise PolicyError(f"relations.relation_signer key {_nennen(relname)} is not a relation "
                                  f"name out of {list(_RELATION_NAMES)}")
            rule = _require_dict(rule, f"relations.relation_signer[{relname}]")
            mode = rule.get("mode")
            if mode not in _RELATION_SIGNER_MODES:
                raise PolicyError(f"relations.relation_signer[{relname}].mode must be one of "
                                  f"{list(_RELATION_SIGNER_MODES)} (fail-closed), got {_nennen(mode)}")
            if mode == "same-key":
                if "keys" in rule:
                    raise PolicyError(f"relations.relation_signer[{relname}] mode 'same-key' takes "
                                      "no 'keys' (fail-closed)")
            else:  # pinned
                keys = rule.get("keys")
                if not isinstance(keys, list) or not keys \
                        or not all(isinstance(k, str) for k in keys):
                    raise PolicyError(f"relations.relation_signer[{relname}] mode 'pinned' needs a "
                                      "non-empty 'keys' list of base64 Ed25519 public keys "
                                      "(empty = vacuous pin, fail-closed)")
                for k in keys:
                    _validate_pinned_ed25519_pubkey(k, f"relations.relation_signer[{relname}]")
    # WP-A2 require_relation_target (WHICH parent): map relation -> 64-hex content root | [roots…].
    # Fail-closed: unknown relation, non-hex, empty list. Closes the decoy-parent gap.
    if "require_relation_target" in rel:
        rt = _require_dict(rel["require_relation_target"], "relations.require_relation_target")
        for relname, roots in rt.items():
            if relname not in _RELATION_NAMES:
                raise PolicyError(f"relations.require_relation_target key {_nennen(relname)} is not a "
                                  f"relation name out of {list(_RELATION_NAMES)}")
            items = roots if isinstance(roots, list) else [roots]
            if isinstance(roots, list) and not roots:
                raise PolicyError(f"relations.require_relation_target[{relname}] must not be an "
                                  "empty list (vacuous pin, fail-closed)")
            for root in items:
                if not (isinstance(root, str) and _HEX64.match(root)):
                    raise PolicyError(f"relations.require_relation_target[{relname}] must be a "
                                      "64-char lowercase hex content root (jcs-sha256-v1), or a "
                                      "non-empty list of them")


@_ein_stand(aussen={"now": "uhr"})
def evaluate_decision_policy(statement: dict, verify_result: dict, policy: dict, *,
                             signer_public_key_b64: str, anchor_status: str | None = None, now=None) -> dict:
    """Apply the v0.2 decision_receipt policy section over an already crypto-verified Decision Receipt. Returns
    ``{"policy_ok": bool|None, "signer_trusted": bool|None, "errors": [...]}``. Never trusts decisionMaker.id on
    the JSON claim alone: the signer key (that verified the DSSE) is matched against trusted_decision_makers.
    policy_ok is None when the policy carries no decision_receipt section (nothing decision-specific to check).

    ``anchor_status`` is the PASS/WARN/FAIL/SKIP verdict from the DETACHED anchor verification done in
    verify_decision_receipt (anchors are not in the signed predicate; Fix 2). require_external_anchor gates on
    it, never on a claimed in-predicate ``status`` field (which does not exist on a real anchor object).

    ``now`` (Nachtrag 49b CX-03): the ONE evaluation time for the policy lifecycle (``valid_until`` /
    ``valid_from``), an aware ``datetime`` or None. When given, ``policy_expired`` / ``policy_not_yet_valid``
    judge against it instead of reading the wall clock themselves (so a historical verify judges the policy at
    the same instant as the receipt). None → the wall clock, the behaviour before this Nachtrag (narrowing)."""
    # RE-GATE never-raise (F2 / REGATE-CRYPTO-02, layer a): a non-dict `policy` (a caller-supplied JSON
    # scalar/list) must not raise a raw AttributeError from policy.get(...) — the never-raise verify surfaces
    # reach here with attacker-influenceable input. Fail-closed: a malformed policy is a hard policy fail, not
    # a silent None (a requested-but-unparseable policy must never read as "no policy to check").
    if not issubclass(type(policy), dict):
        return {"policy_ok": False, "signer_trusted": False,
                "errors": ["policy must be a JSON object — malformed policy (fail-closed)"]}
    # ONE READING of the policy, the statement and the signer key (round 12): the plain copies of
    # what they hold, so no method of a caller's dict subclass or `str` subclass decides a check (a
    # trusted decision maker matched through the caller's own `__eq__`, a section read through its
    # own `get`). A policy or statement holding a value that is no JSON value is a fail-closed
    # verdict.
    try:
        policy_kopie = _plain_for_jcs(policy, PolicyError)
        if issubclass(type(statement), dict):
            statement = _plain_for_jcs(statement, PolicyError)
    except PolicyError as exc:
        grund = _bool_field_refusal_as_stored(policy)
        if grund is not None:   # the loader's message wins (PR 291)
            return {"policy_ok": False, "signer_trusted": False,
                    "errors": [f"policy rejected before evaluation (fail-closed, the same rule "
                               f"load_policy applies): {grund}"]}
        return {"policy_ok": False, "signer_trusted": False,
                "errors": [f"policy or statement is not a JSON object (fail-closed): {exc}"]}
    policy = policy_kopie
    signer_public_key_b64 = _zeichen_von(signer_public_key_b64)
    # Nachtrag 49b CX-03: the policy-lifecycle clock is read once here (mirrors evaluate_policy), so a historical
    # verify judges valid_until/valid_from at the caller's evaluation time, not a fresh wall-clock read. A `now`
    # that is neither None nor an aware datetime is a malformed clock -> fail-closed (never silently the wall clock).
    _uhr = _zeitpunkt_von(now)
    if _uhr is KEIN_ZEITPUNKT:
        return {"policy_ok": False, "signer_trusted": False,
                "errors": [f"now must be a datetime, got {type(now).__name__} (fail-closed)"]}
    # 6.2.1 ZT-01 (Z309): without an explicit instant the wall clock is read once, here, for every lifecycle check.
    now = _uhr if _uhr is not None else datetime.now(timezone.utc)
    # LAUF 14 L4 F1: die HUELLE wird hier geprueft, nicht nur in load_policy — ein Tippfehler in
    # einem require_*/reject_*-Schalter darf auf der Bibliotheks-Flaeche nicht lautlos zum laxen
    # Pfad werden (Begruendung und Klasse bei _huelle_pruefen).
    grund = _abgelehnt_vom_loader(policy)
    if grund is not None:
        return {"policy_ok": False, "signer_trusted": False,
                "errors": [f"policy rejected before evaluation (fail-closed, the same rule "
                           f"load_policy applies): {grund}"]}
    # Every rule the policy sets is one this check applies (T16, `_regelfehler`): a section of another path, an eval
    # or anchors rule, a relations rule (`verify_decision_receipt` applies those and hands this function the policy
    # without its relations section), refuses the policy.
    grund = _regelfehler(policy, "evaluate_decision_policy")
    if grund is not None:
        return {"policy_ok": False, "signer_trusted": False, "errors": [grund]}
    # Nachtrag 48/48b (`KRAXO-CLOUD-N46B-N48B-BINDUNG-NACH-REVIEW-01`, Z309, F1): the result must be the one
    # THIS process's verify_decision_receipt produced for exactly this statement and signer. This function took
    # verify_result and never read it, so signer_trusted/policy_ok came from the caller-supplied pin alone — an
    # empty or hand-built result with a merely-named signer was trusted (measured). Bind the three:
    #   - crypto_ok is EXACTLY True (never a total `ok` that itself depends on this policy — no circularity);
    #   - the result's captured payload digest equals sha256 of this statement's RFC-8785 canonicalization (the
    #     bytes the signature covered — hash_binding makes them equal for a valid receipt);
    #   - the result's captured verified signer equals signer_public_key_b64; AND
    #   - the result carries an authentic origin token this process stamped over exactly those fields.
    # Missing or divergent -> fail-closed, no decision rule evaluated, no positive verdict.
    from .decision import _DECISION_ORIGIN_DOMAIN, _rfc8785_available, _rfc8785_bytes  # noqa: PLC0415
    from .errors import _origin_authentic  # noqa: PLC0415
    _res = verify_result if issubclass(type(verify_result), dict) else {}
    _bound = False
    if _res.get("crypto_ok") is True and _rfc8785_available():
        try:
            _stmt_digest = hashlib.sha256(_rfc8785_bytes(statement)).hexdigest()
        except Exception:   # noqa: BLE001 - a non-canonicalizable statement is simply not bound (fail-closed)
            _stmt_digest = None
        _rsig = _res.get("verified_signer_pub_b64")
        _rdig = _res.get("verified_payload_digest")
        if (isinstance(_rdig, str) and _stmt_digest is not None and hmac.compare_digest(_rdig, _stmt_digest)
                and isinstance(_rsig, str) and signer_public_key_b64 is not None
                and hmac.compare_digest(_rsig, signer_public_key_b64)
                and _origin_authentic(_DECISION_ORIGIN_DOMAIN, _res.get("verified_origin"), (_rsig, _rdig))):
            _bound = True
    if not _bound:
        return {"policy_ok": False, "signer_trusted": False, "errors": [
            "the verification result was not produced by this process's verify_decision_receipt for exactly "
            "this statement and signer (crypto_ok must be True and the result's captured signer, payload digest "
            "and origin token must bind this statement; a hand-built, empty or mismatched result is refused, "
            "fail-closed)"]}
    section = policy.get("decision_receipt")
    if not isinstance(section, dict):
        # The shared fields apply without the section too (owner point 6): an expired policy, one for another path
        # or a raw template authorises no decision, whatever section it lacks.
        fehler = _gemeinsame_fehler(policy, "decision", now=now)
        if fehler:
            return {"policy_ok": False, "signer_trusted": None, "errors": fehler}
        return {"policy_ok": None, "signer_trusted": None, "errors": []}
    predicate = statement.get("predicate") if isinstance(statement, dict) else None
    if not isinstance(predicate, dict):
        return {"policy_ok": False, "signer_trusted": False, "errors": ["statement has no predicate object"]}
    errors: list[str] = []

    # AP-2 SIBLING GATE (L5 pre-land audit): the decision path mirrors the eval-path AP-1/AP-2 guards, which
    # previously had NO analog here — a raw, un-instantiated decision template authorised a receipt signed by
    # ANY key, and an expired policy still authorised. A RAW template (requiresIdentityOverlay:true) pins no
    # decision maker and is not deployment-ready → it must never authorise a decision; an EXPIRED policy
    # (valid_until in the past) must not either. Both fail-closed here → policy_ok=False → CLI exit 3
    # (mirrors the eval TEMPLATE_NOT_INSTANTIATED / POLICY_EXPIRED blockers). signer_trusted below stays the
    # by-key match verdict; policy_ok gates the aggregate regardless.
    if policy.get("requiresIdentityOverlay") is True:
        errors.append("policy is a raw template (requiresIdentityOverlay:true) — instantiate it with "
                      "decision_receipt.trusted_decision_makers before using it to authorise a decision")
    if policy_expired(policy, now=now):
        errors.append(f"policy valid_until {policy.get('valid_until')!r} is in the past — expired, cannot "
                      "authorise a decision (re-instantiate with a current validity window)")
    if policy_not_yet_valid(policy, now=now):
        errors.append(f"policy valid_from {policy.get('valid_from')!r} is in the future — not yet valid, "
                      "cannot authorise a decision (A-P0-2 lifecycle parity)")
    # A-P0-4 §8.2: the decision verifier accepts only a decision-purpose policy. Absent = transitional
    # default (documented), matching the eval path's treatment of legacy policies without the field.
    if policy.get("policyPurpose") is not None and policy["policyPurpose"] != "decision":  # null == absent
        errors.append(f"policyPurpose {_nennen(policy['policyPurpose'])} — this policy is not for the "
                      "decision verify path (wrong purpose, fail-closed)")

    # predicateType allow-list (confusion defense at the policy layer)
    apt = section.get("accepted_predicate_types")  # adversarial re-audit round 4: guard non-iterable apt ('in' crash)
    if isinstance(apt, (list, tuple)) and statement.get("predicateType") not in apt:
        errors.append(f"predicateType {statement.get('predicateType')!r} not in accepted_predicate_types")

    # signer <-> trusted_decision_makers (by public key; decisionMaker.id only as a hint that must not conflict)
    signer_trusted = None
    tdm = _as_list(section.get("trusted_decision_makers"))  # adversarial re-audit r5: nicht-Liste -> [] statt Crash
    if tdm:
        claimed_id = _as_dict(predicate.get("decisionMaker")).get("id")
        match = next((m for m in tdm
                      if isinstance(m, dict) and signer_public_key_b64 is not None
                      and m.get("public_key_b64") == signer_public_key_b64), None)
        signer_trusted = match is not None
        if match is None:
            errors.append("signer key is not in trusted_decision_makers")
        elif (grund := _pinned_key_refusal(match.get("public_key_b64") or "",
                                           "trusted_decision_makers[]")) is not None:
            # defense-in-depth (fix-review Finding 2): even if this policy dict never went through
            # load_policy, a matched low-order/non-canonical pinned key must not grant trust. The
            # reason is the loader's, which reads the one table (R2I3B-02).
            signer_trusted = False
            errors.append(f"{grund} — refusing to trust it")
        elif match.get("id") is not None and claimed_id is not None and match["id"] != claimed_id:
            signer_trusted = False
            errors.append("decisionMaker.id does not match the trusted entry for this signer key")

    dt = predicate.get("decisionType")
    _adt = _as_list(section.get("allowed_decision_types"))  # adversarial re-audit r5: non-list -> kein 'x in 5'-Crash
    if _adt and dt not in _adt:
        errors.append(f"decisionType {dt!r} not allowed by policy")
    verdict = _as_dict(predicate.get("decision")).get("verdict")
    _av = _as_list(section.get("allowed_verdicts"))  # adversarial re-audit r5: non-list -> kein 'x in 5'-Crash
    if _av and verdict not in _av:
        errors.append(f"verdict {verdict!r} not allowed by policy")

    req_rel = [r for r in _as_list(section.get("required_evidence_relations")) if isinstance(r, str)]  # adversarial re-audit r5
    if req_rel:
        _erefs = predicate.get("evidenceRefs", [])  # adversarial re-audit round 4: non-iterable evidenceRefs guard
        # Only a relation that is text is one a reference names (deep gate run 6 at fda55f98, lens L8 and three
        # jurors): a signed `relation` that is a list or an object was hashed into this set and escaped as a raw
        # TypeError under any policy with required_evidence_relations, the shipped strict example included.
        have = ({r.get("relation") for r in _erefs if isinstance(r, dict) and isinstance(r.get("relation"), str)}
                if isinstance(_erefs, (list, tuple)) else set())
        missing = [r for r in req_rel if r not in have]
        if missing:
            errors.append(f"required evidence relations missing: {missing}")

    if section.get("require_policy_digest"):
        pd = _as_dict(predicate.get("policyBoundary")).get("policyDigest")
        if not (isinstance(pd, dict) and isinstance(pd.get("sha256"), str)):
            errors.append("policy requires policyBoundary.policyDigest but it is absent")

    # validity presence knobs (§7.5): the VALUE binding is still --aud/--nonce; these require the fields be
    # PRESENT so a receipt cannot silently drop replay protection.
    _vraw = predicate.get("validity")
    validity = _vraw if isinstance(_vraw, dict) else {}
    if section.get("require_audience") and not (isinstance(validity.get("audience"), list) and validity.get("audience")):
        errors.append("policy requires validity.audience but it is absent or empty")
    if section.get("require_nonce") and not (isinstance(validity.get("nonce"), str) and validity.get("nonce")):
        errors.append("policy requires validity.nonce but it is absent")

    # reviewability knobs (§5.5): notChecked / decisionChangeConditions must be present, non-empty lists.
    if section.get("require_not_checked") and not (
            isinstance(predicate.get("notChecked"), list) and predicate.get("notChecked")):
        errors.append("policy requires a non-empty notChecked[] but it is absent or empty")
    if section.get("require_decision_change_conditions") and not (
            isinstance(predicate.get("decisionChangeConditions"), list) and predicate.get("decisionChangeConditions")):
        errors.append("policy requires a non-empty decisionChangeConditions[] but it is absent or empty")
    if section.get("require_trace_context") and not isinstance(predicate.get("traceContext"), dict):
        errors.append("policy requires traceContext but it is absent")

    # privacy: allow_raw_inputs defaults FALSE — a receipt carrying raw inputs is rejected unless opted in.
    # An opt-in counts only as the exact True (a non-bool is refused at entry by _check_bool_fields; this
    # read stays exact so the permissive side can never be reached by truthiness).
    if section.get("allow_raw_inputs") is not True:
        _praw = predicate.get("privacy")
        priv = _praw if isinstance(_praw, dict) else {}
        if priv.get("rawInputsIncluded") is True:
            errors.append("privacy.rawInputsIncluded=true but the policy does not allow raw inputs (allow_raw_inputs)")

    if section.get("require_external_anchor"):
        allow_pending = section.get("allow_pending") is True
        # Anchors are DETACHED (Fix 2): the real anchor verification ran in verify_decision_receipt and its
        # status is passed in as anchor_status. A PASS (a full verifying anchor) always satisfies; a
        # pending/inclusion-only anchor (WARN) satisfies ONLY when allow_pending is set (default false —
        # pending is the ABSENCE of a time anchor, not a weaker one). SKIP (no anchors) and FAIL never satisfy.
        # A plain str only: `anchor_status == "PASS"` ran the caller's own __eq__, and an object answering
        # True satisfied the requirement (measured). Anything else counts as no anchor status at all.
        _status = anchor_status if type(anchor_status) is str else None
        satisfied = _status == "PASS" or (allow_pending and _status == "WARN")
        if not satisfied:
            errors.append(
                f"policy requires an external anchor but none satisfies it (anchor status: {_status or 'none'}"
                + ("" if allow_pending else "; pending excluded, set allow_pending to accept a pending anchor") + ")")

    policy_ok = (not errors) and (signer_trusted is not False)
    return {"policy_ok": policy_ok, "signer_trusted": signer_trusted, "errors": errors}


def _projizierbar(policy) -> dict:
    """A policy a projection may read: the plain copy of a dict the loader's rule for present fields accepts,
    or :class:`PolicyError` with the loader's message.

    THE FINDING (verify lens on the cross-check fix at bc3d275f, 2026-09-29): the two projections below are
    how the CLI turns a policy into ``verify_bundle(expected_aud=...)`` and ``rp_trust``, and they read a
    section of another type as no section. For a policy that never passed ``load_policy`` an ``sd_jwt`` that
    is no object dropped the audience binding, an ``anchors.trusted_tsa_policy_oids`` of another type dropped
    the TSA policy pin, and a ``bitcoin_block_headers`` that is no object raised a raw ``AttributeError``. The
    CLI loads every policy first, so it was not affected; the library path now refuses such a policy here."""
    if not issubclass(type(policy), dict):
        raise PolicyError("trust policy must be a JSON object")
    kopie = _plain_for_jcs(policy, PolicyError)
    grund = _abgelehnt_vom_loader(kopie)
    if grund is not None:
        raise PolicyError(f"policy rejected before projection (fail-closed, the same rule load_policy applies): "
                          f"{grund}")
    return kopie


@_ein_stand
def policy_expected_aud(policy: dict):
    """The aud the policy wants bound (sd_jwt.expected_aud), or None. Used by the CLI to reconcile
    with the --aud flag (a policy/flag conflict is an error, never a silent override). A policy the loader
    refuses is :class:`PolicyError` (`_projizierbar`)."""
    policy = _projizierbar(policy)
    return _as_dict(policy.get("sd_jwt")).get("expected_aud")


@_ein_stand
def policy_anchor_trust(policy: dict) -> dict | None:
    """WP-A1: the relying-party anchor TRUST material carried in the policy's ``anchors`` section, as an
    ``rp_trust`` dict (``trusted_tsa_roots`` / ``bitcoin_block_headers`` / ``trusted_tsa_policy_oids``), or
    None when the policy declares none. Mirrors the CLI ``--trusted-tsa-root`` / ``--bitcoin-header``; the
    CLI unions the two. A pure projection of a policy the loader's rule accepts; a policy it refuses is
    :class:`PolicyError` (`_projizierbar`)."""
    policy = _projizierbar(policy)
    anc = _as_dict(policy.get("anchors"))
    rp: dict = {}
    if anc.get("trusted_tsa_roots"):
        rp["trusted_tsa_roots"] = list(anc["trusted_tsa_roots"])
    if anc.get("bitcoin_block_headers"):
        rp["bitcoin_block_headers"] = {str(k): v.lower() for k, v in anc["bitcoin_block_headers"].items()}
    if anc.get("trusted_tsa_policy_oids"):
        rp["trusted_tsa_policy_oids"] = list(anc["trusted_tsa_policy_oids"])
    return rp or None


def _sd_jwt_issuer_trusted(sd, result, sdj, bundle_signer_pub=None) -> "tuple[bool, str]":
    """Whether an SD-JWT / KB-JWT value may be trusted, as a class (Nachtrag 36, Z309 / PR 311 P1; the shared
    gate moved to bundle.py in Nachtrag 38 so the crypto layer and the policy layer apply one rule). Delegates to
    the bundle-level ``_sd_jwt_issuer_is_trusted`` with the policy's ``sd_jwt.issuer_key_pin`` as the pin: the
    issuer signature must have verified AND either the SD-JWT is bound to the signed payload (an eval receipt) or
    its key matches the pin the relying party supplied independently of the bundle. Every issuer-trusting
    ``sd_jwt`` policy rule and the direct ``verify``/``verify_bundle`` KB-JWT path now share this one decision.
    Returns ``(trusted, detail)``.

    Nachtrag 44 (Z309 / PR 311 review 5409929917 P1): the payload-binding path trusts the SD-JWT only when its
    verifying key is the BUNDLE signer — ``bundle_signer_pub`` is the bundle's own signing key (decoded), so the
    policy layer applies the same binding the crypto layer and ``decode_eval_claim`` do."""
    from .bundle import _sd_jwt_issuer_is_trusted  # noqa: PLC0415
    return _sd_jwt_issuer_is_trusted(sd, result, sdj.get("issuer_key_pin"), bundle_signer_pub=bundle_signer_pub)


@_ein_stand(aussen={"now": "uhr"})
def evaluate_policy(bundle: dict, result, policy: dict, *, now=None) -> dict:
    """Evaluate a trust policy OVER a completed crypto verification.

    ``result`` is the VerificationResult from ``verify_bundle`` (already run, with the effective aud
    the CLI reconciled from policy + --aud). Returns ``{policy_ok, checks, reason}`` where ``checks``
    is a list of ``{name, ok, detail}``. Crypto must have passed for a meaningful verdict; a policy is
    never a reason to trust bytes whose signature failed.

    Offline: the only network-free trust inputs are the policy file and the already-verified bundle.
    """
    # adversarial re-audit round 4: a non-dict `policy` (raw dict bypasses load_policy's validation) crashed the
    # `.get`/section walks below — a malformed policy is a fail-closed verdict, never a raw AttributeError.
    if not issubclass(type(policy), dict):
        return {"policy_ok": False, "checks": [], "reason": "policy is not a dict"}
    # ONE READING (round 12, lens run 11 F1, P0): the policy and the bundle are read once, into the
    # plain copies of what they store, and every check below reads the copies. At cd5d39f4 the signer
    # pin (:802, :850) and the stated root (:942) were read through the caller's own `get`, while
    # `verify_bundle` verified what the bundle stores: a bundle signed by a key the policy does not
    # trust got policy_ok True when its own `get("signature")` named a trusted key, when its
    # `public_key_b64` was a `str` subclass claiming that key through `__eq__` and `__hash__`, and when
    # its own `get("merkle")` answered a trusted root. `verify_bundle` reads the same stored contents
    # since round 11, so the policy now judges the bundle that was verified. A bundle or policy that is
    # no JSON object is a fail-closed verdict.
    try:
        policy_kopie = _plain_for_jcs(policy, PolicyError)
    except PolicyError as exc:
        grund = _bool_field_refusal_as_stored(policy)
        if grund is not None:   # the loader's message wins (PR 291)
            grund = f"policy rejected before evaluation (fail-closed, the same rule load_policy applies): {grund}"
            return {"policy_ok": False, "checks": [{"name": "policy:shape", "ok": False, "detail": grund}],
                    "reason": grund}
        return {"policy_ok": False, "checks": [], "reason": f"policy is not a JSON object: {exc}"}
    policy = policy_kopie
    # LAUF 14 L4 F1: die HUELLE wird hier geprueft, nicht nur in load_policy (Klasse und Messung
    # bei _huelle_pruefen). Ein unbekannter Schluessel ist ein fail-closed Verdikt, kein Wurf —
    # diese Flaeche liefert Verdikte.
    grund = _abgelehnt_vom_loader(policy)
    if grund is not None:
        grund = f"policy rejected before evaluation (fail-closed, the same rule load_policy applies): {grund}"
        return {"policy_ok": False, "checks": [{"name": "policy:shape", "ok": False, "detail": grund}],
                "reason": grund}
    # Every rule the policy sets is one this check applies (T16, `_regelfehler`). The anchors section is applied by
    # `verify`, which hands this function the policy without it.
    grund = _regelfehler(policy, "evaluate_policy")
    if grund is not None:
        return {"policy_ok": False, "checks": [{"name": "policy:rules", "ok": False, "detail": grund}],
                "reason": grund}
    checks: list = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    # A policy is NEVER evaluated on unverified bytes (verify-lens L2): enforce the module invariant
    # HERE, not only in the CLI caller, so any public-API consumer of evaluate_policy is safe too.
    # Crypto passed only when every check's ok and result.ok are the exact True (bundle._checks_passed,
    # the rule root_authenticity_summary uses too). `result.ok` alone folded the checks by their truth, so
    # a caller-built Check("root-authenticity", "false") passed this gate and then satisfied
    # require_authenticated_root, require_key_binding_when_cnf_present, require_nonce and expected_vct.
    from .bundle import _checks_passed  # noqa: PLC0415 - local import, as the rest of this module's peers
    crypto_passed, not_bool = _checks_passed(result)
    if not crypto_passed:
        reason = "crypto verification did not pass — policy not evaluated"
        if not_bool:
            reason += (f" (not a bool: {', '.join(not_bool)}; a crypto verdict counts only as the exact "
                       "True)")
        return {"policy_ok": None, "checks": [], "reason": reason}
    # The clock is read once (`canonical._zeitpunkt_von`, verify lane on pull request 312): every lifecycle
    # and freshness check below compares against the plain instant, and no method of a datetime subclass runs.
    _uhr = _zeitpunkt_von(now)
    if _uhr is KEIN_ZEITPUNKT:
        grund = f"now must be a datetime, got {type(now).__name__} (fail-closed)"
        return {"policy_ok": False, "checks": [{"name": "policy:clock", "ok": False, "detail": grund}],
                "reason": grund}
    # 6.2.1 ZT-01 (Z309): without an explicit instant the wall clock is read once, here: the lifecycle, every
    # trusted checkpoint and the freshness rule below are judged at that one instant, not at 2 + N + 1 readings.
    now = _uhr if _uhr is not None else datetime.now(timezone.utc)
    try:
        if not issubclass(type(bundle), dict):
            raise PolicyError("the bundle must be a JSON object")
        bundle = _plain_for_jcs(bundle, PolicyError)
    except PolicyError as exc:
        grund = f"the bundle is not a JSON object, so no policy can judge it (fail-closed): {exc}"
        return {"policy_ok": False, "checks": [{"name": "policy:bundle", "ok": False, "detail": grund}],
                "reason": grund}

    sig = _as_dict(bundle.get("signature"))

    # Nachtrag 46 (Z309, 6.2.0, F2): the result must have been produced from THIS bundle. evaluate_policy takes
    # the crypto `result` and the `bundle` as separate arguments; `_checks_passed` above only proves SOME result
    # passed, never that it verified this bundle. A good result of bundle A combined with a different, unsigned
    # bundle B let every sd_jwt rule read positive and policy_ok True — the signer was re-decoded from B and B's
    # self-signed SD-JWT verified under it. Bind the two: the result's recorded verified signer and payload digest
    # (set by verify_bundle ONLY on a passing bundle signature) MUST equal this bundle's signer and payload digest.
    # Missing or different -> fail-closed and no rule is evaluated. This gate governs the WHOLE function, not only
    # the sd_jwt rules.
    _result_signer = getattr(result, "verified_signer_pub", None)
    _result_digest = getattr(result, "verified_payload_digest", None)
    try:
        # Nachtrag 46c: cast is a runtime no-op; a None/non-str payload_b64 still raises below and is caught.
        _bundle_digest = hashlib.sha256(decode_b64(cast(Union[str, bytes], bundle.get("payload_b64")))).hexdigest()
    except (ValueError, TypeError):
        _bundle_digest = None
    _bundle_signer = None
    _bundle_pk = sig.get("public_key_b64")
    if isinstance(_bundle_pk, str):
        try:
            _bundle_signer = decode_b64(_bundle_pk)
        except (ValueError, TypeError):
            _bundle_signer = None
    _bound_to_bundle = (
        isinstance(_result_digest, str) and _bundle_digest is not None
        and hmac.compare_digest(_result_digest, _bundle_digest)
        and isinstance(_result_signer, (bytes, bytearray)) and isinstance(_bundle_signer, (bytes, bytearray))
        and hmac.compare_digest(bytes(_result_signer), bytes(_bundle_signer)))
    if not _bound_to_bundle:
        grund = ("the verification result was not produced from this bundle — its recorded verified signer and "
                 "payload digest do not match this bundle, so no policy can judge it (fail-closed; pass the "
                 "VerificationResult that verify_bundle returned for exactly this bundle)")
        return {"policy_ok": False,
                "checks": [{"name": "policy:result_bundle_binding", "ok": False, "detail": grund}],
                "reason": grund}
    # Nachtrag 46b (`KRAXO-CLOUD-N46B-N48B-BINDUNG-NACH-REVIEW-01`, Z309): the signer + payload digest above
    # bind the SIGNED bytes, but merely-filled result fields are no proof of a verification run — a hand-built
    # or post-stamp-mutated result with matching signer+digest would pass. Require the result to carry an
    # authentic ORIGIN token this process's verify_bundle stamped over exactly the fields it now holds. A
    # non-VerificationResult, a hand-built one (no token) or a mutated one is refused; no rule is evaluated.
    _origin_ok = callable(getattr(result, "origin_authentic", None)) and result.origin_authentic()
    if not _origin_ok:
        grund = ("the verification result carries no authentic origin token — it was not produced by this "
                 "process's verify_bundle for these verified fields (a hand-built or mutated result is refused; "
                 "pass the VerificationResult that verify_bundle returned for exactly this bundle)")
        return {"policy_ok": False,
                "checks": [{"name": "policy:result_origin", "ok": False, "detail": grund}],
                "reason": grund}

    # Addendum R6a-1 (`KRAXO-CLOUD-R6A-SIEBEN-P1-VOR-CRIT-JSON-01`, Z309): the signer + payload digest gate
    # above binds the SIGNED bytes, but the ``sd_jwt_vc`` block lives OUTSIDE the signed payload. A copy with
    # the same signer and payload digest but a changed ``sd_jwt_vc.compact`` (for example one altered KB-JWT
    # signature character) passes both gates above, yet its SD-JWT/KB-JWT state differs from the one this result
    # verified — so adopting the result's ``sd-jwt-key-binding`` / nonce / aud / vct verdict for it (rules 5/5a/5b)
    # would judge a DIFFERENT presentation. ``verified_sd_jwt_vc_compact`` is the exact compact the result
    # verified (origin-covered, set on a passing bundle signature). Require the PASSED bundle's compact to equal
    # it before any sd_jwt rule runs: both-absent is fine; otherwise an exact byte match, else fail-closed.
    _result_compact = getattr(result, "verified_sd_jwt_vc_compact", None)
    _bundle_sd = bundle.get("sd_jwt_vc")
    _bundle_compact = _bundle_sd.get("compact") if isinstance(_bundle_sd, dict) else None
    _sd_bound = (
        (_bundle_compact is None and _result_compact is None)
        or (isinstance(_bundle_compact, str) and isinstance(_result_compact, str)
            and hmac.compare_digest(_bundle_compact.encode("utf-8"), _result_compact.encode("utf-8"))))
    if not _sd_bound:
        grund = ("the verification result's authenticated sd_jwt_vc does not match this bundle's sd_jwt_vc — "
                 "the sd_jwt_vc block is outside the signed payload, so a copy with the same signer and payload "
                 "but a different SD-JWT/KB-JWT presentation must not inherit this result's key-binding/nonce "
                 "verdict (fail-closed; pass the VerificationResult that verify_bundle returned for exactly this "
                 "bundle)")
        return {"policy_ok": False,
                "checks": [{"name": "policy:result_sd_jwt_binding", "ok": False, "detail": grund}],
                "reason": grund}

    # 0. A-P0-2 §6 + A-P0-4 §8: policy LIFECYCLE and PURPOSE are part of the policy evaluation
    # itself (POLICY: FAIL, exit 3) — parity with the decision path's AP-2 sibling gate. Previously
    # an expired eval policy still produced POLICY: OK while only safeForAutomation went false.
    if policy.get("policyPurpose") is not None:   # null == absent (Lens-4 F1)
        purpose_ok = policy["policyPurpose"] == "eval"
        add("policy:purpose", purpose_ok,
            f"policyPurpose {_nennen(policy['policyPurpose'])} accepted on the eval verify path" if purpose_ok
            else f"policyPurpose {_nennen(policy['policyPurpose'])} — this policy is not for the eval "
                 "verify path (wrong purpose, fail-closed)")
    if policy.get("requiresIdentityOverlay") is True:
        add("policy:not_template", False,
            "policy is a raw template (requiresIdentityOverlay:true) — instantiate it with a "
            "signer identity before using it to authorise anything")
    _expired = policy_expired(policy, now=now)
    if _expired is not None:
        add("policy:not_expired", not _expired,
            f"policy valid_until {policy.get('valid_until')!r} is in the past — expired "
            "(re-instantiate with a current validity window, or verify historically with an "
            "explicit --verification-time)" if _expired
            else f"policy valid until {policy.get('valid_until')!r}")
    _nyv = policy_not_yet_valid(policy, now=now)
    if _nyv is not None:
        add("policy:not_before", not _nyv,
            f"policy valid_from {policy.get('valid_from')!r} is in the future — not yet valid" if _nyv
            else f"policy valid from {policy.get('valid_from')!r}")

    # 1. schema version
    allowed_schemas = _as_list(policy.get("allowed_schema_versions"))
    if allowed_schemas:
        got = bundle.get("schema")
        # THE BUNDLE'S VALUES ARE WRITTEN BOUNDED (7.0.0, the first item by the owner's choice of 2026-11-22):
        # with `{got!r}` a schema, alg or hash_alg that is an integer of 701 digits raised ValueError out of
        # this verdict surface under the lowest int-to-str limit, and one of 5001 digits under the default.
        add("policy:schema_version", got in allowed_schemas,
            f"schema {render_safe(got)} not in allowed {render_safe(allowed_schemas, quote=False)}"
            if got not in allowed_schemas else f"schema {render_safe(got)} allowed")

    # 2. signature algorithm
    allowed_algs = _as_list(_as_dict(policy.get("signature")).get("allowed_algs"))
    if allowed_algs:
        got = sig.get("alg")
        add("policy:signature_alg", got in allowed_algs,
            f"alg {render_safe(got)} not in allowed {render_safe(allowed_algs, quote=False)}"
            if got not in allowed_algs else f"alg {render_safe(got)} allowed")

    # 3. issuer / signer — matched by PUBLIC KEY (kid is a hint only)
    allowed_issuers = _as_list(policy.get("allowed_issuers"))
    require_signer = bool(_as_dict(policy.get("signature")).get("require_expected_signer"))
    if allowed_issuers or require_signer:
        signer_key = sig.get("public_key_b64")
        # defense-in-depth (fix-review Finding 2): a low-order or non-canonical allowed_issuers key fails
        # the trust-anchor rule — never let it match, even if this policy dict skipped load_policy.
        allowed_keys = {i.get("public_key_b64") for i in allowed_issuers  # adversarial re-audit r5: non-dict element guard
                        if isinstance(i, dict) and not _pinned_key_forgeable(i.get("public_key_b64") or "")}
        matched = signer_key in allowed_keys and signer_key is not None
        if not allowed_issuers and require_signer:
            add("policy:signer_allowed", False,
                "require_expected_signer is set but allowed_issuers is empty — no signer can match (fail-closed)")
        else:
            add("policy:signer_allowed", matched,
                "signer public key is in allowed_issuers" if matched
                else "signer public key is NOT in allowed_issuers")

    # 4. merkle required hash alg
    mk_pol = _as_dict(policy.get("merkle"))
    required_hash = mk_pol.get("required_hash_alg")
    if required_hash is not None:
        got = _as_dict(bundle.get("merkle")).get("hash_alg")
        add("policy:merkle_hash_alg", got == required_hash,
            f"merkle.hash_alg {render_safe(got)} != required {render_safe(required_hash)}" if got != required_hash
            else f"merkle.hash_alg {render_safe(got)} matches")

    root_authenticated = None

    # Addendum R6a-2 (`KRAXO-CLOUD-R6A-SIEBEN-P1-VOR-CRIT-JSON-01`, Z309): a root is AUTHENTICATED for THIS
    # bundle only if the authentic result proved Merkle inclusion of this bundle's payload UNDER that exact
    # root. The stated root is not signed; a trusted_roots pin, an --expected-root, and a signed checkpoint
    # each authenticate a root's BYTES, but none is an inclusion proof for THIS bundle's data — so a copy that
    # relabels merkle.root_b64 to an authenticated foreign root (same signer and payload) must not pass. The
    # result records the root its merkle-inclusion check passed under (``verified_inclusion_root``, origin-
    # covered, set only on a passing signature AND a passing inclusion); every root-authentication path below
    # requires the stated root to equal it.
    _vir = getattr(result, "verified_inclusion_root", None)
    # 6.2.1 R6b-1/R6b-2 (Z309): an equal root does not name one inclusion. The same root holds under another
    # leaf index or another audit path, and a checkpoint for (root, tree_size) says nothing about either, so
    # the result's inclusion verdict is adopted only for the inclusion context it verified: the digest of this
    # bundle's stated (hash_alg, leaf_index, tree_size, inclusion_proof_b64, root_b64) must equal the
    # origin-covered digest the result recorded. A context that does not decode has no digest and is not proved.
    _vic = getattr(result, "verified_inclusion_context", None)
    _stated_mk = _as_dict(bundle.get("merkle"))
    try:
        _stated_proof = [decode_b64(p) for p in _stated_mk.get("inclusion_proof_b64")] \
            if isinstance(_stated_mk.get("inclusion_proof_b64"), list) else None
        _stated_root = decode_b64(_stated_mk.get("root_b64")) \
            if isinstance(_stated_mk.get("root_b64"), str) else None
    except (ValueError, TypeError):
        _stated_proof, _stated_root = None, None
    _stated_context = _inclusion_context_digest(
        _stated_mk.get("hash_alg"), _stated_mk.get("leaf_index"), _stated_mk.get("tree_size"),
        _stated_proof, _stated_root)
    _context_proved = (isinstance(_vic, (bytes, bytearray)) and isinstance(_stated_context, bytes)
                       and hmac.compare_digest(bytes(_vic), _stated_context))

    def _proved_inclusion_under(stated: bytes) -> bool:
        return (isinstance(_vir, (bytes, bytearray)) and bool(stated)
                and hmac.compare_digest(bytes(_vir), stated) and _context_proved)

    # 4b. A-P0-1 §5: trusted CHECKPOINTS — root and tree size authenticated ATOMICALLY from one signed
    # source. A naked root pin (4c) can never tell a (index, tree_size) relabel apart (the relabelled
    # proof carries the SAME root); only a match of BOTH fields against ONE authenticated checkpoint sets
    # tree_context_authenticated. Evaluated BEFORE 4c (Lens-6 review) so a matching checkpoint — which
    # cryptographically authenticates the root, strictly stronger than a trusted_roots byte-pin — also
    # satisfies a belt-and-suspenders require_authenticated_root. Non-empty trusted_checkpoints ENFORCE
    # on their own, exactly like trusted_roots.
    tree_context_authenticated = None
    checkpoint_authenticity = None
    _cp_matched = False
    trusted_checkpoints = _as_list(mk_pol.get("trusted_checkpoints"))
    if trusted_checkpoints:
        stated_root_b64 = _as_dict(bundle.get("merkle")).get("root_b64")
        try:
            stated_root = decode_b64(stated_root_b64) \
                if isinstance(stated_root_b64, str) else b""
        except (ValueError, TypeError):
            stated_root = b""
        stated_size = _as_dict(bundle.get("merkle")).get("tree_size")
        matched = False
        reasons: list = []
        for i, entry in enumerate(trusted_checkpoints):
            cp_ok, cp_reason = _authenticate_trusted_checkpoint(entry, now=now)
            if not cp_ok:
                reasons.append(f"[{i}] {cp_reason}")
                continue
            try:
                entry_root = decode_b64(entry["root"])
            except (ValueError, TypeError):
                reasons.append(f"[{i}] pinned root is not decodable")   # load_policy prevents this
                continue
            root_match = bool(stated_root) and hmac.compare_digest(stated_root, entry_root)
            size_match = stated_size == entry["treeSize"] and not isinstance(stated_size, bool)
            if root_match and size_match:
                matched = True
                break
            # STATIC reason (no root_match/size_match interpolation): both derive from the checkpoint
            # entry (key-adjacent input), so echoing them into the operator-facing POLICY log is flagged
            # py/clear-text-logging-sensitive-data (CodeQL). The message stays informative without the
            # entry-derived booleans.
            reasons.append(f"[{i}] authenticated checkpoint does not match this bundle's "
                           "(root, tree_size) — an atomic pair, a partial match is a substitution signal")
        # checkpoint_authenticity reports whether a checkpoint authenticated AND MATCHED this bundle —
        # NOT merely that some pinned checkpoint's signature verified (Lens-3/4 review: a verified but
        # NON-matching checkpoint must not read PASS, else rootTrustLevel would overclaim CHECKPOINT).
        # 6.2.1 R6b-1/R6b-2 (Z309): a checkpoint authenticates (root, tree_size), not an inclusion. The match
        # counts for THIS bundle only when the authentic result proved inclusion of its payload in exactly the
        # stated context (leaf index, tree size, audit path, root); otherwise the check, the tree-context field
        # and checkpoint_authenticity stay negative, also under a checkpoint-only policy.
        proved = matched and _proved_inclusion_under(stated_root)
        checkpoint_authenticity = "PASS" if proved else "FAIL"
        tree_context_authenticated = proved
        _cp_matched = matched
        add("policy:trusted_checkpoint", proved,
            "stated (root, tree_size) atomically authenticated by a pinned signed checkpoint, and the result "
            "proved this bundle's inclusion in exactly that context" if proved
            else "a pinned signed checkpoint authenticates the stated (root, tree_size), but the verification "
                 "result did not prove this bundle's inclusion in that context (leaf index, tree size, audit "
                 "path, root); a checkpoint authenticates a root, not an inclusion" if matched
            else "no pinned trusted checkpoint atomically authenticates this bundle's "
                 f"(root, tree_size): {'; '.join(reasons) or 'no entries'}")
        if matched:
            # R6a-2: the checkpoint authenticates the root BYTES, but this bundle's payload is authenticated
            # under it only if the authentic result proved inclusion under exactly this stated root (6.2.1:
            # and in exactly the stated inclusion context).
            root_authenticated = proved

    # 4c. merkle root AUTHENTICATION (P0-A §6.2): the stated root is not signed, so a coherent one-leaf
    # rewrap re-anchors the same payload under a different root. Require the root be authenticated —
    # either the relying party supplied a matching --expected-root (a passing root-authenticity check
    # ran in verify_bundle) OR the stated root is one of the policy's trusted_roots (compared by BYTES;
    # a malformed trusted entry never matches, fail-closed) OR a pinned checkpoint matched (4b, above).
    # ``root_authenticated`` is surfaced so the CLI can fold it into the structured rootAuthenticity
    # verdict even when no --expected-root was given.
    require_auth_root = bool(mk_pol.get("require_authenticated_root"))
    trusted_roots = _as_list(mk_pol.get("trusted_roots"))
    if require_auth_root or trusted_roots:
        stated_root_b64 = _as_dict(bundle.get("merkle")).get("root_b64")
        try:
            stated_root = decode_b64(stated_root_b64) if isinstance(stated_root_b64, str) else b""
        except (ValueError, TypeError):
            stated_root = b""
        ra_check = next((c for c in result.checks if c.name == "root-authenticity"), None)
        # Nachtrag 46b (`KRAXO-CLOUD-N46B-N48B-BINDUNG-NACH-REVIEW-01`, Z309): a positive root-authenticity
        # check is adopted ONLY for the root the result actually verified. The stated Merkle root is not signed,
        # so a bundle re-anchoring the SAME payload under a DIFFERENT root (same signer + payload digest, which
        # the N46 binding alone accepts) would otherwise inherit an old positive verdict. Require the result's
        # recorded verified_merkle_root to equal THIS bundle's stated root.
        _vmr = getattr(result, "verified_merkle_root", None)
        via_expected = (ra_check is not None and ra_check.ok is True
                        and isinstance(_vmr, (bytes, bytearray)) and bool(stated_root)
                        and hmac.compare_digest(bytes(_vmr), stated_root))   # exact, as the crypto gate above
        via_trusted = False
        for tr in trusted_roots:
            try:
                cand = decode_b64(tr)
            except (ValueError, TypeError):
                continue   # a malformed trusted_root never matches (fail-closed)
            if stated_root and hmac.compare_digest(stated_root, cand):
                via_trusted = True
                break
        # A matching checkpoint (4b) authenticates the root too (Lens-6 review): a belt-and-suspenders
        # require_authenticated_root + trusted_checkpoints config must not fail closed on a real match.
        # R6a-2: whichever path authenticates the root's bytes, the authentic result must also have proved
        # inclusion of THIS bundle's payload under exactly that stated root (a pin is no inclusion proof).
        root_authenticated = bool((via_expected or via_trusted or _cp_matched)
                                  and _proved_inclusion_under(stated_root))
        # A non-empty trusted_roots ENFORCES on its own (not only when require_authenticated_root is set):
        # listing the roots you trust means the stated root MUST be one of them, else a policy that pins
        # trusted_roots but forgets the boolean would silently pass a foreign root (fail-open footgun,
        # 6-lens review 2026-07-12). explain_policy lists both, so explain⟺enforce parity holds.
        add("policy:authenticated_root", root_authenticated,
            "stated root authenticated (matches --expected-root, a trusted_roots entry, or a pinned "
            "checkpoint)" if root_authenticated
            else "policy requires an AUTHENTICATED merkle root, but the stated root matches neither "
                 "--expected-root nor any trusted_roots entry nor a pinned checkpoint (coherent-rewrap "
                 "guard, fail-closed)")

    # 5. SD-JWT / KB-JWT policy. On the CLI path the aud VALUE was already bound by verify_bundle (the CLI passed the
    #    reconciled effective aud); this function applies it itself as well (5a), so a library caller is bound too.
    sdj = _as_dict(policy.get("sd_jwt"))
    sd = bundle.get("sd_jwt_vc")
    # Nachtrag 44: the bundle's own signing key is required so _sd_jwt_issuer_trusted can tie the SD-JWT's
    # verifying key to the bundle signer on the payload-binding path (the same binding decode_eval_claim makes).
    # Nachtrag 46 (Z309, 6.2.0, F2): take that signer from the RESULT, not re-decoded from the bundle. The
    # binding gate above already proved result.verified_signer_pub equals this bundle's signer, and the result is
    # the authenticated source (set only on a passing signature), so a claimed-but-unverified bundle key can
    # never reach the binding path.
    _signer_pub = bytes(cast(bytes, _result_signer))   # Nachtrag 46c: non-None here, proven by the binding gate above; cast is a runtime no-op
    kb = None
    if isinstance(sd, dict) and isinstance(sd.get("compact"), str):
        kb = verify_key_binding(sd["compact"])   # read aud/nonce/iat/present (value binding done in verify_bundle)
    # 5.0 The issuer pin is a rule of its own (6.6.1). In 6.6.0 the pin was read only by the rules that trust a
    # value of the SD-JWT (expected_vct, require_nonce, expected_aud and a key binding verdict), so a policy that
    # pinned an issuer and set none of them, or only require_key_binding_when_cnf_present, passed for an SD-JWT
    # without cnf that anyone had signed with a key of their own and named in sd_jwt_vc.issuer_public_key_b64
    # (measured on 2026-11-23: policy_ok True for the pin alone and beside the key binding rule). A relying party
    # that pins an issuer key means that key: where the bundle carries an SD-JWT, the key that verified it must
    # be the pin. The decision is the shared one (`_sd_jwt_issuer_trusted`), which a set pin decides alone. A
    # bundle without an SD-JWT gives the pin nothing to judge.
    if sdj.get("issuer_key_pin") is not None and isinstance(sd, dict):
        pinned, pin_detail = _sd_jwt_issuer_trusted(sd, result, sdj, bundle_signer_pub=_signer_pub)
        add("policy:sd_jwt_issuer_pinned", pinned,
            "the SD-JWT issuer key is the pinned issuer key" if pinned
            else f"policy pins an SD-JWT issuer key, but {pin_detail} (fail-closed)")
    if sdj.get("require_key_binding_when_cnf_present"):
        # verify_bundle already fails closed on a cnf-bound SD-JWT without a KB-JWT; reflect it here so
        # the policy states the requirement explicitly. The crypto result's sd-jwt-key-binding check is
        # authoritative when present.
        kb_check = next((c for c in result.checks if c.name == "sd-jwt-key-binding"), None)
        if kb_check is not None:
            # Nachtrag 36 (the class): a verified key binding is only meaningful when the issuer is trusted. The
            # cnf holder key the KB-JWT proves possession of lives in the issuer-signed SD-JWT payload, whose
            # verifying key is attacker-chosen (outside the signed bundle) — so a "verified key binding" from an
            # untrusted self-signed SD-JWT binds an attacker-chosen holder key and must fail closed.
            kb_trusted, kb_trust_detail = _sd_jwt_issuer_trusted(sd, result, sdj, bundle_signer_pub=_signer_pub)
            if kb_check.ok is not True:
                add("policy:key_binding_present", False, f"key binding failed: {kb_check.detail}")
            elif not kb_trusted:
                add("policy:key_binding_present", False,
                    f"a KB-JWT verified, but {kb_trust_detail} — the cnf holder key is then attacker-chosen, so "
                    "the key binding proves nothing (fail-closed)")
            else:
                add("policy:key_binding_present", True, "key binding verified under a trusted issuer")
        elif kb is not None and kb.get("present"):
            # a KB-shaped segment IS attached but no crypto verdict exists for it (no cnf AND no issuer
            # key → sd-jwt-key-binding was never run). An UNVERIFIED KB is not an acceptable "key
            # binding present" → fail closed (verify-lens L1, the previously missing else branch).
            add("policy:key_binding_present", False,
                "a KB-JWT segment is attached but its issuer signature was never verified — cannot "
                "confirm key binding (fail-closed; supply sd_jwt_vc.issuer_public_key_b64)")
        else:
            # No key-binding line in the crypto result and no KB attached. "No cnf holder key bound" is said only
            # of a payload that was read and binds none: the question the bundle asks (_holder_binding_asked),
            # asked here again. verify_bundle fails a bundle whose SD-JWT binds a holder key and carries no KB-JWT
            # before a policy judges it; until 6.6.1 this branch rested on that alone and read no `cnf`.
            from .bundle import _holder_binding_asked  # noqa: PLC0415
            if sd is None:
                asked: Union[str, None] = "no-sd-jwt"
            elif isinstance(sd, dict) and isinstance(sd.get("compact"), str):
                asked = _holder_binding_asked(split_key_binding(sd["compact"])[0])
            else:
                asked = "unreadable"
            if asked == "no-sd-jwt":
                add("policy:key_binding_present", True, "the bundle carries no SD-JWT; KB not required")
            elif asked is None:
                add("policy:key_binding_present", True, "no cnf holder key bound; KB not required")
            else:
                add("policy:key_binding_present", False,
                    "the SD-JWT binds a holder key (cnf), or one cannot be ruled out, and the crypto result "
                    "carries no verified key binding (fail-closed)")
    if sdj.get("require_nonce"):
        # A nonce only means anything when it comes from a VERIFIED key binding (verify-lens L1/L2,
        # HIGH): reading kb["nonce"] straight from an unauthenticated/unsigned KB-JWT was a false PASS.
        # Gate on the authoritative crypto verdict (the sd-jwt-key-binding check's .ok); no verified KB
        # → fail closed (an unauthenticated nonce provides no replay protection). This enforces the
        # PRESENCE of a nonce in a verified KB-JWT; binding the nonce VALUE to this transaction still
        # requires --nonce (RFC 9901 challenge, exactly like --aud) — see docs/TRUST_ANCHORS.md.
        kb_check = next((c for c in result.checks if c.name == "sd-jwt-key-binding"), None)
        # Nachtrag 36 (the class): a nonce is only replay protection when it comes from a KB-JWT under a TRUSTED
        # issuer. Under an untrusted self-signed SD-JWT the attacker chose the cnf and signed the KB-JWT, so its
        # nonce is attacker-written and binds nothing — require issuer trust alongside the crypto verdict.
        kb_trusted, _kb_trust_detail = _sd_jwt_issuer_trusted(sd, result, sdj, bundle_signer_pub=_signer_pub)
        verified_nonce = bool(kb_trusted and kb_check is not None and kb_check.ok is True and kb and kb.get("nonce"))
        add("policy:nonce_present", verified_nonce,
            "a verified KB-JWT under a trusted issuer carries a nonce" if verified_nonce
            else "policy requires a nonce from a VERIFIED key binding under a TRUSTED issuer, but none is present "
                 "(fail-closed: an unauthenticated or untrusted-issuer nonce provides no replay protection)")

    # 5a. sd_jwt.expected_aud, APPLIED HERE. Deep gate run 7 at 1a3cd672 (L3-620v7-T18-EVALUATE-POLICY-EXPECTED-AUD-
    # UNAPPLIED-01, three of three jurors P1): the contract of this function (`ANGEWANDTE_REGELN["evaluate_policy"]`)
    # lists the rule, so `_regelfehler` does not refuse it, and this body never read it. The CLI binds the audience
    # through `verify_bundle(expected_aud=...)`, but a library caller who verified with `verify_bundle(bundle)` and
    # handed the policy here got policy_ok True for a KB-JWT bound to another audience (measured, and the same at
    # v6.1.0). The rule is applied the way `verify_bundle(expected_aud=...)` applies it: the audience counts only from
    # a key binding whose verification passed, and it must equal the policy's value; without one it fails closed.
    expected_aud = sdj.get("expected_aud")
    if expected_aud is not None:
        kb_check = next((c for c in result.checks if c.name == "sd-jwt-key-binding"), None)
        compact = sd.get("compact") if isinstance(sd, dict) else None
        # Nachtrag 36 (the class): the KB-JWT audience is only a binding target when it comes from a KB-JWT under
        # a TRUSTED issuer; an untrusted self-signed SD-JWT's KB-JWT carries an attacker-chosen aud.
        aud_trusted, _aud_trust_detail = _sd_jwt_issuer_trusted(sd, result, sdj, bundle_signer_pub=_signer_pub)
        if kb_check is None or kb_check.ok is not True or not isinstance(compact, str) or not aud_trusted:
            add("policy:expected_aud", False,
                f"policy requires the KB-JWT audience {_nennen(expected_aud)} from a VERIFIED key binding under a "
                "TRUSTED issuer, but none verified (fail-closed: an audience not bound by a verified key binding "
                "under a trusted issuer binds nothing)")
        else:
            gebunden = verify_key_binding(compact, expected_aud=expected_aud)
            aud_ok = gebunden.get("ok") is True
            add("policy:expected_aud", aud_ok,
                f"KB-JWT audience equals the policy's expected_aud {_nennen(expected_aud)}" if aud_ok
                else f"KB-JWT audience {_nennen(gebunden.get('aud'))} is not the policy's expected_aud "
                     f"{_nennen(expected_aud)} (fail-closed)")

    # 5b. Finding 20 / issue #27 (PB-2026-07-15): sd_jwt.expected_vct — the RP verifier flag issue #27's
    # item 3 asked for. Mirrors nonce_present's "verified vs. merely present" discipline (the doc's own
    # framing of what a same-PR trust-policy change would need to get right): the vct claim lives inside
    # the ISSUER-SIGNED JWT payload, so it is trustworthy ONLY once sd-jwt-issuer-signature actually
    # verified (an unverified vct proves nothing an attacker could not have written themselves) — gated
    # on the authoritative crypto verdict in result.checks, exactly like policy:key_binding_present /
    # policy:nonce_present above, never re-derived from an unauthenticated re-parse.
    expected_vct = sdj.get("expected_vct")
    if expected_vct is not None:
        # Nachtrag 32 (the Critical) closed this at expected_vct; Nachtrag 36 moves the same test into the shared
        # _sd_jwt_issuer_trusted helper so every issuer-trusting sd_jwt rule applies it identically. A valid issuer
        # signature is NOT enough: the verifying key (sd_jwt_vc.issuer_public_key_b64) is supplied outside the
        # bundle's signed payload, so the vct is trustworthy only under a matching sd_jwt.issuer_key_pin or an
        # SD-JWT bound to the signed payload. The identity check (sd-jwt-issuer-identity) is NOT a substitute: it
        # binds the key to a DISCLOSED issuer claim that is itself attacker-chosen.
        pin = sdj.get("issuer_key_pin")
        trusted, trust_detail = _sd_jwt_issuer_trusted(sd, result, sdj, bundle_signer_pub=_signer_pub)
        if not trusted:
            add("policy:expected_vct", False,
                f"policy requires a specific vct but {trust_detail} (fail-closed)")
        else:
            from .sdjwt_issue import _jwt_payload as _sd_issuer_payload  # noqa: PLC0415
            # evaluate_policy is a public function a caller may invoke with a hand-built `result` that
            # does not actually derive from `verify_bundle(bundle)` (see test_evaluate_policy_gates_
            # on_crypto_itself) — never assume `bundle["sd_jwt_vc"]["compact"]` is a string just because
            # sig_check.ok says True; guard the type here too before calling a str-only helper.
            _compact = sd.get("compact") if isinstance(sd, dict) else None
            if isinstance(_compact, str):
                try:
                    _issuer_payload = _sd_issuer_payload(_compact)
                except (ProofBundleError, ValueError, KeyError, IndexError):
                    # F12-style fail-closed: a duplicate-key or malformed issuer payload cannot yield a
                    # trustworthy vct → treat as absent, never a raw traceback out of the policy layer.
                    _issuer_payload = {}
            else:
                _issuer_payload = {}
            got_vct = _issuer_payload.get("vct") if isinstance(_issuer_payload, dict) else None
            vct_ok = got_vct == expected_vct
            add("policy:expected_vct", vct_ok,
                f"vct {got_vct!r} matches expected {expected_vct!r} (issuer key "
                f"{'pinned' if pin is not None else 'bound to the signed payload'})" if vct_ok
                else f"vct {got_vct!r} does not match policy's expected_vct {expected_vct!r} "
                     "(fail-closed)")

    # 6. status — verify --policy v0.1 has NO status-snapshot input, so an ENABLED status requirement
    #    cannot be evaluated here. Fail closed rather than silently pass (the honest boundary).
    status = _as_dict(policy.get("status"))
    if status.get("reject_self_issued") or _as_list(status.get("allowed_status_authorities")):
        add("policy:status", False,
            "policy enables a status requirement, but verify --policy (v0.1) has no status-snapshot "
            "input — evaluate revocation separately with verify_status_snapshot (fail-closed)")

    # 7. assurance + freshness — only meaningful for an issuer-bound eval receipt. Decode once.
    # NOTE (No-Overclaim, 6-lens review): despite the RFC-9901-evoking name, `sd_jwt.max_iat_age_seconds`
    # bounds the EVAL CLAIM's own `timestamp` (via check_freshness below), NOT the KB-JWT `iat`. It does
    # NOT give KB-JWT presentation-replay freshness (kbjwt.py carries no clock-based iat window); a
    # captured KB-JWT presentation still replays as long as the underlying claim is within this age.
    # explain_policy() labels it "eval claim freshness" for exactly this reason.
    asr = _as_dict(policy.get("assurance"))
    max_age = sdj.get("max_iat_age_seconds")
    needs_claim = (asr.get("minimum_level") is not None
                   or asr.get("reject_self_attested_without_prereg") or max_age is not None)
    if needs_claim:
        claim = decode_eval_claim(bundle)
        if claim is None:
            add("policy:assurance", False,
                "policy constrains assurance/freshness but the bundle is not a valid issuer-bound eval receipt")
        else:
            min_level = asr.get("minimum_level")
            if min_level is not None:
                got_level = claim.get("assurance_level")
                ok = (got_level in ASSURANCE_LEVELS
                      and ASSURANCE_LEVELS.index(got_level) >= ASSURANCE_LEVELS.index(min_level))
                add("policy:assurance_min_level", ok,
                    f"assurance_level {got_level!r} below minimum {min_level!r}" if not ok
                    else f"assurance_level {got_level!r} meets minimum {min_level!r}")
            if asr.get("reject_self_attested_without_prereg"):
                weak = (claim.get("assurance_level") == "self_attested" and not claim.get("prereg_sha256"))
                add("policy:assurance_prereg", not weak,
                    "self_attested without prereg_sha256 (weakest, rejected by policy)" if weak
                    else "assurance/pre-registration acceptable")
            if (isinstance(max_age, int) and not isinstance(max_age, bool)
                    and not int_magnitude_ok(max_age)):
                # An age bound past the integer budget is no bound this evaluator judges, and
                # `check_freshness` would write it in decimal in its reason, which raised ValueError
                # for `10**5000` out of this verdict surface. load_policy refuses such a value too.
                add("policy:freshness", False,
                    f"sd_jwt.max_iat_age_seconds is {render_safe(max_age)}, past the integer "
                    "budget — freshness not judged (fail-closed)")
            elif max_age is not None:
                fresh = check_freshness(claim, max_age_seconds=max_age, now=now)
                add("policy:freshness", bool(fresh.get("fresh")),
                    fresh.get("reason", ""))

    policy_ok = all(c["ok"] for c in checks)
    reason = "" if policy_ok else next((c["detail"] for c in checks if not c["ok"]), "policy not satisfied")
    return {"policy_ok": policy_ok, "checks": checks, "reason": reason,
            "root_authenticated": root_authenticated,
            # A-P0-1: True/False only when trusted_checkpoints were pinned (enforced), else None.
            "tree_context_authenticated": tree_context_authenticated,
            "checkpoint_authenticity": checkpoint_authenticity}


# ── WP-TP1: explain / lint / vacuous-pass warning ────────────────────────────

@_ein_stand
def explain_policy(policy: dict) -> list:
    """Human-readable list of the EFFECTIVE pins a (already load_policy-validated) policy makes.

    One line per active constraint; an empty list means the policy pins nothing (see
    :func:`lint_policy` — such a policy is wirkungslos and `POLICY: OK` under it attributes the
    bytes to nobody). The policy is read once, into the plain copy of what it stores (round 12)."""
    policy = _gelesene_richtlinie(policy)
    lines: list = []
    # A-P0-4/A-P0-2: purpose, lifecycle and the raw-template flag are ENFORCED by evaluate_policy (exit
    # 3), so explain MUST list them (explain⟺enforce parity — else lint calls a policy vacuous that
    # verify FAILs, Lens-2 review).
    if policy.get("requiresIdentityOverlay") is True:
        lines.append("raw template (requiresIdentityOverlay:true) — must be instantiated (policy:not_template)")
    if policy.get("policyPurpose") is not None:
        lines.append(f"policyPurpose == {render_safe(policy['policyPurpose'])} (wrong verifier path fails)")
    if policy.get("valid_from") is not None:
        lines.append(f"not valid before {render_safe(policy['valid_from'], quote=False)} (policy:not_before)")
    if policy.get("valid_until") is not None:
        lines.append(f"expires {render_safe(policy['valid_until'], quote=False)} (policy:not_expired)")
    if policy.get("allowed_schema_versions"):
        lines.append(f"schema version in {render_safe(policy['allowed_schema_versions'], quote=False)}")
    for issuer in _as_list(policy.get("allowed_issuers", [])):
        if not isinstance(issuer, dict):
            continue   # an entry that is no object pins nothing (load_policy refuses it); `.get` raised
        who = issuer.get("issuer") or issuer.get("kid") or "(unnamed)"
        key = issuer.get("public_key_b64", "")
        lines.append(f"issuer {render_safe(who, quote=False)}: public key pinned "
                     f"({render_text(key)[:12]}…)")
    sig = _as_dict(policy.get("signature"))
    if sig.get("allowed_algs"):
        lines.append(f"signature alg in {render_safe(sig['allowed_algs'], quote=False)}")
    if sig.get("require_expected_signer"):
        lines.append("signer MUST match an allowed_issuers entry (require_expected_signer)")
    mk = _as_dict(policy.get("merkle"))
    if mk.get("required_hash_alg") is not None:
        # evaluate_policy enforces this whenever it is not None (incl. an empty string), so explain
        # must list it too — otherwise lint calls the policy vacuous while verify actually FAILs it.
        lines.append(f"merkle.hash_alg == {render_safe(mk['required_hash_alg'])}")
    if mk.get("require_authenticated_root"):
        lines.append("merkle root MUST be authenticated (--expected-root or trusted_roots; coherent-rewrap guard)")
    if mk.get("trusted_roots"):
        lines.append(f"merkle root in trusted_roots ({len(mk['trusted_roots'])} pinned) — root BYTES "
                     "only, not tree context")
    if mk.get("trusted_checkpoints"):
        lines.append(f"(root, tree_size) atomically authenticated by a pinned signed checkpoint "
                     f"({len(mk['trusted_checkpoints'])} pinned; A-P0-1 tree-context guard)")
    sdj = _as_dict(policy.get("sd_jwt"))
    if sdj.get("require_key_binding_when_cnf_present"):
        lines.append("SD-JWT: key binding required when cnf present")
    if sdj.get("expected_aud") is not None:
        lines.append(f"SD-JWT: audience == {render_safe(sdj['expected_aud'])}")
    if sdj.get("require_nonce"):
        lines.append("SD-JWT: nonce required from a VERIFIED key binding")
    if sdj.get("issuer_key_pin") is not None:
        # Enforced on its own since 6.6.1, so it is listed on its own (explain and enforce agree).
        lines.append("SD-JWT: issuer key pinned, an SD-JWT verified under another key fails "
                     "(policy:sd_jwt_issuer_pinned)")
    if sdj.get("max_iat_age_seconds") is not None:
        # Bounded (`_nennen`): a huge int passes the loader and raised a raw ValueError here (int->str cap).
        lines.append(f"eval claim freshness <= {_nennen(sdj['max_iat_age_seconds'])}s")
    if sdj.get("expected_vct") is not None:
        if sdj.get("issuer_key_pin") is not None:
            lines.append(f"SD-JWT VC: vct == {sdj['expected_vct']!r} from the pinned issuer key "
                         f"{sdj['issuer_key_pin']!r} (Nachtrag 32: the verifying key is attacker-chosen unless "
                         "pinned)")
        else:
            lines.append(f"SD-JWT VC: vct == {sdj['expected_vct']!r} (only from an SD-JWT bound to the signed "
                         "payload; set sd_jwt.issuer_key_pin to trust a stand-alone issuer key — Nachtrag 32)")
    st = _as_dict(policy.get("status"))
    if st.get("reject_self_issued") or _as_list(st.get("allowed_status_authorities")):
        lines.append("status-list requirement declared (v0.1 verify has no snapshot input: fail-closed)")
    asr = _as_dict(policy.get("assurance"))
    if asr.get("minimum_level") is not None:
        lines.append(f"assurance_level >= {render_safe(asr['minimum_level'])}")
    if asr.get("reject_self_attested_without_prereg"):
        lines.append("self_attested without prereg_sha256 rejected")
    # WP3 (v2-audit): the anchors section is a REAL pin — the CLI (`_cmd_verify`) reads
    # policy["anchors"] to populate the --require-anchor / --anchor-target / --allow-pending gate
    # (exit 3 when unmet), but explain_policy previously never listed it: a policy whose ONLY pin was
    # `anchors.require_anchor` looked "wirkungslos" to `policy lint` (a false vacuous-policy verdict for
    # a pin `verify --policy` genuinely enforces). Listed here so explain/lint agree with what verify
    # actually gates on; evaluate_policy() itself is unchanged (the anchor gate lives in the CLI, not in
    # evaluate_policy, exactly as before).
    anc = _as_dict(policy.get("anchors"))
    req_anchor = anc.get("require_anchor")
    req_target = anc.get("require_anchor_target")
    if req_anchor is not None or req_target is not None:
        detail = f"type={render_safe(req_anchor)}" if req_anchor is not None else "any type"
        if req_target is not None:
            detail += f", target={render_safe(req_target)}"
        if anc.get("allow_pending"):
            detail += " (pending accepted)"
        lines.append(f"external time anchor required ({detail})")
    # relation/v0.1: the relations section is enforced by the decision, outcome and relation-statement verify paths
    # (a violation fails policy_ok, exit 3), each applying the rules `ANGEWANDTE_REGELN` names for it — listed here
    # for explain⟺enforce parity, same rule as anchors. (This said the outcome-path gate was a follow-up; outcome
    # verify applies the section since 3.6.0, WP-B.)
    rel = _as_dict(policy.get("relations"))
    if rel.get("require_relation_resolution"):
        lines.append("lineage relations must resolve (target attached + verified): "
                     + ", ".join(render_safe(r, quote=False)
                                 for r in _as_list(rel["require_relation_resolution"])))
    if rel.get("reject_superseded"):
        lines.append("superseded receipt rejected (an attached, verified successor blocks automation)")
    # reject_retracted (3.5.0, relation-statement standalone) is ENFORCED at exit-3 by the verify path
    # (relation_statement.py:296-301) — explain MUST list it too, else `policy lint` calls a policy whose
    # ONLY pin is reject_retracted vacuous while verify actually FAILs it (explain⟺enforce parity).
    if rel.get("reject_retracted"):
        lines.append("retracted receipt rejected (a verified relation-statement RETRACTS the target, "
                     "blocking continued automated use; applied by relation-statement verify only, and the "
                     "decision and outcome verify commands refuse a policy that sets it)")
    # WP-A / WP-A2: the two 3.4.0 pins — explain MUST list them (explain⟺enforce parity, same rule as
    # anchors); a policy whose ONLY pin was one of these must not read as wirkungslos in `policy lint`.
    rsig = _as_dict(rel.get("relation_signer"))
    for relname, rule in rsig.items():
        if isinstance(rule, dict) and rule.get("mode") == "pinned":
            lines.append(f"relation_signer[{render_safe(relname, quote=False)}]: successor issuer key "
                         f"pinned to a set of {len(_as_list(rule.get('keys')))} key(s)")
        elif isinstance(rule, dict) and rule.get("mode") == "same-key":
            lines.append(f"relation_signer[{render_safe(relname, quote=False)}]: successor issuer key MUST "
                         "equal the target's (same-key)")
    rtgt = _as_dict(rel.get("require_relation_target"))
    for relname, roots in rtgt.items():
        n = len(roots) if isinstance(roots, list) else 1
        lines.append(f"require_relation_target[{render_safe(relname, quote=False)}]: edge MUST resolve "
                     f"to one of {n} pinned parent root(s)")
    dr = _as_dict(policy.get("decision_receipt"))
    if dr:
        active = [k for k in dr if dr.get(k)]
        lines.append(f"decision_receipt section active ({len(active)} knob(s): "
                     f"{render_key_list(active)})")
    return lines


def _attributes_to_nobody(policy: dict) -> bool:
    """True iff the policy pins NO signer identity: no allowed_issuers AND no
    require_expected_signer (eval side) AND no trusted_decision_makers (decision side). Crypto OK
    under such a policy proves integrity by an UNKNOWN party — 'attribution to nobody'
    (docs/TRUST_ANCHORS.md's first row)."""
    # A list only: a value of another type pins nobody (the evaluators read it as empty and refuse it), and
    # bool() of it counted a string or a single object as a signer pin and suppressed this warning.
    has_issuers = bool(_as_list(policy.get("allowed_issuers")))
    # Exact True only: bool("false") counted a string as a signer pin and suppressed this warning.
    has_require = _as_dict(policy.get("signature")).get("require_expected_signer") is True
    has_dm = bool(_as_list(_as_dict(policy.get("decision_receipt")).get("trusted_decision_makers")))
    return not (has_issuers or has_require or has_dm)


@_ein_stand
def policy_warnings(policy: dict) -> list:
    """Non-fatal honesty warnings for a valid policy (surfaced by `verify` next to POLICY: OK)."""
    warnings: list = []
    if _attributes_to_nobody(policy):
        warnings.append(
            "attributes to nobody: the policy pins no signer (no allowed_issuers, no "
            "require_expected_signer) — POLICY: OK then proves integrity by an UNKNOWN party. "
            "Pin the expected issuer key(s).")
    return warnings


def _gelesene_richtlinie(policy):
    """A policy dict as the plain copy of what it stores (round 12), so the readers below judge what it
    holds and run none of its methods; a dict holding a value that is no JSON value is read as an
    empty policy, which pins nothing and is reported so. Any other JSON value is its plain copy, for
    the reader's own handling as before; a value of another type is PolicyError, so an object that
    claims to be a dict through ``__class__`` is never read through its own ``get``."""
    if not issubclass(type(policy), dict):
        try:
            return _pruefkopie(policy)
        except ValueError as exc:
            raise PolicyError(f"trust policy is not a JSON object: {exc}") from exc
    try:
        return _plain_for_jcs(policy, PolicyError)
    except PolicyError:
        return {}


@_ein_stand(aussen={"now": "uhr"})
def policy_expired(policy: dict, *, now=None) -> Union[bool, None]:
    """AP-2 §6.4: True iff the policy carries a ``valid_until`` in the PAST, False iff it carries one still
    in the future, None iff it carries none (nothing to expire). ``now`` is an aware datetime for tests
    (defaults to the current UTC time); an explicit ``now`` that is no datetime reads as expired, never as the
    current time. An unparseable value is treated as None here — load_policy already
    rejects a malformed ``valid_until`` fail-closed, so this projection never sees one from a loaded policy."""
    vu = policy.get("valid_until")
    if vu is None:
        return None
    parsed = _parse_iso_utc(vu)
    if parsed is None:
        return None
    # 6.2.1 ZT-02 (Z309): an explicit value is the caller's instant and is never replaced by the wall clock; one
    # that is no datetime (0, False, "") is a malformed clock and reads as expired (fail-closed).
    _uhr = _zeitpunkt_von(now)
    if _uhr is KEIN_ZEITPUNKT:
        return True
    current = _uhr if _uhr is not None else datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return current > parsed


@_ein_stand(aussen={"now": "uhr"})
def policy_not_yet_valid(policy: dict, *, now=None) -> Union[bool, None]:
    """A-P0-2 §6: True iff the policy carries a ``valid_from`` still in the FUTURE, False iff it
    carries one already reached, None iff it carries none. Mirrors :func:`policy_expired`; both are
    enforced inside the policy evaluation (POLICY: FAIL, exit 3), never only advisory."""
    vf = policy.get("valid_from")
    if vf is None:
        return None
    parsed = _parse_iso_utc(vf)
    if parsed is None:
        return None
    # 6.2.1 ZT-02 (Z309): as in policy_expired, a malformed explicit clock reads as not yet valid (fail-closed).
    _uhr = _zeitpunkt_von(now)
    if _uhr is KEIN_ZEITPUNKT:
        return True
    current = _uhr if _uhr is not None else datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return current < parsed


def _authenticate_trusted_checkpoint(entry: dict, *, now=None) -> tuple[bool, str]:
    """A-P0-1: authenticate ONE merkle.trusted_checkpoints[] entry. Returns (ok, reason).

    The (origin, treeSize, root) triple is reconstructed into the exact C2SP note text and the
    pinned signature is verified under the pinned ``checkpointSigner`` vkey — so tampering ANY of
    the three fields (origin substitution, size relabel, root swap) invalidates the signature.
    ``hashAlg`` must be the one algorithm of this format version and ``validUntil`` (when present)
    must not be in the past. Fail-closed: any parse/crypto error is (False, reason)."""
    # R7-3 (3.6.3 never-raise residual): a non-dict entry (the container is _as_list-coerced at the
    # call site but each element is never dict-guarded) reached ``entry.get('hashAlg')`` BEFORE the
    # try/except below and escaped as a raw AttributeError. Mirror load_policy's _require_dict —
    # fail-closed to a typed (False, reason), never a raw crash out of the evaluate layer.
    if not isinstance(entry, dict):
        return False, "trusted checkpoint entry not an object"
    from .checkpoint import checkpoint_note, verify_checkpoint  # noqa: PLC0415 — lazy, avoids import cycles
    # The returned reason strings are STATIC (no interpolation of `entry` field values): a
    # trusted_checkpoints entry carries `signature` + `checkpointSigner` key material, so echoing ANY
    # of its fields into a reason that reaches the operator-facing POLICY log is flagged
    # `py/clear-text-logging-sensitive-data` (CodeQL, HIGH) even for a non-secret field — and matches
    # the repo convention of never letting key-adjacent input flow into a clear-text log. The entry is
    # identified by its index in the caller's aggregate reason.
    if entry.get("hashAlg") != "sha256-rfc6962":
        return False, "unsupported checkpoint hashAlg (this format version authenticates " \
                      "sha256-rfc6962 trees only)"
    vu = entry.get("validUntil")
    if vu is not None:
        parsed = _parse_iso_utc(vu)
        # 6.2.1 ZT-02 (Z309): an explicit value is never replaced by the wall clock; one that is no datetime is a
        # malformed clock and the entry is not authenticated (fail-closed).
        _uhr = _zeitpunkt_von(now)
        if _uhr is KEIN_ZEITPUNKT:
            return False, "trusted checkpoint judged at a malformed evaluation time (now is no datetime)"
        current = _uhr if _uhr is not None else datetime.now(timezone.utc)
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        if parsed is not None and current > parsed:
            return False, "trusted checkpoint expired (validUntil is in the past)"
    try:
        root = decode_b64(entry["root"])
        keyname = entry["checkpointSigner"].split("+", 1)[0]
        note = checkpoint_note(entry["origin"], entry["treeSize"], root)
        signed_note = f"{note}\n— {keyname} {entry['signature']}\n"
        res = verify_checkpoint(signed_note, entry["checkpointSigner"])
    except ProofBundleError:
        return False, "trusted checkpoint does not authenticate (checkpoint note or signature rejected)"
    except (ValueError, TypeError, KeyError, AttributeError):
        # AttributeError (Lens-6 review): a non-string checkpointSigner (.split) in a raw dict that
        # bypassed load_policy must fail closed here, never escape as a traceback — the evaluate layer
        # stays robust for library callers who hand evaluate_policy an unvalidated policy dict. Static
        # reason (no exception text) so no entry-derived value flows to the operator log.
        return False, "trusted checkpoint is malformed (missing or invalid field)"
    if not res.get("ok"):
        return False, "trusted checkpoint signature does not verify under the pinned " \
                      "checkpointSigner (origin/size/root tamper or signer mismatch)"
    return True, "checkpoint signature verified"


@_ein_stand(aussen={"now": "uhr"})
def lint_policy(policy: dict, *, strict: bool = False, now=None) -> dict:
    """Lint a policy for WIRKUNGSLOSIGKEIT (vacuous pass), fail-closed style.

    Returns ``{ok, errors, warnings, pins}``. ``errors`` (lint failures, exit != 0 in the CLI):
    the policy makes NO effective pin at all — `evaluate_policy` would return ``policy_ok=True``
    with an EMPTY check list (``all([]) is True``), the exact vacuous-pass trap TP1 closes.
    ``strict`` additionally promotes the attributes-to-nobody warning to an error AND rejects a raw
    template used productively (AP-2 §6.4). ``now`` is threaded into the expiry check for tests.
    The policy is read once, into the plain copy of what it stores (round 12)."""
    policy = _gelesene_richtlinie(policy)
    # The evaluators' entry rule first, the loader's rule and message (hull, boolean fields, every other present
    # field): explain_policy reads the flags by their truth, so a string "false" counted as a pin, and it read a
    # field of another type as empty or failed on it (a list of ints in allowed_issuers raised AttributeError, a
    # bool in trusted_roots TypeError). A policy the rule refuses is a lint error, and no pin is read from it.
    try:
        _require_dict(policy, "trust policy")
        _huelle_pruefen(policy)
        _check_bool_fields(policy)
        _felder_pruefen(policy, schema_gate=False)
    except PolicyError as exc:
        return {"ok": False, "errors": [str(exc)],
                "warnings": policy_warnings(policy) if isinstance(policy, dict) else [], "pins": []}
    pins = explain_policy(policy)
    errors: list = []
    warnings = policy_warnings(policy)
    if not pins:
        errors.append(
            "policy pins nothing (only schema/policy_id): every verify would report POLICY: OK "
            "with zero checks evaluated — a vacuous pass, not a trust decision")
    # UNSATISFIABLE (six-lens review): require_expected_signer with no allowed_issuers can NEVER pass
    # (no signer key can match an empty list) — evaluate_policy fail-closes every verify to exit 3.
    # That is a policy bug, not a valid pin, so it is a lint ERROR (always, not just --strict).
    if _as_dict(policy.get("signature")).get("require_expected_signer") and not policy.get("allowed_issuers"):
        errors.append(
            "require_expected_signer is set but allowed_issuers is empty — unsatisfiable: no signer "
            "key can ever match, so every verify FAILs (exit 3). Add the expected issuer key(s).")
    # AP-2 §6.4: an EXPIRED policy is unsafe to depend on — a hard lint failure in BOTH modes (it is a
    # correctness/lifecycle failure, not a strictness preference). valid_until is a new additive field, so
    # no pre-existing policy is affected.
    if policy_expired(policy, now=now):
        errors.append(
            f"policy valid_until {policy.get('valid_until')!r} is in the past — expired, do not deploy "
            "(re-instantiate the template with a current validity window)")
    if strict:
        # A-P0-4 §8.3: in strict mode a policy MUST declare its purpose — an un-purposed policy is
        # usable on any verifier path, exactly the confusion the field exists to close.
        if policy.get("policyPurpose") is None:   # absent OR explicit null (Lens-4 F1)
            errors.append(
                "policyPurpose is missing — declare which verifier path this policy is for "
                f"(one of {list(POLICY_PURPOSES)}); required in strict mode")
        # AP-2 §6.4: a raw TEMPLATE must never back a productive automation decision. deploymentReady:false
        # (an un-instantiated template) and a still-set requiresIdentityOverlay:true (no identity overlay
        # applied) are both lint failures under --strict.
        if policy.get("deploymentReady") is False:
            errors.append(
                "deploymentReady:false — this is a raw trust-policy TEMPLATE, not a deployment-ready "
                "policy; instantiate it first (`proofbundle policy instantiate <name> …`)")
        if policy.get("requiresIdentityOverlay") is True and _attributes_to_nobody(policy):
            errors.append(
                "requiresIdentityOverlay:true but the policy pins no signer identity — a template used "
                "without its identity overlay; pin allowed_issuers (or trusted_decision_makers) first")
        errors.extend(warnings)
        warnings = []
    return {"ok": not errors, "errors": errors, "warnings": warnings, "pins": pins}
