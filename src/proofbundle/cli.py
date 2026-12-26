"""Command line interface: ``proofbundle`` verify / emit / emit-eval / show-eval."""

from __future__ import annotations

import argparse
import json
import sys

from . import SPEC_REVISION, __version__
from ._strict_json import loads_strict
from .budget import DEFAULT_BUDGET
from .bundle import SCHEMA, recompute_merkle_root_b64, verify_bundle
from .emit import emit_bundle, generate_signer, load_signer, save_signer
from .errors import BundleFormatError, ProofBundleError
from ._wire_b64 import decode_b64


def _read_capped(handle) -> str:
    """Bounded read of an already-open text handle. ``loads_strict`` caps nodes / int-length / depth, but
    only AFTER the whole file is in memory — an unbounded ``handle.read()`` on a huge or streaming file
    (e.g. ``/dev/zero``) can OOM the process first. Cap the read at the input_bytes budget so a
    pathological input maps to a clean exit-2 BundleFormatError instead of memory exhaustion (bug-hunt 3.6.2).
    """
    cap = DEFAULT_BUDGET.input_bytes
    data = handle.read(cap + 1)
    if len(data) > cap:
        raise BundleFormatError(f"input exceeds the {cap}-byte input_bytes budget (fail-closed)")
    return data


def _read_capped_bytes(handle) -> bytes:
    """Bytes-mode counterpart of :func:`_read_capped` for ``open(..., "rb")`` verify handles — same
    input_bytes cap so an ``rb`` read of a huge/streaming file cannot OOM the process (bug-hunt 3.6.2)."""
    cap = DEFAULT_BUDGET.input_bytes
    data = handle.read(cap + 1)
    if len(data) > cap:
        raise BundleFormatError(f"input exceeds the {cap}-byte input_bytes budget (fail-closed)")
    return data


def _open_input(path, *, binary: bool = False):
    """Open an UNTRUSTED input file after a stat-guard — the CLI counterpart of ``load_bundle``'s S_ISREG
    check (adversarial re-audit round 4). ``open()`` on a FIFO with no writer blocks FOREVER (a DoS hang the
    ``_read_capped`` cap cannot reach, because it never gets past ``open``), and ``/dev/zero`` is a device;
    ``os.stat`` reads metadata only and never blocks, so refuse anything that is not a regular file up front.
    The raised ``BundleFormatError`` is mapped to a clean exit 2 by ``main()``'s backstop. Use this for every
    untrusted verify INPUT read; operator OUTPUT files (``--out``) and the operator's own emit payloads do not
    need it (they are the operator's own destination/data, not hostile input).

    Review Runde 2, Framing Auflage A3 (2026-09-05): der Text-Zweig oeffnete bisher mit
    ``open(path, encoding="utf-8")`` — ``newline=None`` (der Vorgabewert) schaltet Pythons universelle
    Zeilenumwandlung EIN, die JEDES ``\\r\\n``/``\\r`` beim Lesen STILL zu ``\\n`` macht, und der fehlende
    ``errors=`` liess ein ungueltiges UTF-8-Byte mit einer rohen ``UnicodeDecodeError`` AN DIESER Stelle
    scheitern — BEVOR ``_split_signed_note`` je eine Zeile sieht. Beides ist genau die Klasse, die diese
    Lane schliesst: eine zweite, STILLE Drahtform derselben Datei, erzeugt an der DEKODIERSTELLE, nicht am
    Parser. Jetzt: ``newline=""`` erhaelt jedes ``\\r``/``\\r\\n`` byte-genau (JSON behandelt ``\\r`` ohnehin
    als unwesentlichen Zwischenraum, RFC 8259 — kein bestehender JSON-Verbraucher aendert sein Verhalten),
    und ``errors="surrogateescape"`` (der Python-eigene, verlustfreie Weg, beliebige Bytes durch einen
    ``str`` zu reichen, PEP 383) laesst ein ungueltiges Byte zu GENAU EINEM einsamen Surrogaten werden.
    ``_split_signed_note`` hat diesen Fall LAENGST typisiert vorgesehen (``_SURROGAT_RE``): das typisierte
    ``BundleFormatError`` des Parsers entscheidet jetzt, nicht mehr die Dekodierstelle davor. Roh-Bytes,
    nicht Zeichenketten, durch BEIDE CLI-Wege gemessen: ``tests/test_note_cli_transport_bytegenau.py``."""
    import os  # noqa: PLC0415
    import stat as _stat  # noqa: PLC0415
    if not isinstance(path, (str, bytes, os.PathLike)):
        raise BundleFormatError(f"input path must be a path, got {type(path).__name__} (fail-closed)")
    st = os.stat(path)   # metadata only — does not block on a FIFO, does not read a device
    if not _stat.S_ISREG(st.st_mode):
        raise BundleFormatError("input path is not a regular file (fail-closed: FIFO/device/socket refused)")
    if binary:
        return open(path, "rb")
    return open(path, encoding="utf-8", errors="surrogateescape", newline="")


# The honest "what => OK means / does not mean" block — surfaced in `verify --matrix` and always in
# `verify --json`. Verification proves authenticity + integrity of the bytes, never the truth of the
# result (see docs/NON_CLAIMS.md). Kept as data so the human text and the JSON say exactly the same thing.
VERIFY_MEANING = (
    "these exact bytes were signed by the stated Ed25519 key and are anchored unchanged in an "
    "RFC 6962 Merkle tree — authenticity and integrity of the claim")
VERIFY_NON_MEANING = (
    "NOT that the result is true, the eval well designed, the model safe/fair, or that the score "
    "generalizes (see NON_CLAIMS.md); and NOT when it happened, unless an external time anchor is present")

# WP-B2: the LIMITATIONS surfaced in the labelled verify block and the `limitations[]` JSON field.
# A list so 2.1 can append without breaking the single-string field; today it is the one meaning line.
VERIFY_LIMITATIONS = [VERIFY_NON_MEANING]


def _policy_line(policy_ok, reason: str = "") -> str:
    """The POLICY: … line / JSON reason (WP-B2). Without a supplied trust policy `verify` makes NO
    trust decision, so the human output MUST say so explicitly (NOT_EVALUATED) — never a bare OK that
    could be logged as a passed policy check. WP-B3 fills the OK / FAIL(<reason>) branches."""
    if policy_ok is None:
        return "NOT_EVALUATED (no trust policy supplied)"
    if policy_ok:
        return "OK"
    return f"FAIL ({reason})" if reason else "FAIL"


def _verify_exit_code(crypto_ok: bool, policy_ok, anchor_required_ok=None) -> int:
    """verify's exit-code contract (WP-B2; see ``proofbundle verify --help``): 0 = crypto OK and
    (policy satisfied OR none supplied) and (anchor requirement met OR none requested); 1 =
    crypto/verification failure; 3 = crypto OK but a supplied trust policy was NOT satisfied OR a
    ``--require-anchor`` requirement was NOT met. Malformed input (2) is returned earlier, before this
    is reached. `policy_ok` is None when no --policy was given; `anchor_required_ok` is None when no
    --require-anchor was given — both are relying-party gates layered OVER the crypto result, so a
    crypto failure (exit 1) always dominates. This pure function encodes every code so the contract is
    tested independently of the wiring."""
    if not crypto_ok:
        return 1
    if policy_ok is False or anchor_required_ok is False:
        return 3
    return 0


def _safe_line(s: str) -> str:
    """Neutralise control characters (newline, CR, tab, …) in an issuer-/policy-controlled string
    before it is printed on its own labelled line, so it can never forge additional
    CRYPTO:/POLICY:/ASSURANCE: lines (verify-lens L3, 2026-07-09). Defense-in-depth: the ASSURANCE
    value is already enum-restricted by decode_eval_claim and WP-B3's _policy_line(reason=…) will
    carry bundle-derived text — both go through here. Printable content is unchanged.

    RT-06 (deep gate 2026-09-05, L3-600-05/08): this is THE one writer discipline for every untrusted
    string on the human path — Check rows, show-eval fields, svr properties, stderr ERROR lines. A lone
    UTF-16 surrogate (a JSON ``\\ud800`` escape is valid UTF-8 on the wire and loads_strict yields the
    surrogate str) cannot be ENCODED to a strict utf-8 stdout at all: it is rendered in its escaped
    form ``\\ud800`` so the reader sees what was there and the process never dies in ``print``. Control
    characters keep becoming a space (terminal-injection neutralisation)."""
    out = []
    for ch in s:
        if ch.isprintable():
            out.append(ch)
        elif "\ud800" <= ch <= "\udfff":
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(" ")
    return "".join(out)


def _err(msg) -> None:
    """The ONE stderr writer for ``ERROR: …`` lines (RT-06). Exception texts on the CLI carry untrusted
    values (a schema string, an alg, a file's own content), so they go through ``_safe_line`` too: no
    control character forges a second line, no lone surrogate crashes the except handler itself."""
    print(f"ERROR: {_safe_line(str(msg))}", file=sys.stderr)


def _write_envelope(path: str, envelope: dict) -> None:
    """The ONE writer of a signed DSSE envelope: the bytes `dsse._written_text` gives, which `sign_envelope` held to
    the `input_bytes` bound of the readers before it signed (witness of the P2 fixes of 7.0.0, CLOUD-Z01-B1). The five
    commands that sign an envelope each wrote it with their own `json.dump`, and in text mode, where a platform may
    write every newline as two bytes; one writer in binary writes exactly the bytes that were measured."""
    from .dsse import _written_text  # noqa: PLC0415 - local, as this module's other dsse imports
    with open(path, "wb") as handle:
        handle.write(_written_text(envelope))


# The machine-readable field names of the verify --json single-field contract (WP-B2). Kept in ONE
# place so _error_verify_fields and _derive_verify_fields cannot drift (a test pins the union).
_VERIFY_NULLABLE_FIELDS = (
    "schema_ok", "signature_ok", "merkle_ok", "sd_jwt_ok", "sd_jwt_issuer_verified",
    "key_binding_ok", "audience_ok", "nonce_ok", "freshness_ok", "anchor_ok", "witness_ok",
    "status_ok", "assurance_policy_ok", "policy_ok", "assurance", "assurance_declared_by",
    "root_authenticity")


def _relations_regel(abschnitt: dict, eigene_aussage: bool) -> bool:
    """Whether a loaded ``relations`` section sets a rule the verify command applies (`_policy_ohne_abschnitt`).

    A rule is set by a ``require_relation_resolution`` that names a relation, a ``reject_superseded`` that is true, a
    ``relation_signer`` or ``require_relation_target`` that names a relation, and a ``reject_retracted`` that is true
    where the command judges a statement's own assertion (``relation-statement verify``, ``eigene_aussage``): the decision
    and outcome verify commands never apply it (`relation.evaluate_relations_policy`, "standalone-only"). Deep gate run 6
    at fda55f98, L3-620v6-T16-RELATIONS-RULE-NOT-APPLIED-01: a section holding only ``reject_retracted: true``, or only
    ``reject_superseded: false``, ``relation_signer: {}`` or ``require_relation_target: {}``, counted as held, and
    `outcome verify` printed POLICY: OK over an attached, verified retraction of its receipt."""
    from .canonical import _FEHLT, _feld_von  # noqa: PLC0415
    for name in ("require_relation_resolution", "relation_signer", "require_relation_target"):
        wert = _feld_von(abschnitt, name, _FEHLT)
        if wert is not _FEHLT and not ((type(wert) is list or type(wert) is dict) and not wert):
            return True
    if _feld_von(abschnitt, "reject_superseded", _FEHLT) is True:
        return True
    return eigene_aussage and _feld_von(abschnitt, "reject_retracted", _FEHLT) is True


def _policy_ohne_abschnitt(policy: dict, abschnitte: tuple, eigene_aussage: bool = False) -> bool:
    """True when a loaded ``--policy`` holds none of the sections this command evaluates, or holds them with nothing
    in them that applies.

    A FILE WHOSE CONTENT READS AS ABSENT, ONE LEVEL DOWN (verify lane V3 on 6d674973, the class of
    L3-620v5-T14-ANCHORS-NULL-FILE-01). A valid policy with no section for this command, the packaged eval
    template for instance, was loaded and then not evaluated, and `decision verify`, `outcome verify` and
    `relation-statement verify` ended with exit 0 and output byte-identical to a call without `--policy`
    (measured at d388ed3d and at both tags). A relying party who names a policy asked for it to be applied,
    so such a file is refused like the empty value. A section the policy holds as null counts as held: the
    gate refuses it with its own code.

    WHAT COUNTS AS HELD, section by section (verify lanes V4, V5 and V6 on 8f2fa980). ``decision_receipt`` counts
    when present: its default rules apply to an empty section too (``allow_raw_inputs``). ``relations`` counts when
    it holds a key: each of its rules is one the policy sets, so ``{}`` sets none, and `decision verify` under it
    ended byte-identical to a verify without the policy. ``anchors`` counts when it gives trust material for the
    anchors of ``--anchors`` (`policy.policy_anchor_trust`), the only part of it these commands read; a policy with
    only that section confirmed an anchor at d388ed3d, and the first form of this refusal refused it."""
    from .canonical import _FEHLT, _feld_von  # noqa: PLC0415
    from .policy import policy_anchor_trust  # noqa: PLC0415
    for name in abschnitte:
        wert = _feld_von(policy, name, _FEHLT)
        if wert is _FEHLT:
            continue
        if name == "relations" and type(wert) is dict and not _relations_regel(wert, eigene_aussage):
            continue
        if name == "anchors" and not policy_anchor_trust(policy):
            continue
        return False
    return True


def _statement_crypto_line(result: dict) -> str:
    """The CRYPTO line of `decision verify`, `outcome verify` and `relation-statement verify`.

    `crypto_ok` is None when the library refused the envelope before any signature was checked
    (`dsse._verify_and_load`: a payload that does not decode as base64, a payloadType or signatures
    member of the wrong form, an envelope that is no object). No signature failed then, so the line
    does not say FAIL; the command ends such a run as malformed input, exit 2 (vector F95 of the
    audit decision receipts draft, a payload without its base64 padding)."""
    if result["crypto_ok"] is None:
        return "CRYPTO: NOT_EVALUATED (the envelope is malformed; no signature was checked)"
    if not result["crypto_ok"]:
        from . import dsse  # noqa: PLC0415
        _grund = dsse._no_check_reason(result["errors"])
        if _grund is not None:
            return f"CRYPTO: FAIL (no signature was checked: {_grund})"
    return f"CRYPTO: {'OK' if result['crypto_ok'] else 'FAIL'}"


def _error_verify_fields(error: str) -> dict:
    """The stable single-field contract on the malformed-input (exit 2) path (verify-lens L2,
    2026-07-09): crypto could not even be evaluated, so crypto_ok is False and every check field is
    null. Keeps `verify --json`'s field set stable so an integrator can always read e.g. crypto_ok
    without a KeyError on the error path."""
    fields: dict[str, object] = {k: None for k in _VERIFY_NULLABLE_FIELDS}
    fields["crypto_ok"] = False
    fields["warnings"] = [error]
    fields["limitations"] = list(VERIFY_LIMITATIONS)
    return fields


def _assurance_from_bundle(bundle) -> str | None:
    """Best-effort, VERBATIM read of an eval receipt's signed `assurance_level` for the ASSURANCE line
    (WP-B2) — displayed as-is, never interpreted, never a trust decision. Only attempted for a bundle
    that cryptographically decodes as an issuer-bound eval receipt (`decode_eval_claim` re-checks the
    Ed25519 + issuer binding); a plain emit bundle or anything undecodable yields None → the CLI shows
    `ASSURANCE: n/a`. Fail-safe: any error returns None, never a traceback (this is display, not a
    verification step — the crypto verdict already came from verify_bundle)."""
    try:
        from .evalclaim import DEFAULT_ASSURANCE, decode_eval_claim  # noqa: PLC0415
        claim = decode_eval_claim(bundle)
        if claim is None:
            return None
        return claim.get("assurance_level", DEFAULT_ASSURANCE)
    except Exception:  # noqa: BLE001 — display best-effort, never fatal
        return None


def _derive_verify_fields(result, *, aud_requested: bool, nonce_requested: bool,
                          assurance, policy_ok) -> dict:
    """Derive the stable, machine-readable single-field contract (WP-B2) from the core
    VerificationResult. A field for a check that did NOT run in the offline core `verify` path
    (freshness/anchor/witness/status/assurance-policy — those live in separate subcommands or the
    WP-B3 policy layer) is `None` (not applicable), NEVER silently `True`. Field names mirror the
    SPEC/CLI vocabulary so integrators can key off them stably across releases."""
    by_name = {c.name: c.ok for c in result.checks}
    warnings = [f"{c.name}: {c.detail}" for c in result.checks if not c.ok]

    # sd_jwt_ok is fail-closed against the "reading OK as truth" trap (verify-lens L1/L2, 2026-07-09;
    # WP-C1/C2, 2026-07-11): `sd_jwt_vc` lives OUTSIDE payload_b64, so the Ed25519 signature does NOT cover
    # it — only the SD-JWT's ISSUER signature authenticates its disclosures. Since WP-C2 a present sd_jwt_vc
    # ALWAYS runs sd-jwt-issuer-signature (it FAILS with reason `unsigned` when no issuer key is supplied),
    # so sd_iss is never None once an SD-JWT is present. sd_jwt_issuer_verified carries the granular truth
    # (True checked+valid / False checked+invalid / None no SD-JWT) so the single sd_jwt_ok cannot be misread.
    sd_disc = by_name.get("sd-jwt-disclosures")
    sd_iss = by_name.get("sd-jwt-issuer-signature")   # present (True/False) whenever an sd_jwt_vc is present
    sd_jwt_issuer_verified = sd_iss
    if sd_disc is None:
        sd_jwt_ok = None                              # no SD-JWT → not applicable
    elif not sd_disc:
        sd_jwt_ok = False                             # disclosure structure malformed → definitely failed
    else:
        sd_jwt_ok = bool(sd_iss)                      # structure ok → the issuer-signature verdict…
        # WP-C1: …folded with every further sd-jwt sub-check that actually ran. A valid issuer signature is
        # not enough if the SD-JWT binds a DIFFERENT bundle (sd-jwt-bundle-binding=False), was signed by a
        # key that is not the disclosed issuer (sd-jwt-issuer-identity=False, forged identity), or its holder
        # key-binding is invalid (sd-jwt-key-binding=False) — none of those may read as sd_jwt_ok=True
        # (No-Fake). `is False` only, so a not-applicable (None) sub-check never downgrades.
        if any(by_name.get(n) is False for n in
               ("sd-jwt-bundle-binding", "sd-jwt-issuer-identity", "sd-jwt-key-binding",
                "sd-jwt-issuer-trust")):
            sd_jwt_ok = False

    # N38 (Z309 / PR 311 P1): a KB-JWT verdict (holder binding, and the audience/nonce equality folded into it)
    # reads positive only under a trusted issuer. When sd-jwt-issuer-trust FAILED, the holder-binding verdict is
    # not trustworthy — the KB-JWT verified under an attacker-chosen issuer key supplied outside the bundle
    # signature — so key_binding_ok, and audience_ok / nonce_ok derived from it, report False, never the raw
    # crypto key-binding result.
    key_binding_ok = by_name.get("sd-jwt-key-binding")   # None when no KB-JWT / no cnf binding in play
    if by_name.get("sd-jwt-issuer-trust") is False:
        key_binding_ok = False

    # audience_ok / nonce_ok: the aud/nonce EQUALITY is enforced INSIDE the key-binding check
    # (kbjwt.verify_key_binding), and bundle.verify_bundle fails closed (F4) when aud/nonce were
    # requested but no verifiable KB-JWT exists. We surface them as separate fields only when the
    # relying party actually requested that binding (--aud/--nonce); the outcome then equals the
    # key-binding result. None when not requested (never silently True).
    audience_ok = key_binding_ok if aud_requested else None
    nonce_ok = key_binding_ok if nonce_requested else None

    fields = {
        "schema_ok": True,             # reaching here means schema == SCHEMA passed (else exit 2)
        "signature_ok": by_name.get("ed25519-signature"),
        "merkle_ok": by_name.get("merkle-inclusion"),
        "sd_jwt_ok": sd_jwt_ok,
        "sd_jwt_issuer_verified": sd_jwt_issuer_verified,
        "key_binding_ok": key_binding_ok,
        "audience_ok": audience_ok,
        "nonce_ok": nonce_ok,
        "freshness_ok": None,          # core verify is payload-agnostic; freshness lives in show-eval
        "anchor_ok": None,             # anchors[] is a separate (experimental) verification path
        "witness_ok": None,            # witness quorum lives in verify-proof
        "status_ok": None,             # status snapshots live in verify_status_snapshot
        "assurance_policy_ok": None,   # assurance-vs-policy is evaluated in the WP-B3 policy layer
        "crypto_ok": result.ok,
        "policy_ok": policy_ok,        # None unless a trust policy was supplied (WP-B3)
        "assurance": assurance,        # verbatim eval-claim level, or None (not an eval receipt)
        # WP-N2: the assurance level is the ISSUER's own self-declared value — carried verbatim in the
        # signed claim, never appraised by verify. Said explicitly so a log line cannot read it as an
        # independent assessment. None when there is no assurance level to attribute.
        "assurance_declared_by": "issuer" if assurance is not None else None,
        "warnings": warnings,
        "limitations": list(VERIFY_LIMITATIONS),
    }
    return fields


# WP-B1 (closes #28): `--version` additionally reports the pinned SPEC.md revision (SPEC_REVISION,
# kept in sync by tests/test_docs_truth.py) and which optional extras are actually usable in THIS
# install. Detection is best-effort and fail-safe: a missing/broken extra is silently omitted, never
# a traceback — this is informational output, not a capability gate. `proofbundle.experimental` warns
# once on import (by design, so nobody depends on the preview by accident); that warning is suppressed
# here since merely probing availability for --version is not "using" the preview.
def _detect_features() -> list:
    # Jede probe ist fail-safe: ein fehlendes ODER kaputtes Extra darf NIE einen Traceback in
    # `--version` ausloesen (informational output, kein capability gate). Ein present-but-broken
    # Extra kann mehr als ImportError werfen — AttributeError (mldsa-Modul da, MLDSA44PublicKey-
    # Klasse fehlt bei cryptography>=48 ohne PQ-Backend) oder RuntimeError/andere aus einem
    # ABI-Mismatch/partiellen Install — daher faengt JEDE probe breit `Exception` (Verify-Linse 2,
    # 2026-07-09: vorher fingen 5 der 6 probes nur ImportError, exakt die Crash-Klasse die fuer `pq`
    # bereits gefixt war).
    features = []
    try:
        import rfc8785  # noqa: F401,PLC0415
        features.append("eval")
    except Exception:  # noqa: BLE001 — fail-safe by design
        pass
    try:
        from . import sdjwt as _sdjwt  # noqa: F401,PLC0415
        features.append("sdjwt")
    except Exception:  # noqa: BLE001 — fail-safe by design
        pass
    try:
        import opentimestamps  # noqa: F401,PLC0415
        import rfc3161_client  # noqa: F401,PLC0415
        import rfc8785  # noqa: F401,PLC0415
        features.append("anchors[beta]")
    except Exception:  # noqa: BLE001 — fail-safe by design
        pass
    try:
        # cryptography>=48 ohne PQ-Backend hat das `mldsa`-Modul, aber nicht die Klasse
        # (AttributeError, nicht ImportError) — dokumentierter realer Fall.
        from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: PLC0415
        mldsa.MLDSA44PublicKey  # noqa: B018
        features.append("pq")
    except Exception:  # noqa: BLE001 — fail-safe by design
        pass
    try:
        import inspect_ai  # noqa: F401,PLC0415
        features.append("inspect")
    except Exception:  # noqa: BLE001 — fail-safe by design
        pass
    try:
        import warnings  # noqa: PLC0415
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            from .experimental import enclave as _enclave  # noqa: F401,PLC0415
        features.append("experimental")
    except Exception:  # noqa: BLE001 — fail-safe by design
        pass
    return features


#: How to update, said where a user looks (Z43). There is deliberately no self-update and no check
#: at start-up: the tool promises to work offline, and a verifier that fetches and runs its own new
#: version would verify with code nobody looked at. The installer is named because a plain `pip`
#: into an externally managed Python is refused since PEP 668.
UPDATE_HINT = "update with 'pipx upgrade proofbundle' or 'pip install -U proofbundle'"


def _version_string() -> str:
    feature_line = ", ".join(_detect_features()) or "(none detected)"
    return (
        f"proofbundle {__version__}\n"
        f"spec-revision: {SCHEMA} (rev {SPEC_REVISION})\n"
        f"schema: proofbundle_v0_1\n"
        f"features: {feature_line}\n"
        f"predicates: eval-result/v0.1 decision-receipt/v0.1\n"
        f"{UPDATE_HINT}"
    )


#: The top-level command list, grouped by what a reader wants to do (Z43, draft of 2026-09-10).
#: Every short line is written out rather than cut from the long help: cutting once turned "pb1."
#: into "pb1". `tests/test_cli_top_help_grouped.py` holds this table and the registered commands
#: equal, so a command cannot be added without a line here, and a line cannot outlive its command.
_COMMAND_GROUPS = (
    ("Verify", (
        ("verify", "verify an evidence bundle JSON file"),
        ("verify-proof", "verify a C2SP .tlog-proof file offline"),
        ("verify-opening", "verify one sample opening against a samples root"),
        ("verify-enclave", "verify a TEE Attestation Result bound to a receipt  (experimental)"),
        ("verify-trace", "verify a TRACE v0.2 Trust Record against your keys"),
        ("verify-sigstore", "verify a GitHub or npm Sigstore attestation offline  (proposed)"),
        ("policy", "inspect a trust policy: explain its pins, lint for vacuousness"),
    )),
    ("Emit and commit", (
        ("emit", "sign and anchor a payload into a bundle"),
        ("emit-eval", "emit a signed eval receipt from a claim JSON"),
        ("show-eval", "verify an eval receipt and print the claim"),
        ("prereg", "hash an eval protocol to commit to it before the run"),
        ("evalcard", "hash an external Eval Card to reference it from a claim"),
        ("hf-token", "pack a receipt into a pb1. token, or verify one"),
        ("audit-challenge", "derive k audit indices from a samples root"),
    )),
    ("Statements over a receipt", (
        ("decision", "decision-receipt/v0.1: an agent decision"),
        ("outcome", "action-outcome/v0.1: an action outcome  (experimental)"),
        ("relation-statement", "relation-statement/v0.1: retract or supersede  (experimental)"),
    )),
    ("SCITT statements", (
        ("scitt", "match a reference to a SCITT Signed Statement  (experimental)"),
    )),
    ("Time anchors", (
        ("anchor", "package, verify and inspect external time anchors  (experimental)"),
    )),
    ("Export to other formats", (
        ("intoto", "DSSE-signed in-toto eval-result attestation  (proposed)"),
        ("svr", "in-toto Summary Verification Result, svr/v0.1  (proposed)"),
    )),
    ("Try it", (
        ("demo", "run the whole trust story in memory, offline"),
    )),
)


def _grouped_epilog() -> str:
    breite = max(len(name) for _titel, zeilen in _COMMAND_GROUPS for name, _text in zeilen)
    out = ["commands"]
    for titel, zeilen in _COMMAND_GROUPS:
        out.append(f"  {titel}")
        out.extend(f"    {name:<{breite}}   {text}" for name, text in zeilen)
        out.append("")
    out += ["run 'proofbundle <command> --help' for the options and exit codes of one command",
            "run 'proofbundle --version' for version, spec revision and optional features",
            UPDATE_HINT]
    return "\n".join(out)


class _TopHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Leaves out argparse's flat command list; the grouped list in the epilog replaces it (Z43).

    WHY NOT ``help=argparse.SUPPRESS`` ON EACH SUBPARSER. Hiding a subparser that way is not honoured
    the same way across the supported Pythons (3.10 to 3.14); some render the literal marker. This
    formatter drops the one section and nothing else, and the epilog is raw so its layout survives.
    """

    def _format_action(self, action):
        if isinstance(action, argparse._SubParsersAction):
            return ""
        return super()._format_action(action)


class _VersionAction(argparse.Action):
    """Like argparse's built-in ``action='version'``, but prints the raw multi-line block verbatim
    (the version/build facts plus the upgrade hint; the number of lines is not a contract, and the
    docstring said "4-line" while the block had grown — an adversarial lens measured six).
    The built-in action runs the string through HelpFormatter, which collapses embedded newlines
    into a single space-joined line — wrong for this multi-line output. Same external contract:
    ``nargs=0``, exits via ``parser.exit()`` (SystemExit(0)) before argparse checks the otherwise-
    required subcommand, so ``proofbundle --version`` keeps working with no subcommand given."""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS,
                help="show the package version, spec revision, and detected optional features"):
        super().__init__(option_strings=option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        print(_version_string())
        parser.exit()


def _check_matrix(result) -> list:
    """Per-check status rows for the verify matrix. Core verify produces PASS/FAIL; WARN/SKIP are
    surfaced by the optional anchor layer (proofbundle.anchors), never faked here."""
    return [{"check": c.name, "status": "PASS" if c.ok else "FAIL", "detail": c.detail}
            for c in result.checks]


def _resolve_signer(args):
    """Shared signer resolution for emit / emit-eval. Returns a signer or None (with an error).

    Both options are read by `is not None` (verify lane V3 on 6d674973, the class of L3-620v3-CLI-EMPTY-OPTION-01):
    they were read by their truth, so `--key K --new-key ''` signed with K and exited 0, and `--key '' --new-key N`
    wrote N, each exactly as if the empty option had not been given. Both given is refused whatever they hold, and
    a key file that cannot be read or written, the empty path included, is refused with exit 2, not a raw
    traceback."""
    new_key = getattr(args, "new_key", None)
    key = getattr(args, "key", None)
    if new_key is not None and key is not None:
        print("ERROR: use either --key or --new-key, not both", file=sys.stderr)
        return None
    try:
        if new_key is not None:
            signer = generate_signer()
            # Never over an existing path (deep gate 6.6.0, save_signer): the check and the write are one step.
            save_signer(signer, new_key, overwrite=False)
            print(f"wrote new signing key to {new_key} (keep this secret)", file=sys.stderr)
            return signer
        if key is not None:
            return load_signer(key)
    except FileExistsError:
        print(f"ERROR: --new-key {new_key} already exists; proofbundle does not replace a key file, "
              "choose a new path", file=sys.stderr)
        return None
    except (OSError, ValueError, ProofBundleError) as exc:
        _err(exc)
        return None
    print("ERROR: provide --key <file> or --new-key <file>", file=sys.stderr)
    return None


def _cmd_emit_eval(args: argparse.Namespace) -> int:
    if getattr(args, "format", "v0.1") == "eval-receipt-v1":
        return _emit_signed_eval_receipt(args)
    from .evalclaim import EvalClaimError, emit_eval_receipt, load_claim_text  # noqa: PLC0415
    signer = _resolve_signer(args)
    if signer is None:
        return 2
    try:
        with open(args.claim, encoding="utf-8") as handle:
            claim = load_claim_text(_read_capped(handle))
        bundle = emit_eval_receipt(claim, signer)
    except (EvalClaimError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(bundle, handle, indent=2)
        handle.write("\n")
    print(f"wrote eval receipt {args.out}")
    return 0


def _emit_signed_eval_receipt(args: argparse.Namespace) -> int:
    """``emit-eval --format eval-receipt-v1``: the receipt of draft-gruszka-signed-evaluation-receipts-04
    (EXPERIMENTAL, in no release scope). Only on this explicit switch; without it ``emit-eval`` writes eval-claim v0.1 as
    before. The claim file is the Payload itself, exactly the members of the draft's Table 1. The receipt
    carries no inclusion proof; registering it in a log is outside this command."""
    from .signed_eval_receipt import emit_signed_eval_receipt  # noqa: PLC0415
    signer = _resolve_signer(args)
    if signer is None:
        return 2
    try:
        with open(args.claim, encoding="utf-8") as handle:
            payload = loads_strict(_read_capped(handle))
        receipt = emit_signed_eval_receipt(payload, signer)
    except (OSError, ValueError, TypeError, ProofBundleError) as exc:
        _err(exc)
        return 2
    with open(args.out, "wb") as handle:
        handle.write(receipt)   # the exact receipt bytes; a Receiver verifies these bytes
    print(f"wrote signed evaluation receipt (eval-receipt-v1) {args.out}")
    return 0


def _show_signed_eval_receipt(args: argparse.Namespace) -> int:
    """``show-eval --format eval-receipt-v1``: a Signed Evaluation Receipt of draft-gruszka-signed-evaluation-
    receipts-04 (EXPERIMENTAL, in no release scope). The draft's Receiver fixes the verification key, so
    exactly one ``--expect-issuer`` is required; a key in the receipt is only a hint. Exit 0 PASS, 1 FAIL
    with the first failing step of the draft's Section 5, 2 malformed invocation or a refused pin, 4 no
    verdict: the procedure stopped at a resource limit, the input limit included (the draft's Sections 5
    and 8). The file is read once, as bytes, and those bytes are what is verified."""
    from .signed_eval_receipt import DRAFT, verify_signed_eval_receipt  # noqa: PLC0415
    pins = getattr(args, "expect_issuer", None) or []
    try:
        # The pin first, as on the eval-claim path: a weak key is refused when it is supplied (SPEC 4b).
        _refuse_weak_issuer_pins(pins)
        for flag in ("context", "eat", "verifier_key", "profile"):
            if getattr(args, flag, None) is not None:
                raise ValueError(f"--{flag.replace('_', '-')} is not defined for an eval-receipt-v1 receipt")
        if len(pins) != 1:
            raise ValueError("an eval-receipt-v1 receipt is verified under the one key the Receiver fixes: "
                             "pass exactly one --expect-issuer ed25519:<base64>")
        if not pins[0].startswith("ed25519:"):
            raise ValueError("--expect-issuer must be ed25519: followed by the base64 of a 32-byte key")
        key = decode_b64(pins[0][len("ed25519:"):])
        if len(key) != 32:
            raise ValueError("--expect-issuer must name a 32-byte Ed25519 key")
        with _open_input(args.receipt, binary=True) as handle:
            raw = handle.read(DEFAULT_BUDGET.input_bytes + 1)
    except (OSError, ValueError, TypeError, ProofBundleError) as exc:
        _err(exc)
        return 2
    print(f"format     eval-receipt-v1 ({DRAFT}, EXPERIMENTAL)")
    if len(raw) > DEFAULT_BUDGET.input_bytes:
        print(_safe_line(f"=> NO VERDICT, neither PASS nor FAIL: stopped at a resource limit: the receipt is "
                         f"larger than this reader's input limit of {DEFAULT_BUDGET.input_bytes} bytes"),
              file=sys.stderr)
        return 4
    verdict = verify_signed_eval_receipt(raw, key)
    if verdict.input_error:   # unreachable with the 32-byte pin above; kept so the mapping is total
        print(_safe_line(f"=> NO VERDICT, neither PASS nor FAIL: {verdict.reason}"), file=sys.stderr)
        return 2
    if verdict.resource_limit:
        print(_safe_line(f"=> NO VERDICT, neither PASS nor FAIL: {verdict.reason}"), file=sys.stderr)
        return 4
    if not verdict.ok:
        print(_safe_line(f"=> FAILED at step {verdict.step_label}: {verdict.reason}"), file=sys.stderr)
        return 1
    assert verdict.payload is not None   # an ok verdict carries B (ReceiptVerdict.payload; mypy narrowing)
    try:
        payload = loads_strict(verdict.payload.decode("utf-8"))   # B, verified above
    except (ProofBundleError, ValueError) as exc:
        # The verifier holds the same budget, so this is not reached; kept so the mapping of exit codes is total.
        # A refusal here was exit 2 for a well formed invocation (Codex thread 4437338037 at bd1bdf6b).
        print(_safe_line(f"=> NO VERDICT, neither PASS nor FAIL: B verified, but reading it again for the output "
                         f"stopped: {type(exc).__name__}"), file=sys.stderr)
        return 4

    def _s(v) -> str:
        return _safe_line(str(v))
    print(f"suite      {_s(payload['suite'])} ({_s(payload['suite_version'])})")
    print(f"metric     {_s(payload['metric'])} {_s(payload['comparator'])} {_s(payload['threshold'])}")
    print(f"score      {_s(payload['score'])}")
    print(f"passed     {_s(payload['passed'])}   (n={_s(payload['n'])})")
    print(f"model      commit {_s(payload['model_id_commit'])}")
    print(f"dataset    commit {_s(payload['dataset_id_commit'])}")
    if "criteria_digest" in payload:
        print(f"criteria   {_s(payload['criteria_digest'])}")
    print(f"timestamp  {_s(payload['timestamp'])} (the Issuer's statement)")
    print("note       the key you fixed signed B; the receipt does not show that it was published or logged, "
          "that the score is true, or that the named model was the one evaluated (the draft's Section 6)")
    print("=> OK")
    return 0


def _refuse_weak_issuer_pins(pins) -> None:
    """Raise ValueError when an ``--expect-issuer`` pin names a key the trust-anchor rule refuses.

    Until 6.6.0 SPEC section 4b let the bundle's own key keep the section 4a profile because "trust in
    it comes from a pin that already carries this rule" (since 6.6.1 that key goes through the rule
    too). ``--expect-issuer`` is that pin on this command, and it did not carry the rule: it was compared as a string with a key the bundle check had accepted
    under section 4a. Measured on 126ed1dc: a PASS receipt signed by nobody under the identity point
    (signature R = identity, S = 0) and ``--expect-issuer ed25519:<that point>`` gave exit 0 and
    "=> OK". The pin is judged when it is SUPPLIED, before the receipt is read, and a refused pin is
    malformed input (exit 2), as a weak pin in a trust policy is.

    A pin that does not decode to a 32-byte key names no key and matches nothing, as before; a
    rotation list may carry one (``tests/test_cli_eval.py``). The issuer format is read by the one
    parser the SVR and in-toto exporters use too, ``evalclaim._issuer_key_weakness``."""
    from .evalclaim import _issuer_key_weakness  # noqa: PLC0415
    from .signature import TRUST_ANCHOR_REFUSAL  # noqa: PLC0415
    for pin in pins:
        weakness = _issuer_key_weakness(pin)
        if weakness is not None:
            raise ValueError(f"--expect-issuer {pin} is a {weakness} Ed25519 key — refused as a "
                             f"trusted key: {TRUST_ANCHOR_REFUSAL[weakness]} (fail-closed)")


def _cmd_show_eval(args: argparse.Namespace) -> int:
    # Only on the explicit switch (owner choice of 2026-11-01): without it every file takes the eval-claim v0.1 path
    # below, unchanged, and a file of the receipt type is refused there with a line that names the switch.
    if getattr(args, "format", "v0.1") == "eval-receipt-v1":
        return _show_signed_eval_receipt(args)
    from .bundle import load_bundle  # noqa: PLC0415
    from .evalclaim import (  # noqa: PLC0415
        DEFAULT_ASSURANCE, check_freshness, claim_warnings, decode_eval_claim, enclave_assurance_proven,
        eval_evidence_class, sd_jwt_hidden_count,
    )
    try:
        # The pin first: a key is refused when it is supplied, not when a receipt happens to match it.
        _refuse_weak_issuer_pins(getattr(args, "expect_issuer", None) or [])
        # Resolve the path to a dict ONCE and pass that object to every reader — a second per-function re-read of
        # the same path would reopen a TOCTOU window (CWE-367) between the reads. Release-review fix 2026-07-02.
        bundle = load_bundle(args.receipt)
        claim = decode_eval_claim(bundle, expected_context=getattr(args, "context", None))
        # [EXPERIMENTAL v2.0] optional TEE-attestation corroboration for assurance_level=enclave_attested
        # (see enclave_assurance_proven). Parsed here so a bad --eat/--verifier-key gets the SAME clean
        # ERROR+exit-2 handling as the receipt itself, never a raw traceback.
        eat_jws = None
        if getattr(args, "eat", None) is not None:
            with _open_input(args.eat) as handle:
                eat_jws = _read_capped(handle).strip()
        verifier_pubkey = None
        if getattr(args, "verifier_key", None) is not None:
            verifier_pubkey = decode_b64(args.verifier_key)
    except (OSError, ValueError, ProofBundleError) as exc:   # missing/invalid receipt file → clean exit, not a traceback
        _err(exc)
        return 2
    if claim is None:
        print("=> FAILED: not a valid, issuer-bound eval receipt", file=sys.stderr)
        from .signed_eval_receipt import RECEIPT_TYPE  # noqa: PLC0415
        if isinstance(bundle, dict) and bundle.get("schema") == RECEIPT_TYPE:
            print("   the file names the type of a Signed Evaluation Receipt (EXPERIMENTAL); show-eval "
                  "verifies it only with --format eval-receipt-v1", file=sys.stderr)
        return 1
    # --expect-issuer (adversarial re-check 2026-08-22): without pinning, show-eval verifies
    # against the pubkey EMBEDDED in the receipt — a forged claim RE-SIGNED with a fresh key
    # passes rc=0 (self_attested scope). claim['issuer'] here is the key that actually carried
    # the signature (decode_eval_claim binds issuer == signature key), so comparing it against
    # a caller-pinned issuer closes exactly that gap — opt-in, fully backwards compatible.
    expected = getattr(args, "expect_issuer", None) or []
    if expected and claim["issuer"] not in expected:
        print(_safe_line(f"=> FAILED: issuer mismatch — receipt is signed by {claim['issuer']}, "
                         f"expected {' or '.join(expected)} (re-signed forgery or wrong key)"),
              file=sys.stderr)
        return 1
    # RT-06 (L3-600-05): every claim field is issuer-controlled text. A lone surrogate in `suite` killed
    # show-eval in print() with a raw UnicodeEncodeError (no verdict, no exit code); a newline forged a
    # second labelled line. One writer, every field — `_s` is `_safe_line(str(...))`.
    def _s(v) -> str:
        return _safe_line(str(v))
    print(f"suite      {_s(claim['suite'])} ({_s(claim['suite_version'])})")
    print(f"metric     {_s(claim['metric'])} {_s(claim['comparator'])} {_s(claim['threshold'])}")
    print(f"passed     {_s(claim['passed'])}   (n={_s(claim['n'])})")
    ev = eval_evidence_class(claim)
    print(f"evidence   {_s(ev['score_evidence'])} ({_s(ev['detail'])})")
    print(f"note       {_s(ev['methodology'])} (the receipt never judges whether the suite is well designed)")
    print(f"assurance  {_s(claim.get('assurance_level', DEFAULT_ASSURANCE))}")
    proven = enclave_assurance_proven(claim, bundle, eat_jws=eat_jws, verifier_pubkey=verifier_pubkey,
                                      expected_profile=getattr(args, "profile", None))
    if proven is True:
        print("attested   PROVEN — a verified TEE Attestation Result binds this receipt (EXPERIMENTAL v2.0)")
    elif proven is False and eat_jws is not None:
        print("attested   NOT corroborated — the supplied EAT did not verify / bind this receipt (EXPERIMENTAL v2.0)")
    elif proven is False:
        print("attested   NOT corroborated — issuer-declared only; supply --eat/--verifier-key to check (EXPERIMENTAL v2.0)")
    print(f"model      commit {_s(claim['model_id_commit'])}")
    print(f"dataset    commit {_s(claim['dataset_id_commit'])}")
    print(f"issuer     {_s(claim['issuer'])}")
    print(f"timestamp  {_s(claim['timestamp'])}")
    hidden = sd_jwt_hidden_count(bundle)
    if hidden is not None:
        print(f"sd-jwt     {_s(hidden)} field(s) withheld (selective disclosure)")
    fresh = check_freshness(claim)
    if fresh["parsed"]:
        print(f"age        {_s(fresh['age_seconds'])}s")
    for w in claim_warnings(claim):
        print(f"WARNING    {_s(w)}")
    print("=> OK")
    return 0


def _evaluate_anchor_requirement(bundle: dict, *, require: str, allow_pending: bool,
                                 require_target=None, rp_trust=None) -> dict:
    """Evaluate a ``--require-anchor`` gate over a receipt's ``anchors`` (WP4), wired to the existing
    ``proofbundle.anchors`` layer — never a parallel reimplementation. Returns
    ``{ok, status, detail, results}`` where ``ok`` is the anchor layer's ``require_met`` verdict: True
    iff at least one anchor of the required type actually verifies (or, with ``allow_pending``, is
    pending). This is deliberately SEPARATE from the aggregate ``status``: an UNRELATED broken /
    unregistered anchor makes ``status`` FAIL (surfaced in ``anchor_status`` / ``anchor_results``) but
    does NOT fail a requirement a DIFFERENT anchor satisfies — exactly as anchors are advisory-only when
    no ``--require-anchor`` is given (deriving ``ok`` from ``status != FAIL`` was the WP4 aggregation
    bug). A receipt with no ``anchors`` → the layer reports the requirement unmet (``ok=False``), which
    maps to exit 3, exactly like an unsatisfied trust policy.

    Target roots are computed ONLY when anchors are actually present (so the common no-anchor case needs
    no extra dependency): the ``receipt`` root is the canonical root of the bundle WITHOUT its own
    ``anchors`` (detached evidence — an anchor stamps the pre-anchor bundle), and the ``preRegistration``
    root is the receipt's signed ``prereg_sha256``. If a needed root cannot be computed (e.g. the
    RFC 8785 canonicalizer from the ``[anchors]``/``[eval]`` extra is absent), that target is simply
    omitted → an anchor for it fails closed with a clear reason, never a silent pass."""
    from .anchors import _receipt_target_roots, verify_anchors  # noqa: PLC0415
    anchors_list = bundle.get("anchors")
    # The roots come from the one place that computes them (`anchors._receipt_target_roots`, 7.0.0), which
    # `intoto.export_svr_dsse(rp_trust=...)` reads too. A root it cannot compute is left out, and an anchor for
    # it then fails closed (adversarial re-audit round 6: the rfc8785 ValueError family included).
    target_roots: dict = _receipt_target_roots(bundle) if anchors_list else {}
    try:
        res = verify_anchors(anchors_list, target_roots=target_roots, require=require,
                             require_target=require_target, allow_pending=allow_pending,
                             rp_trust=rp_trust)
    except ProofBundleError as exc:   # malformed anchors[] → fail-closed (never a silent pass)
        return {"ok": False, "status": "FAIL", "detail": str(exc), "results": []}
    # WP4 fix (aggregation bug): the requirement verdict follows the anchor layer's `require_met` signal
    # ("at least one anchor of the required type verifies"), NOT the global `status`. An unrelated broken
    # anchor makes `status` FAIL (still reported in anchor_status / anchor_results) but must not fail a
    # requirement a different anchor satisfies. Fail-closed: a missing signal defaults to not-met.
    return {"ok": bool(res.get("require_met", False)), "status": res["status"], "detail": res["detail"],
            "results": res.get("results", [])}


def _build_rp_trust(args: argparse.Namespace) -> dict | None:
    """WP-A1: assemble the relying party's anchor trust material from CLI flags. Returns None when the
    relying party supplied nothing (→ a required time anchor is unmet, exit 3 — never a silent frozen
    pass). Malformed input raises ValueError → the documented malformed-input exit 2."""
    import base64 as _b64  # noqa: PLC0415
    rp: dict = {}
    roots = getattr(args, "trusted_tsa_root", None) or []
    if roots:
        from cryptography import x509  # noqa: PLC0415
        from .signature import (  # noqa: PLC0415
            _certificate_key_refusal, _panic_is_an_error, _require_readable_certificate)
        der_b64: list = []
        for path in roots:
            try:
                # adversarial re-audit round 5: route through _open_input (stat-guard) + cap — a bare open().read()
                # on a FIFO --trusted-tsa-root blocked forever, the same DoS class the round-4 sweep closed on
                # the main verify inputs but missed on this auxiliary trust-material path.
                with _open_input(path, binary=True) as _fh:
                    raw = _read_capped_bytes(_fh)
            except (OSError, ProofBundleError) as exc:
                raise ValueError(f"--trusted-tsa-root {path!r}: cannot read ({exc})") from exc
            try:   # accept PEM or DER; normalize to base64 DER (what the verifier loads)
                with _panic_is_an_error():
                    cert = x509.load_pem_x509_certificate(raw) if b"-----BEGIN" in raw \
                        else x509.load_der_x509_certificate(raw)
                _require_readable_certificate(cert)
                refusal = _certificate_key_refusal(cert)
            except Exception as exc:
                raise ValueError(f"--trusted-tsa-root {path!r}: not a valid certificate ({exc})") from exc
            if refusal is not None:
                raise ValueError(f"--trusted-tsa-root {path!r}: refused as a trusted certificate: {refusal}")
            from cryptography.hazmat.primitives.serialization import Encoding  # noqa: PLC0415
            der_b64.append(_b64.b64encode(cert.public_bytes(Encoding.DER)).decode("ascii"))
        rp["trusted_tsa_roots"] = der_b64
    headers = getattr(args, "bitcoin_header", None) or []
    if headers:
        by_height: dict = {}
        for spec in headers:
            height, root_hex = _parse_header_spec("--bitcoin-header", spec)
            by_height[height] = root_hex
        rp["bitcoin_block_headers"] = by_height
    return rp or None


def _parse_header_spec(flag: str, spec: str) -> tuple[str, str]:
    """One ``HEIGHT:MERKLEROOT_HEX`` of ``--bitcoin-header`` or ``--bundled-header``, read as the trust-policy loader
    reads ``anchors.bitcoin_block_headers`` (OQ-19, OQ-20): a height of ASCII digits and a root of 64 hex digits, each
    after the white space around it is stripped; the root is kept in lower case. Malformed → ValueError.

    ONE READER, THE LOADER'S PATTERNS. `bytes.fromhex` took ASCII white space between the byte pairs, so
    `--bitcoin-header` put into the header map a root the policy loader refuses, and `--bundled-header` asked
    `str.isdigit()` of a height, which under the Unicode database of the interpreter
    also holds for "٣", "８００" and "²" (the reading of pull request 439, Z2, and
    its neighbour). Two ways of supplying the same trust material now take the same values."""
    from .policy import _BITCOIN_HEIGHT, _BITCOIN_ROOT  # noqa: PLC0415
    if ":" not in spec:
        raise ValueError(f"{flag} {spec!r}: expected HEIGHT:MERKLEROOT_HEX")
    height, _, root_hex = spec.partition(":")
    height, root_hex = height.strip(), root_hex.strip().lower()
    if not _BITCOIN_HEIGHT.fullmatch(height):
        raise ValueError(f"{flag} {spec!r}: height must be a non-negative integer in ASCII digits")
    if not _BITCOIN_ROOT.fullmatch(root_hex):
        raise ValueError(f"{flag} {spec!r}: merkle root must be 64 hex digits (32 bytes)")
    return height, root_hex


def _cmd_verify(args: argparse.Namespace) -> int:
    from .bundle import load_bundle  # noqa: PLC0415
    from .policy import (  # noqa: PLC0415
        evaluate_policy, load_policy, policy_anchor_trust, policy_expected_aud,
    )
    from .policy_profiles import resolve_policy_source  # noqa: PLC0415

    flag_aud = getattr(args, "aud", None)
    flag_nonce = getattr(args, "nonce", None)
    # WP4 (additive): resolve the anchor requirement to the value the anchor layer expects — None (no
    # requirement) | "any" | a specific type string. --anchor-type narrows and implies --require-anchor.
    anchor_type = getattr(args, "anchor_type", None)
    anchor_target = getattr(args, "anchor_target", None)   # WP-A1: implies --require-anchor
    # AN OPTION THE CALLER GAVE IS READ BY `is not None` (deep gate at d97de8e5, L3-620v3-CLI-EMPTY-OPTION-01):
    # `--anchor-type ''` read by its truth dropped the requirement it implies and exited 0.
    require_anchor = anchor_type if anchor_type is not None else (
        "any" if (getattr(args, "require_anchor", False) or anchor_target is not None) else None)
    allow_pending = bool(getattr(args, "allow_pending", False))
    policy = None
    try:
        # --allow-pending only means anything alongside a requirement: reject the lone flag loudly
        # (a silent no-op would hide a mistaken invocation) → the documented malformed-input exit 2.
        if allow_pending and require_anchor is None:
            raise ValueError("--allow-pending only applies together with --require-anchor / --anchor-type")
        # WP-A1: build the relying-party anchor trust material INSIDE the try so a malformed
        # --trusted-tsa-root / --bitcoin-header is a clean exit 2 (not a raw traceback), like every other
        # malformed flag. Built once, used at the anchor-requirement site (which is outside this try).
        rp_trust_material = _build_rp_trust(args)
        # A-P0-2 §6.3: historical verification only via an EXPLICIT instant — never silent backdating.
        verification_time = None
        if getattr(args, "verification_time", None) is not None:
            from .policy import _parse_iso_utc  # noqa: PLC0415
            if getattr(args, "policy", None) is None:
                raise ValueError("--verification-time only applies together with --policy (it sets "
                                 "the instant the policy lifecycle is evaluated at)")
            verification_time = _parse_iso_utc(args.verification_time)
            if verification_time is None:
                raise ValueError(f"--verification-time {args.verification_time!r} is not an "
                                 "ISO-8601 timestamp (e.g. 2026-01-01T00:00:00Z)")
            # It is HISTORICAL: a FUTURE instant is not a historical query and would let a policy that
            # is not-yet-valid TODAY be forward-dated into force (Lens-2/3/4/6 review). Reject it — the
            # honest present-tense verdict for a not-yet-valid policy is exit 3 in current mode.
            from datetime import datetime, timezone  # noqa: PLC0415
            if verification_time >= datetime.now(timezone.utc):
                raise ValueError("--verification-time must be in the past — it evaluates the policy AS "
                                 "OF a historical instant; a future instant is not a historical query")
        # A-P0-1: a signed C2SP checkpoint is the ONE authenticated source of BOTH the expected root
        # AND the expected tree size (the atomic tree context). Both flags belong together; a note
        # that parses but does not verify is a verification failure (exit 1), a malformed note is
        # malformed input (exit 2), and an explicit flag conflicting with the checkpoint is ambiguous.
        cp_supplied = getattr(args, "trusted_checkpoint", None) is not None
        cp_vkey = getattr(args, "checkpoint_vkey", None)
        if cp_supplied != (cp_vkey is not None):
            raise ValueError("--trusted-checkpoint and --checkpoint-vkey belong together (the "
                             "signed note and the key that authenticates it)")
        # EIN PIN OHNE GEGENSTAND IST KEIN PIN. Gemessen 2026-08-16 in der Falsifikations-Linse zu
        # diesem Increment: `verify BUNDLE --expected-origin voellig.fremd/log` endete mit rc=0 und
        # ohne ein Wort — der Aufrufer haelt die Herkunft fuer gebunden, geprueft wurde nichts. Das
        # ist dieselbe Klasse, die dieses Release schliesst (eine Erwartung, die nur SCHEINBAR
        # geprueft wird), nur eine Ebene hoeher: nicht der Vergleich war zu locker, sondern er fand
        # gar nicht statt. Dieselbe Regel wie eine Zeile darueber fuer das Flaggenpaar — ein Flag,
        # dessen Gegenstand fehlt, ist ein Eingabefehler (exit 2), niemals ein stilles Nichts.
        if getattr(args, "expected_origin", None) is not None and not cp_supplied:
            raise ValueError("--expected-origin pins WHICH log a --trusted-checkpoint must come "
                             "from; without --trusted-checkpoint there is no checkpoint to pin, so "
                             "the expectation would be silently ignored — supply both, or drop it")
        cp_ok = None
        cp_detail = ""
        # Vorbelegt, weil der Bericht sie AUCH ohne Checkpoint liest. Ein Name, der nur in einem
        # Zweig entsteht, ist im anderen ein NameError — und der andere Zweig ist hier der haeufige.
        cp_expected_origin = getattr(args, "expected_origin", None)
        cp_origin_ok = True
        cp_observed_origin = None
        expected_root = getattr(args, "expected_root", None)
        expected_tree_size = getattr(args, "expected_tree_size", None)
        if cp_supplied:
            assert cp_vkey is not None   # the guard above ties cp_supplied ⇔ cp_vkey present (mypy narrowing)
            import base64 as _b64mod  # noqa: PLC0415
            from .checkpoint import verify_checkpoint  # noqa: PLC0415
            with _open_input(args.trusted_checkpoint) as handle:
                note = _read_capped(handle)
            cp_res = verify_checkpoint(note, cp_vkey)   # malformed note/vkey → BundleFormatError → exit 2
            # ORIGIN-BINDUNG (3.8.0). Bis hierher pruefte diese Flaeche, dass IRGENDEIN Log den
            # Checkpoint signiert hat — nicht WELCHES. Gemessen 2026-08-16 durch Ausloesen: dieselbe
            # root, derselbe Schluessel, zwei verschiedene Origins -> byte-gleiches Verdikt, beide
            # ROOT-AUTHENTICITY PASS, und kein Parameter konnte sie trennen. Das ist exakt die
            # Bedrohung, die `verify-proof --expected-origin` in derselben Version schliesst; hier
            # war die Schwesterflaeche offen. `is None` und nicht falsy: ein leerer String ist eine
            # gestellte Frage, die immer fehlschlaegt, keine abwesende.
            cp_observed_origin = cp_res["origin"]
            cp_origin_ok = (cp_expected_origin is None
                            or cp_observed_origin == cp_expected_origin)
            cp_ok = bool(cp_res["ok"]) and cp_origin_ok
            if cp_ok:
                cp_root_b64 = _b64mod.b64encode(cp_res["root"]).decode("ascii")
                if expected_root is not None:
                    try:
                        explicit_root = decode_b64(expected_root)
                    except (ValueError, TypeError) as exc:
                        raise ValueError("--expected-root is not valid base64") from exc
                    if explicit_root != cp_res["root"]:
                        raise ValueError("--expected-root conflicts with the trusted checkpoint's "
                                         "root — ambiguous; supply only one, or make them equal")
                if expected_tree_size is not None and expected_tree_size != cp_res["tree_size"]:
                    raise ValueError("--expected-tree-size conflicts with the trusted checkpoint's "
                                     "tree size — ambiguous; supply only one, or make them equal")
                expected_root = cp_root_b64
                expected_tree_size = cp_res["tree_size"]
                cp_detail = (f"checkpoint origin {cp_res['origin']!r} authenticates "
                             f"(root, tree_size={cp_res['tree_size']}) atomically")
            elif not cp_origin_ok:
                # Die Ursache NENNEN. Ohne diesen Zweig laese sich ein Origin-Fehlschlag wie eine
                # kaputte Signatur — derselbe Fehlermodus, den `verify-proof` mit `(expected …)`
                # schliesst. Der Wert kommt aus einer Datei, die der Pruefer nicht geschrieben hat,
                # geht also durch `_safe_line`.
                cp_detail = (f"checkpoint is validly signed but its origin "
                             f"{_safe_line(str(cp_res['origin']))!r} is not the expected "
                             f"{_safe_line(str(cp_expected_origin))!r} — a checkpoint from a "
                             "DIFFERENT log cannot authenticate this tree context (fail-closed)")
            else:
                cp_detail = ("checkpoint signature does not verify under the supplied vkey — the "
                             "expected root/tree size could not be authenticated (fail-closed)")
        # Resolve the path to a dict ONCE and pass it to both verify_bundle and recompute — a second per-function
        # re-read of the same path reopens a TOCTOU window (release-review consistency fix, mirrors show-eval).
        bundle = load_bundle(args.bundle)
        # WP-B3: crypto FIRST, policy over the crypto result. Load + structurally validate the policy
        # (fail-closed) before verifying, and reconcile the aud VALUE: if BOTH --aud and the policy's
        # expected_aud are set and DIFFER, that is ambiguous → exit 2 (never a silent override).
        effective_aud = flag_aud
        if getattr(args, "policy", None) is not None:   # `--policy ''` is a policy that cannot be read
            policy = load_policy(resolve_policy_source(args.policy))
            # Every rule the policy sets is one this command applies (T16, `policy._regelfehler`): a decision or
            # relations section is refused here, exit 2, never dropped.
            from .policy import PolicyError, _regelfehler  # noqa: PLC0415
            _regel = _regelfehler(policy, "verify")
            if _regel is not None:
                raise PolicyError(_regel)
            pol_aud = policy_expected_aud(policy)
            if pol_aud is not None and flag_aud is not None and pol_aud != flag_aud:
                from .policy import PolicyError  # noqa: PLC0415
                raise PolicyError(
                    f"--aud {flag_aud!r} conflicts with the policy's sd_jwt.expected_aud {pol_aud!r} "
                    "— ambiguous; supply only one, or make them equal")
            effective_aud = flag_aud if flag_aud is not None else pol_aud
            # WP-A1: the policy's anchors section supplies the anchor requirement when no CLI flag
            # does; a CONFLICTING flag/policy pair is ambiguous → exit 2 (mirrors expected_aud).
            pol_anc = policy.get("anchors") or {}
            if pol_anc:
                from .policy import PolicyError  # noqa: PLC0415
                p_req = pol_anc.get("require_anchor")
                p_tgt = pol_anc.get("require_anchor_target")
                if p_req is not None and require_anchor is not None and p_req != require_anchor:
                    raise PolicyError(
                        f"anchor requirement conflict: CLI wants {require_anchor!r}, the policy's "
                        f"anchors.require_anchor is {p_req!r} — ambiguous; align them")
                if p_tgt is not None and anchor_target is not None and p_tgt != anchor_target:
                    raise PolicyError(
                        f"anchor target conflict: CLI wants {anchor_target!r}, the policy's "
                        f"anchors.require_anchor_target is {p_tgt!r} — ambiguous; align them")
                require_anchor = require_anchor if require_anchor is not None else p_req
                anchor_target = anchor_target if anchor_target is not None else p_tgt
                if anchor_target is not None and require_anchor is None:
                    require_anchor = "any"
                if pol_anc.get("allow_pending"):
                    allow_pending = True
            # WP-A1: union the policy's anchor TRUST material with the CLI's (a CLI value wins per key).
            pol_trust = policy_anchor_trust(policy)
            if pol_trust:
                merged = dict(pol_trust)
                merged.update(rp_trust_material or {})   # CLI flags take precedence on the same key
                rp_trust_material = merged
        # AN ANCHOR PERMISSION OR ANCHOR TRUST WITHOUT AN ANCHOR REQUIREMENT IS APPLIED BY NOTHING (deep gate run 7 at
        # 1a3cd672, L3-620v7-T18-SET-RULE-NOT-APPLIED-AT-VERIFY-01, P2, with its command-line neighbour from the sweep):
        # no anchor is checked without a requirement, so `anchors.allow_pending` or trust material from the policy, or
        # `--trusted-tsa-root` / `--bitcoin-header` alone, ended with POLICY: OK and nothing applied. Refused like the
        # lone `--allow-pending` above, exit 2.
        if require_anchor is None and (allow_pending or rp_trust_material):
            lose = (["allow_pending"] if allow_pending else []) + sorted(rp_trust_material or {})
            raise ValueError(
                f"anchor trust or permission given without an anchor requirement ({', '.join(lose)}): no anchor is "
                "checked without --require-anchor, --anchor-type, --anchor-target or the policy's "
                "anchors.require_anchor / require_anchor_target, so it would be applied by nothing")
        # N38 (Z309 / PR 311 P1): a KB-JWT verdict (holder binding, audience, nonce) is reported positive only
        # under a trusted issuer. The anchor without a policy is the SD-JWT's payload binding (an eval receipt);
        # with a policy it is additionally sd_jwt.issuer_key_pin, threaded into the crypto layer so the verdict,
        # the single-field contract and the exit code all honour one rule (Owner card OA-44d4a016e9 Wahl B).
        sd_jwt_pin = None
        if policy is not None and isinstance(policy.get("sd_jwt"), dict):
            sd_jwt_pin = policy["sd_jwt"].get("issuer_key_pin")
        result = verify_bundle(bundle, expected_aud=effective_aud, expected_nonce=flag_nonce,
                               expected_root_b64=expected_root,
                               expected_tree_size=expected_tree_size,
                               sd_jwt_issuer_key_pin=sd_jwt_pin)
        if cp_supplied:
            # Nachtrag 46f: a re-stamp must authenticate nothing that was not authenticated before. The 46d
            # re-stamp below re-binds the origin token to the full check list, but verify_bundle stamps the
            # origin ONLY on a passing bundle signature (sig_ok True); a bundle whose signature failed comes
            # back UNSTAMPED (verified_origin None, origin_authentic() False). Read that state BEFORE adding
            # the checkpoint check — the add itself would make origin_authentic() False either way — and
            # re-stamp only when the result already carried an authentic origin, so a failed-signature result
            # never gains origin from the checkpoint re-stamp (OA-a9986c2e64 A.1). Narrowing only.
            _origin_authentic_before = result.origin_authentic()
            # a real verification step: a non-verifying checkpoint fails the crypto verdict (exit 1).
            result.add("checkpoint-authenticity", bool(cp_ok), cp_detail)
            # Nachtrag 46d: the checkpoint-authenticity check is part of the crypto verdict, so the origin
            # token must cover it — re-stamp AFTER the add. N46c stamped the origin inside verify_bundle
            # (over result.checks as they stood there), but this CLI adds one more check afterwards, so the
            # stamp no longer matched and evaluate_policy's origin_authentic() rejected a genuine bundle
            # (policy:result_origin, exit 3). Re-stamping re-binds the token to the full, final check list;
            # a check mutated AFTER this re-stamp is still rejected (origin_authentic recomputes → mismatch),
            # and result.ok is unaffected by the stamp. Only in the cp_supplied branch (only here was a check
            # added after the verify_bundle stamp), and only (N46f) when the pre-add origin was authentic.
            if _origin_authentic_before:
                result.stamp_origin()
        roots = recompute_merkle_root_b64(bundle) if args.verbose else None
    except (ProofBundleError, OSError, ValueError, OverflowError, RecursionError, MemoryError) as exc:   # file/JSON/format/policy/OOM errors → clean exit 2, never a raw traceback (DEEP gate RT-04 file/path class)
        # RecursionError: deeply-nested JSON overflows json.load's recursion; catch it here too so it
        # maps to the documented exit 2, never a raw traceback (verify-lens L3; load_bundle also guards
        # it centrally). PolicyError (a ProofBundleError) — malformed policy or aud ambiguity — also
        # exits 2. The error JSON carries the full field contract so an integrator can always read
        # crypto_ok without a KeyError on the error path (verify-lens L2).
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc), **_error_verify_fields(str(exc))}))
        else:
            _err(exc)
        return 2

    crypto_ok = result.ok
    # WP-B3: evaluate the policy OVER the crypto result — but ONLY when crypto passed. A policy is
    # never a reason to trust bytes whose signature/merkle failed (fail-closed): policy_ok stays None
    # (NOT_EVALUATED) and exit 1 dominates.
    policy_ok = None
    policy_result = None       # HISTORICAL evaluation (now=verification_time): drives the exit code + POLICY line
    policy_result_now = None   # CURRENT evaluation (now=_jetzt): drives safeForAutomation + the tree-context inputs
    # 6.2.1 ZT-01 (Z309): the present instant of this verify, read once; the current evaluation and the
    # present-tense lifecycle flags below are judged at it.
    from datetime import datetime, timezone  # noqa: PLC0415
    _jetzt = datetime.now(timezone.utc)
    if policy is not None and crypto_ok:
        # A-P0-2 §6.3: in historical mode `now` is the explicit --verification-time — the POLICY verdict +
        # exit code answer "was it valid THEN". But safeForAutomation is a PRESENT-tense "safe to act on now"
        # verdict, so its inputs (lifecycle, tree-context, checkpoint validity) MUST use the real current time
        # (Lens-2/3/4/6 review: a not-yet-valid policy or an expired-today checkpoint must never read
        # automation-safe just because a past instant was supplied). We therefore evaluate TWICE in historical
        # mode; in current mode the two coincide (one evaluation, no behaviour change).
        # The anchors section was applied above (the requirement and the trust material), so the evaluator gets the
        # policy without it; it refuses any rule it does not apply itself (T16).
        _ohne_anker = {k: v for k, v in policy.items() if k != "anchors"}
        policy_result = evaluate_policy(bundle, result, _ohne_anker,
                                        now=_jetzt if verification_time is None else verification_time)
        policy_ok = policy_result["policy_ok"]
        policy_result_now = (policy_result if verification_time is None
                             else evaluate_policy(bundle, result, _ohne_anker, now=_jetzt))
    # WP4: the --require-anchor gate is a relying-party requirement layered OVER the crypto result,
    # exactly like --policy — evaluated ONLY when crypto passed (fail-closed; a crypto failure dominates
    # and exits 1). Unmet → anchor_required_ok False → exit 3. Without the flag it stays None and nothing
    # about the anchors is looked at (default behaviour unchanged).
    anchor_required_ok = None
    anchor_report = None
    if require_anchor is not None and crypto_ok:
        anchor_report = _evaluate_anchor_requirement(
            bundle, require=require_anchor, allow_pending=allow_pending,
            require_target=anchor_target, rp_trust=rp_trust_material)
        anchor_required_ok = anchor_report["ok"]
    # ASSURANCE is a verbatim display read, only meaningful (and only attempted) for a receipt that
    # cryptographically verified — a crypto FAIL means the level cannot be trusted, so show n/a.
    assurance = _assurance_from_bundle(bundle) if crypto_ok else None
    fields = _derive_verify_fields(
        result,
        aud_requested=effective_aud is not None,
        nonce_requested=flag_nonce is not None,
        assurance=assurance, policy_ok=policy_ok)
    # P0-A §6.3: structured root-authenticity verdicts, folding the policy layer's trusted_roots verdict
    # in when no --expected-root was given. Always separate, so merkle-inclusion is never read as root
    # authentication (additive JSON field + a human line).
    from .bundle import root_authenticity_summary  # noqa: PLC0415
    # P0-B (audit 2026-07-13): thread the vacuous-policy lint into the summary — a PASSING policy that
    # pins no signer ('attributes to nobody') must NOT set safeForAutomation. Computed once here, reused
    # for fields["policy_warnings"] below (no double lint).
    from .policy import policy_warnings as _policy_warnings  # noqa: PLC0415
    # safeForAutomation is a PRESENT-tense verdict, so it reads the CURRENT-time policy evaluation
    # (policy_result_now); in current mode that IS policy_result (Lens-2/3/4/6 review). policy_ok_now is
    # the current-time policy verdict; the exit code + POLICY line keep using the historical policy_ok.
    policy_ok_now = (policy_result_now or {}).get("policy_ok")
    pol_warns = _policy_warnings(policy) if (policy is not None and policy_ok_now) else []
    # AP-1 §5 (+ L2 pre-land review fix): signer_trusted requires an ACTUALLY-PASSED signer-binding check
    # on THIS (eval/verify) path — a passing `policy:signer_allowed` from evaluate_policy — NOT merely the
    # absence of the 'attributes to nobody' warning. That warning counts
    # decision_receipt.trusted_decision_makers as a signer pin, but evaluate_policy (the verify path) never
    # matches the bundle signer against it (that is the verify-decision path); keying off the warning would
    # let a decision-maker-only policy FAKE a trusted signer and yield safeForAutomation:true against an
    # unpinned bundle signer (fail-open). Key off the positive verdict instead.
    # AP-2 §6.2: a RAW template (requiresIdentityOverlay:true) never qualifies (no identity overlay applied).
    _signer_checks = [c for c in (policy_result_now or {}).get("checks", [])
                      if c.get("name") == "policy:signer_allowed"]
    signer_matched = bool(_signer_checks) and all(c.get("ok") for c in _signer_checks)
    signer_trusted = bool(policy_ok_now) and signer_matched
    # AP-2 §6.2/§6.4 (L2 pre-land audit): a RAW template (requiresIdentityOverlay:true) and an EXPIRED policy
    # each force safeForAutomation:false with their OWN honest blocker (TEMPLATE_NOT_INSTANTIATED /
    # POLICY_EXPIRED) — not a mislabelled SIGNER_NOT_PINNED. signer_trusted now reflects ONLY whether a signer
    # was actually matched; the template/expiry conditions are surfaced as distinct blockers.
    _requires_overlay = (policy or {}).get("requiresIdentityOverlay") is True
    from .policy import policy_expired as _policy_expired  # noqa: PLC0415
    from .policy import policy_not_yet_valid as _policy_not_yet_valid  # noqa: PLC0415
    pol_expired = bool(policy is not None and _policy_expired(policy, now=_jetzt))  # at the REAL current time
    pol_not_yet_valid = bool(policy is not None and _policy_not_yet_valid(policy, now=_jetzt))  # not-before mirror
    # A-P0-1 §5.3/§5.4: the atomic tree context. True via (a) a verified --trusted-checkpoint whose
    # (root, size) both match, (b) a policy trusted_checkpoints match at CURRENT time (policy_result_now,
    # so an expired-today checkpoint never authenticates even in historical mode), or (c) an RP-supplied
    # --expected-root + --expected-tree-size PAIR that both passed. A naked root pin stays
    # ROOT_BYTES_ONLY and never authorises automation.
    _by_rs = {c.name: c.ok for c in result.checks}
    _pair_requested = expected_root is not None and expected_tree_size is not None
    _pair_passed = bool(_by_rs.get("root-authenticity")) and bool(_by_rs.get("tree-size"))
    _pol_ctx = (policy_result_now or {}).get("tree_context_authenticated")
    # Any authenticated source that DISAGREES dominates (fail-closed, No-Fake, Lens-1 review F1): if a
    # pinned policy checkpoint says the (root, tree_size) do not match, treeContextAuthenticity is FALSE
    # even when a separately-supplied --expected-root/--expected-tree-size pair happens to pass — the
    # relying party contradicted their own trusted inputs, and the safe verdict is "not authenticated".
    _ctx_false = ((_pol_ctx is False) or (cp_supplied and not cp_ok)
                  or (_pair_requested and not _pair_passed))
    _ctx_true = ((_pol_ctx is True)
                 or (_pair_requested and _pair_passed and (not cp_supplied or cp_ok)))
    if _ctx_false:
        tree_ctx = False
    elif _ctx_true:
        tree_ctx = True
    else:
        tree_ctx = None
    # checkpointAuthenticity reports whether a checkpoint authenticated AND MATCHED this bundle's
    # (root, tree_size) — NOT merely that some pinned checkpoint's signature verified (Lens-3/4 review:
    # a verified-but-non-matching checkpoint must not read PASS, else rootTrustLevel would overclaim
    # CHECKPOINT). PASS only when the checkpoint is the source of a PASS tree context; FAIL when a
    # checkpoint was supplied/pinned but did not authenticate-and-match; NOT_EVALUATED when none supplied.
    _cli_cp_matched = cp_supplied and cp_ok and _pair_passed
    _pol_cp_matched = (policy_result_now or {}).get("tree_context_authenticated") is True
    _cp_present = cp_supplied or ((policy_result_now or {}).get("checkpoint_authenticity") in ("PASS", "FAIL"))
    if not _cp_present:
        cpa = None
    elif _cli_cp_matched or _pol_cp_matched:
        cpa = "PASS"
    else:
        cpa = "FAIL"
    root_summary = root_authenticity_summary(
        result, policy_authenticated_root=(policy_result_now or {}).get("root_authenticated"),
        policy_ok=policy_ok_now, anchor_ok=anchor_required_ok,
        signer_trusted=signer_trusted, policy_warnings=pol_warns, policy_expired=pol_expired,
        policy_not_yet_valid=pol_not_yet_valid,
        requires_identity_overlay=_requires_overlay,
        tree_context_authenticated=tree_ctx, checkpoint_authenticity=cpa)
    fields["root_authenticity"] = root_summary
    # A-P0-2 §6.3: the labelled historical-verification report (additive; absent in current mode).
    verification_time_report = None
    if verification_time is not None:
        # CURRENT_POLICY_STATUS is the present-tense lifecycle verdict (why safeForAutomation can be NO
        # even when the historical verification passes). Expiry and not-before are BOTH surfaced now
        # (Lens-2/3/4/6: not-yet-valid was previously reported as NO_EXPIRY, hiding the real state).
        if pol_expired:
            current_status = "EXPIRED"
        elif pol_not_yet_valid:
            current_status = "NOT_YET_VALID"
        elif (policy is not None and _policy_expired(policy, now=_jetzt) is None
              and _policy_not_yet_valid(policy, now=_jetzt) is None):
            current_status = "NO_LIFECYCLE_WINDOW"
        else:
            current_status = "VALID"
        verification_time_report = {
            "mode": "HISTORICAL",
            "time": args.verification_time,
            "current_policy_status": current_status,
            "historical_policy_status": ("PASS" if policy_ok
                                         else "FAIL" if policy_ok is False else "NOT_EVALUATED"),
        }
        fields["verification_time"] = verification_time_report
    # P0-A (audit 2026-07-13): surface --expected-tree-size as a machine-readable object. The check
    # itself already runs INDEPENDENTLY in verify_bundle (never gated on --expected-root), so a mismatch
    # already fails the crypto verdict; this makes status/expected/actual explicit so an integrator can
    # confirm the gate ran rather than inferring it from a check name. NOT_REQUESTED when the flag is absent.
    _ets = expected_tree_size   # effective: an explicit flag OR the checkpoint-derived size (A-P0-1)
    _tsc = next((c for c in result.checks if c.name == "tree-size"), None)
    # A tree-size authentication WAS requested via a checkpoint whose signature did not verify: the
    # checkpoint never yielded an expected size, so no `tree-size` check ran — but reporting
    # NOT_REQUESTED would be dishonest (a request was made, it could not be evaluated). Report FAIL, the
    # honest "requested but unauthenticated" verdict (Lens-3 review; the run already exits 1 on the
    # checkpoint-authenticity failure).
    if _tsc is not None:
        _ts_status = "PASS" if _tsc.ok else "FAIL"
    elif cp_supplied and not cp_ok:
        _ts_status = "FAIL"
    else:
        _ts_status = "NOT_REQUESTED"
    # 6.6.1 (RFC 9942 tree-size thread, Owner-Wahl A auf OA-cd29c2e33d): `actual` stays, and `actualSource`
    # says whether that value is bound. The same audit path verifies under an interval of tree sizes, so an
    # unbound `actual` is only the bundle's claim. `checkpoint`: a verified checkpoint names this size (the
    # --trusted-checkpoint path, whose size became the expectation and passed, or a policy trusted_checkpoints
    # match at the current time); `expected`: an explicit --expected-tree-size matched; `stated`: anything else,
    # a mismatch included. Additive: no existing key changes its name or value.
    _size_bound = _tsc is not None and _tsc.ok is True
    if (_size_bound and cp_supplied and cp_ok) or _pol_cp_matched:
        _ts_source = "checkpoint"
    elif _size_bound:
        _ts_source = "expected"
    else:
        _ts_source = "stated"
    fields["treeSizeExpectation"] = {
        "status": _ts_status,
        "expected": _ets,
        "actual": (bundle.get("merkle") or {}).get("tree_size") if isinstance(bundle, dict) else None,
        "actualSource": _ts_source,
    }
    # ORIGIN-ERWARTUNG, maschinenlesbar (3.8.0). Ohne dieses Feld traegt `verify --json` die Frage
    # nur in der Prosa des checkpoint-Details, und ein automatischer Verbraucher kann "gepinnt und
    # gepasst" nicht von "gar nicht gepinnt" unterscheiden — beide liefern checkpointAuthenticity
    # PASS. Gemessen in der Vertrags-Linse zu diesem Increment: die Schwesterflaeche `verify-proof`
    # fuehrt `expected_origin` seit derselben Version auf oberster Ebene, `verify` fuehrte nichts.
    # Die Form ist bewusst die des Nachbarn zwei Zeilen darueber (status/expected/actual) statt
    # eines nackten Schluessels: sie beantwortet alle drei Fragen — wurde gefragt, hat es gepasst,
    # was stand wirklich da. Der Schluessel ist IMMER da (null wenn nicht gefragt), damit seine
    # Abwesenheit nie als "nicht gefragt" gelesen werden muss.
    if not cp_supplied:
        _co_status = "NOT_REQUESTED"
    elif cp_expected_origin is None:
        _co_status = "NOT_REQUESTED"
    else:
        _co_status = "PASS" if cp_origin_ok else "FAIL"
    fields["checkpointOriginExpectation"] = {
        "status": _co_status,
        "expected": cp_expected_origin if cp_supplied else None,
        "actual": cp_observed_origin,
    }
    if policy is not None:
        fields["policy_id"] = policy.get("policy_id")
        # WP-TP1: non-fatal honesty warnings (e.g. "attributes to nobody") — exit code unchanged.
        # Mirror the human line (six-lens review): the warning is meaningful only for a PASSING
        # policy (a POLICY: OK that attributes to nobody); on FAIL / crypto-FAIL the FAIL is the
        # message, so the JSON field is empty too — the key stays present for contract stability.
        fields["policy_warnings"] = pol_warns   # P0-B: computed once above (no double lint)
    if policy_result is not None:
        fields["policy_checks"] = policy_result["checks"]
    if anchor_report is not None:
        # anchor_ok was None (not evaluated) in the core contract; now it carries the real gate verdict,
        # with the anchor layer's aggregate status + per-entry results for transparency (additive keys).
        fields["anchor_ok"] = anchor_required_ok
        fields["anchor_status"] = anchor_report["status"]
        fields["anchor_detail"] = anchor_report["detail"]
        fields["anchor_results"] = anchor_report["results"]

    if args.json:
        out = result.as_dict()
        if roots is not None:
            out["merkle_root"] = roots
        # additive, non-breaking: existing keys (ok/checks) unchanged; new honest meaning block + matrix.
        out["matrix"] = _check_matrix(result)
        out["meaning"] = VERIFY_MEANING
        out["nonMeaning"] = VERIFY_NON_MEANING
        out.update(fields)   # WP-B2 stable single-field contract (additive; existing keys untouched)
        print(json.dumps(out, indent=2))
    else:
        for check in result.checks:
            # RT-06 (L3-600-08): a Check detail is built from issuer/holder strings (sdjwt `_sd_alg`,
            # kbjwt `alg`, …). Unescaped, an embedded newline prints a forged `[PASS] …` row and a lone
            # surrogate kills the process mid-verdict. Every row goes through the one writer.
            print(_safe_line(str(check)))
        if roots is not None:
            print(f"    stated root      {_safe_line(str(roots['stated_b64']))}")
            recomputed = roots["recomputed_b64"]
            # `roots['detail']` ist bei bundle.py:748 `str(exc)` — also exception-abgeleitet und
            # damit potenziell fremdbestimmt. Gleiche Klasse wie die Anker-Zeilen; ein Sweep
            # dieser Runde hat sie gefunden, nachdem die Label-Suche sie uebersehen hatte.
            print(f"    recomputed root  {recomputed if recomputed is not None else '(not computable: ' + _safe_line(str(roots['detail'])) + ')'}")
        if getattr(args, "matrix", False):
            print("  ── check matrix ──")
            for row in _check_matrix(result):
                print(f"    [{row['status']:<4}] {_safe_line(str(row['check']))}")
            print(f"  proves      {VERIFY_MEANING}")
            print(f"  proves NOT  {VERIFY_NON_MEANING}")
        # WP-B2 labelled result block. The bare `=> OK` is gone: every line is context-labelled so a
        # crypto success can never be read as a policy pass or a truth verdict. CRYPTO is the only
        # thing the offline core proves; POLICY says NOT_EVALUATED until a trust policy is supplied
        # (WP-B3); ASSURANCE is the issuer's own verbatim self-declared level; LIMITATIONS restates
        # what a valid signature does NOT mean.
        if assurance is not None:
            # WP-N2: name the source — the level is the issuer's own declaration, not an appraisal.
            assurance_line = f"{_safe_line(assurance)} (issuer-declared)"   # issuer-controlled → control-chars neutralised
        elif not crypto_ok:
            assurance_line = "n/a (crypto verification failed)"   # a real receipt whose crypto broke
        else:
            assurance_line = "n/a (not an eval receipt)"    # a well-verified bundle that is not an eval receipt
        print(f"CRYPTO: {'OK' if crypto_ok else 'FAILED'}")
        # P0-A §6.3: separate the root-authenticity verdicts — merkle-inclusion proves CONSISTENCY under
        # the STATED root, never that the root is authentic. safe-for-automation is true only when the
        # root was affirmatively authenticated (--expected-root or a policy trusted_roots).
        print(f"ROOT-AUTHENTICITY: {root_summary['rootAuthenticity']} "
              f"(payload-signature {root_summary['payloadSignature']}, "
              f"merkle-consistency {root_summary['merkleConsistency']}, "
              f"tree-context {root_summary['treeContextAuthenticity']}, "
              f"root-trust-level {root_summary['rootTrustLevel']}, "
              f"safe-for-automation {str(root_summary['safeForAutomation']).lower()})")
        # AP-1 §5.3: a dedicated, human-legible automation verdict — YES, or NO with the reason(s). The
        # reasons are derived one-for-one from root_summary['automationBlockers'] via the SSOT map, so the
        # human and JSON forms of safeForAutomation can never disagree (Iteration F).
        from .bundle import AUTOMATION_BLOCKER_REASONS  # noqa: PLC0415
        if root_summary["safeForAutomation"]:
            print("SAFE_FOR_AUTOMATION: YES")
        else:
            print("SAFE_FOR_AUTOMATION: NO")
            print("Reason:")
            for _blk in root_summary["automationBlockers"]:
                print(f"  {AUTOMATION_BLOCKER_REASONS.get(_blk, _blk)}")
        if policy is not None and not crypto_ok:
            print("POLICY: NOT_EVALUATED (crypto failed — policy not checked)")
        else:
            reason = _safe_line(policy_result["reason"]) if policy_result else ""
            line = _policy_line(policy_ok, reason)
            # WP-TP1: a passing policy that pins no signer says so INLINE — never a bare OK that
            # reads as an attribution. Exit code unchanged (warning, not failure).
            warns = fields.get("policy_warnings") or []
            if policy_ok and warns:
                line += f" (WARNING: {_safe_line(warns[0].split(':', 1)[0])})"
            print(f"POLICY: {line}")
        if verification_time_report is not None:
            # A-P0-2 §6.3: historical mode is LABELLED — the current and the as-of status both show.
            print(f"VERIFICATION_TIME: HISTORICAL ({_safe_line(str(args.verification_time))})")
            print(f"CURRENT_POLICY_STATUS: {verification_time_report['current_policy_status']}")
            print(f"HISTORICAL_POLICY_STATUS: {verification_time_report['historical_policy_status']}")
        print(f"ASSURANCE: {assurance_line}")
        print(f"LIMITATIONS: {VERIFY_NON_MEANING}")
        # WP4: the ANCHOR line is printed ONLY when --require-anchor was given (default output unchanged).
        if require_anchor is not None:
            if not crypto_ok:
                print("ANCHOR: NOT_EVALUATED (crypto failed — anchor requirement not checked)")
            else:
                # crypto passed AND a requirement was set → the gate above ran, so anchor_report exists
                # (narrows the dict|None for the type checker; behaviour is unchanged).
                assert anchor_report is not None
                if anchor_required_ok:
                    print(f"ANCHOR: OK ({_safe_line(anchor_report['detail'])})")
                else:
                    print(f"ANCHOR: REQUIRED_NOT_MET ({_safe_line(anchor_report['detail'])})")
    return _verify_exit_code(crypto_ok, policy_ok, anchor_required_ok)


def _cmd_emit(args: argparse.Namespace) -> int:
    signer = _resolve_signer(args)
    if signer is None:
        return 2

    try:
        with open(args.payload_file, "rb") as handle:
            # The payload is read here. Before signing, `emit_bundle` enforces the native bundle verifier's
            # structural budget; an over-budget bundle is reported by `main` as malformed input with exit 2.
            payload = handle.read()
    except OSError as exc:   # `--payload-file ''` or a missing file: exit 2, not a raw traceback (verify lane V3)
        _err(f"cannot read --payload-file: {exc}")
        return 2

    bundle = emit_bundle(payload, signer)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(bundle, handle, indent=2)
        handle.write("\n")
    print(f"wrote {args.out}")
    return 0


def _cmd_verify_proof(args: argparse.Namespace) -> int:
    from .tlogproof import verify_tlog_proof  # noqa: PLC0415
    # 6-lens gate L3-01 (never-raise-fix-must-wrap-all): the RESULT FORMATTING is inside the try too, and the
    # except is widened to the shape-error family (AttributeError/KeyError/TypeError). verify_tlog_proof now
    # always returns the canonical dict shape (witnesses is a dict on both the happy and fail-closed paths), so
    # this is belt-and-suspenders — but it guarantees `verify-proof` can never emit a raw traceback on any
    # malformed proof, whatever a future verdict-shape drift might do.
    try:
        with _open_input(args.proof) as handle:
            text = _read_capped(handle)
        with _open_input(args.payload_file, binary=True) as handle:
            leaf = _read_capped_bytes(handle)
        # release-review fix #5 reached the library but not the command line: verify_tlog_proof has taken
        # expected_origin seit 1.3.0 (gemessen: `git log -S expected_origin -- tlogproof.py` nennt
        # genau einen einfuehrenden Commit, 457b6b8 = v1.3.0; hier stand faelschlich 'since 3.6',
        # und der CHANGELOG dieses Release hatte recht), und ohne diese Durchreichung konnte ein
        # Pruefer an der CLI nicht
        # demand that a validly-signed checkpoint came from the log it actually expects. Default stays None
        # (origin unconstrained), so every existing invocation keeps its verdict.
        res = verify_tlog_proof(text, leaf, args.log_vkey,
                                args.witness_vkey or (), threshold=args.threshold,
                                expected_origin=args.expected_origin)
        if args.json:
            out = {k: res[k] for k in ("ok", "log_ok", "witnesses_ok", "inclusion_ok",
                                       "origin", "tree_size", "index")}
            # DIE ERWARTUNG GEHOERT INS VERDIKT, sonst sind drei verschiedene Ursachen auf dem
            # Maschinenpfad ununterscheidbar. Gemessen: fremder Origin, falscher log-vkey und
            # eine im Beweis verfaelschte Signatur lieferten BYTE-IDENTISCHES JSON --
            # `sha256(j_origin.json) == sha256(j_badsig.json)`. `inclusion_ok` bleibt in allen
            # drei Faellen True (es rechnet gegen `root`/`tree_size` aus der Note, unabhaengig
            # von `ok`), taugt also nicht zur Unterscheidung. Der Textpfad trennt sie ueber
            # `(expected …)`; der JSON-Pfad hatte dafuer kein Feld.
            #
            # `None` wenn kein Flag gesetzt war -- das ist der dokumentierte Default und darf
            # nicht als leerer String erscheinen, sonst ist "nicht gefragt" von "gefragt und
            # leer" nicht zu unterscheiden.
            out["expected_origin"] = args.expected_origin
            # EINE URSACHE WEITER (Befund PB-EXPECTED-ORIGIN-ASCII-INKONSISTENZ-01): das Feld
            # darueber trennt „fremder Origin" von „falscher Schluessel" — es trennt aber NICHT
            # den vierten Fall, in dem der PIN SELBST unsauber ist (ein kopiertes Zero-Width, ein
            # NBSP, ein KELVIN-Homoglyph statt 'K'). Der sieht am JSON exakt wie ein fremder Log
            # aus, und der Leser sucht den Fehler folgerichtig an der falschen Stelle. `None` =
            # kein Pin gesetzt, `False` = der Pin erfuellt die Regel nicht, die die Log-Seite
            # laengst erzwingt (und kann deshalb per Konstruktion nie treffen).
            out["expected_origin_wellformed"] = res["expected_origin_wellformed"]
            # DIE SCHRANKE GEHOERT ZUM BOOLEAN, sonst ist er kein Verdikt. `witness_quorum` gibt
            # `len(confirmed) >= threshold` zurueck, und die Voreinstellung ist 0 — `witnesses_ok`
            # ist damit BEDINGUNGSLOS true, wenn niemand ein Quorum verlangt hat. Ein Programm sah
            # dasselbe `true` fuer "ein Quorum wurde verlangt und erreicht" und "es wurde nie eines
            # verlangt", und kein Feld trennte die beiden: Zeugen zaehlen half nicht, weil null
            # bestaetigende Zeugen unter threshold=0 ein legitimer Zustand sind. Der TEXTPFAD nennt
            # die Schranke seit jeher ("threshold {T}") — wer `--json` automatisierte, bekam weniger
            # als wer ins Terminal sah. Immer vorhanden, weil sie immer einen Wert hat.
            out["threshold"] = args.threshold
            # NICHT MESSBAR ist kein GEMESSENES NEIN. Die Bibliothek unterscheidet die Ursachen
            # praezise ("no empty-line separator before the checkpoint" vs "vkey must have 3
            # '+'-separated parts"), und `cli.py` liess `detail` beim Kopieren der Schluessel
            # einfach weg — die Information entstand und wurde EINE Schicht vor der Ausgabe
            # fallengelassen. Folge, gemessen: eine leere Beweisdatei (das Artefakt IST kein
            # Beweis) und ein kaputter --log-vkey (der Tippfehler des PRUEFERS) lieferten
            # byte-gleiches JSON. Der Aufrufer liest ein Urteil ueber das Artefakt und geht das
            # Artefakt untersuchen, waehrend der Fehler auf seiner eigenen Kommandozeile steht.
            # Immer vorhanden (None auf dem gruenen Weg), damit Abwesenheit nie gedeutet werden muss.
            out["detail"] = res.get("detail")
            # DER SIGNATURVERGLEICH WEIST KEINE SCHULD ZU — die KEY-ID schon. Ein falscher
            # --log-vkey und eine verfaelschte Signatur lieferten byte-gleiches JSON (gemessen);
            # `signer_present` trennt sie: false heisst "dieser Schluessel hat diese Note nicht
            # signiert", true mit log_ok=false heisst "er hat, aber die Bytes stimmen nicht".
            out["signer_present"] = bool(res.get("signer_present"))
            # DEEP-GATE F-4: carry the REASON a witness did not count, not just ok/alg/timestamp. The
            # CHANGELOG promises a relying party can tell "excluded by rule" from "signature invalid" —
            # that only held at the library level; the JSON projection dropped origin_excluded and detail
            # one layer before output, so an origin-excluded witness and a bad-signature one printed
            # byte-identically. Both are carried now (origin_excluded only when set; detail may be None).
            out["witnesses"] = {
                n: {"ok": w["ok"], "alg": w["alg"], "timestamp": w["timestamp"],
                    **({"origin_excluded": True} if w.get("origin_excluded") else {}),
                    "detail": w.get("detail")}
                for n, w in res["witnesses"].items()}
            print(json.dumps(out, indent=2))
        else:
            # KONTROLLZEICHEN NEUTRALISIEREN, wie es `_cmd_verify` seit dem 2026-07-09 tut
            # (verify-lens L3). Der `origin` kommt aus der GEPARSTEN Beweisdatei, ist also vom
            # Aussteller kontrolliert. Gemessen mit einem Proof, dessen Origin-Zeile
            # `\x1b[2K\x1b[G` traegt: das Terminal loescht die FAIL-Zeile und zeigt eine
            # gefaelschte PASS-Zeile.
            #
            # NEU IN 3.8.0 IST DIE VERSCHAERFUNG, nicht der Spoof: der Zusatz `(expected …)` kommt
            # aus der Erwartung des PRUEFERS, die der Angreifer nicht schreiben kann — und haengt
            # damit hinter dessen gefaelschten Text. Die erfundene Zeile las sich als ausdruecklich
            # bestaetigter Origin-Treffer. `--json` war und ist sicher (json.dumps escapt).
            origin_note = ""
            if args.expected_origin is not None:
                origin_note = (" (expected)" if res["origin"] == args.expected_origin
                               else f" (expected {_safe_line(str(args.expected_origin))})")
            print(f"[{'PASS' if res['log_ok'] else 'FAIL'}] "
                  f"log-signature: {_safe_line(str(res['origin']))}{origin_note}")
            n_ok = sum(1 for w in res["witnesses"].values() if w["ok"])
            print(f"[{'PASS' if res['witnesses_ok'] else 'FAIL'}] witness-quorum: "
                  f"{n_ok} valid of {len(res['witnesses'])} known (threshold {args.threshold})")
            # DEEP-GATE re-gate F-6: the reason a witness did not count belongs on the HUMAN path too,
            # not only in --json. Without it an origin-excluded witness and a bad-signature one printed
            # the same "N valid of M known" line — the reader most likely to act is the one who sees
            # nothing. One indented line per non-verifying witness that carries a detail (name+keyID is
            # attacker-influenced, so neutralise both).
            for wname, w in res["witnesses"].items():
                if not w["ok"] and w.get("detail"):
                    print(f"        - {_safe_line(str(wname))}: {_safe_line(str(w['detail']))}")
            print(f"[{'PASS' if res['inclusion_ok'] else 'FAIL'}] merkle-inclusion: "
                  f"index {res['index']} of {res['tree_size']}")
            # Der Textpfad ist der, den ein Mensch liest — und er las bisher `[FAIL] log-signature:
            # None` fuer einen Fehler in der EIGENEN Kommandozeile. Der Grund gehoert daneben.
            # `_safe_line` ist hier VORSORGLICH, und das ist der ehrliche Wortlaut: zwei der vier
            # Gruende interpolieren `{exc}`, dessen Text diese Datei nicht bestimmt und dessen
            # Formen sich nicht aufzaehlen lassen. Drei Sonden mit ESC, Zeilenumbruch-Injektion und
            # NUL erzeugten KEIN Steuerzeichen im detail — die Parse-Fehler sind bibliothekseigen.
            # Ein gemessenes Leck ist das also nicht; die Umwicklung kostet nichts und deckt die
            # Formen, die ich nicht kenne. Der JSON-Pfad ist ueber json.dumps ohnehin sicher.
            if res.get("detail"):
                print(f"  reason: {_safe_line(str(res['detail']))}")
            print("=> OK" if res["ok"] else "=> FAILED")
        return 0 if res["ok"] else 1
    except (ProofBundleError, OSError, ValueError, AttributeError, KeyError, TypeError) as exc:
        # never a raw traceback (D-1): I/O + parse + verdict-shape errors all fail closed to ERROR/return 2.
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            _err(exc)
        return 2


def _cmd_hf_token(args: argparse.Namespace) -> int:
    from .bundle import load_bundle  # noqa: PLC0415
    from .hf_evals import receipt_token, verify_receipt_token  # noqa: PLC0415
    try:
        if args.verify:
            token = args.bundle_or_token
            if token.endswith(".txt") or "/" in token:
                with _open_input(token) as handle:
                    token = _read_capped(handle).strip()
            result, _bundle = verify_receipt_token(token)
            for check in result.checks:
                print(_safe_line(str(check)))   # RT-06 (L3-600-08): same row discipline as `verify`
            print("=> OK" if result.ok else "=> FAILED")
            return 0 if result.ok else 1
        token = receipt_token(load_bundle(args.bundle_or_token))
        print(token)
        return 0
    except (ProofBundleError, OSError, ValueError) as exc:   # file/JSON/format errors → clean exit
        _err(exc)
        return 2


def _cmd_audit_challenge(args: argparse.Namespace) -> int:
    from .persample import audit_challenge  # noqa: PLC0415
    # No silent downgrade: partial beacon flags must not fall through to the weakest self-challenge mode, and the
    # two strong modes (auditor nonce vs beacon) must not be silently mixed with beacon quietly winning.
    _beacon_flags = (args.beacon_randomness, args.beacon, args.round)
    if any(f is not None for f in _beacon_flags) and not all(f is not None for f in _beacon_flags):
        print("ERROR: beacon mode needs --beacon-randomness, --beacon and --round together "
              "(partial flags would silently downgrade to the grindable self-challenge mode)", file=sys.stderr)
        return 2
    # THE NONCE IS JUDGED BY THE BYTES THE CHALLENGE USES, not by its spelling. An empty nonce is a nonce that
    # was asked for and not given (deep gate at d97de8e5, L3-620v3-CLI-EMPTY-OPTION-01), and the first fix
    # refused only the spelling "". `bytes.fromhex` skips ASCII whitespace, so " ", "\t" or "\n" decoded to
    # b"", the command derived exactly the grindable self-challenge indices and called them "auditor-nonce"
    # with exit 0 (deep gate at 99f76ceb, L3-620v4-T11-NONCE-WS-01). Decoded here, once, before any mode is
    # chosen; a nonce that decodes to no bytes is refused, whatever its spelling.
    nonce = b""
    if args.nonce is not None:
        try:
            nonce = bytes.fromhex(args.nonce)
        except ValueError as exc:
            _err(exc)
            return 2
        if not nonce:
            print("ERROR: --nonce decodes to no bytes (empty, or only whitespace); give the auditor's fresh "
                  "nonce, or leave the flag out for the self-challenge sanity check", file=sys.stderr)
            return 2
    if args.beacon_randomness is not None and args.nonce is not None:
        print("ERROR: --nonce and --beacon-randomness are mutually exclusive — pick one challenge mode",
              file=sys.stderr)
        return 2
    try:
        if args.beacon_randomness is not None:
            from .beacon import beacon_audit_challenge  # noqa: PLC0415
            req = beacon_audit_challenge(
                args.root, args.n, args.k,
                pulse_randomness=bytes.fromhex(args.beacon_randomness),
                beacon=args.beacon, round_=args.round)
            indices, mode = req.indices, "beacon"
        else:
            indices = audit_challenge(args.root, args.n, args.k, nonce)
            # The label follows the decoded nonce: "auditor-nonce" only when the challenge used a nonce.
            mode = "auditor-nonce" if len(nonce) > 0 else "self-challenge"
    except (ProofBundleError, ValueError) as exc:
        _err(exc)
        return 2
    if args.json:
        out = {"indices": indices, "n": args.n, "k": args.k, "mode": mode}
        if mode == "beacon":
            out["beacon"] = args.beacon
            out["round"] = args.round
        print(json.dumps(out))
    else:
        if mode == "self-challenge":
            print("WARNING: self-challenge mode (no --nonce/--beacon) is a sanity check only — "
                  "a producer can grind by re-salting; real audits supply a fresh nonce or a "
                  "public beacon pulse from a round AFTER the receipt timestamp", file=sys.stderr)
        print(" ".join(str(i) for i in indices))
    return 0


def _cmd_verify_opening(args: argparse.Namespace) -> int:
    from .persample import verify_sample_opening  # noqa: PLC0415
    try:
        with _open_input(args.opening) as handle:
            opening = loads_strict(_read_capped(handle))   # WP-C1: duplicate keys rejected
        res = verify_sample_opening(opening, args.root, args.n)
    except (ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    if args.json:
        print(json.dumps(res))
    else:
        # dieselbe Klasse: eine beschriftete Zeile mit einem Verifizierer-Wert geht durch
        # `_safe_line`. Wo der Wert ohnehin fest ist, kostet das nichts — und es nimmt jedem
        # kuenftigen Leser die Frage ab, ob GENAU DIESER Wert fremdkontrolliert sein kann.
        print(f"[{'PASS' if res['ok'] else 'FAIL'}] sample-opening: {_safe_line(str(res['detail']))}")
        if res["ok"]:
            print(json.dumps(res["record"], indent=2))
        print("=> OK" if res["ok"] else "=> FAILED")
    return 0 if res["ok"] else 1


def _cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run_demo  # noqa: PLC0415
    from .evalclaim import EvalClaimError  # noqa: PLC0415
    try:
        return run_demo(as_json=args.json)
    except EvalClaimError as exc:
        # F10 (2026-07-12): `demo` emits an eval receipt, which needs the RFC 8785 canonicalizer from the
        # [eval] extra. On a bare install that raised a raw traceback; surface the clean, actionable message
        # (it already names the install command) with a non-zero exit instead.
        print(f"proofbundle demo: {_safe_line(str(exc))}", file=sys.stderr)
        return 2


def _cmd_prereg(args: argparse.Namespace) -> int:
    from .prereg import prereg_hash, verify_prereg  # noqa: PLC0415
    try:
        if args.check is not None:
            from .evalclaim import decode_eval_claim  # noqa: PLC0415
            # Release-review CRITICAL: --check MUST verify the receipt (Ed25519 + Merkle) BEFORE trusting its
            # prereg_sha256 — the old load_bundle+manual-decode read an UNAUTHENTICATED claim, so a forged/unsigned
            # bundle with a doctored prereg_sha256 got a false PASS (the exact anti-cherry-picking bypass this guards).
            claim = decode_eval_claim(args.check)
            if claim is None:
                print("=> FAILED: not a valid, issuer-bound eval receipt", file=sys.stderr)
                return 1
            res = verify_prereg(args.protocol, claim)
            if args.json:
                print(json.dumps(res))
            else:
                print(f"[{'PASS' if res['ok'] else 'FAIL'}] prereg: {_safe_line(str(res['detail']))}")
            return 0 if res["ok"] else 1
        h = prereg_hash(args.protocol)
        if args.json:
            print(json.dumps({"prereg_sha256": h}))
        else:
            print(h)
            print("place this in the eval claim's prereg_sha256 BEFORE running the eval",
                  file=sys.stderr)
        return 0
    except (ProofBundleError, OSError, ValueError, KeyError) as exc:
        _err(exc)
        return 2


def _cmd_evalcard(args: argparse.Namespace) -> int:
    from .evalcard import evaluation_card_hash, verify_evaluation_card  # noqa: PLC0415
    try:
        if args.check is not None:
            from .evalclaim import decode_eval_claim  # noqa: PLC0415
            # Mirrors _cmd_prereg's release-review CRITICAL fix: --check MUST verify the receipt
            # (Ed25519 + Merkle) BEFORE trusting its evaluation_card_sha256 — reading an
            # UNAUTHENTICATED claim would let a forged/unsigned bundle with a doctored digest PASS.
            claim = decode_eval_claim(args.check)
            if claim is None:
                print("=> FAILED: not a valid, issuer-bound eval receipt", file=sys.stderr)
                return 1
            res = verify_evaluation_card(args.card, claim)
            if args.json:
                print(json.dumps(res))
            else:
                print(f"[{'PASS' if res['ok'] else 'FAIL'}] evalcard: {_safe_line(str(res['detail']))}")
            return 0 if res["ok"] else 1
        h = evaluation_card_hash(args.card)
        if args.json:
            print(json.dumps({"evaluation_card_sha256": h}))
        else:
            print(h)
            print("place this in the eval claim's evaluation_card_sha256 BEFORE signing the receipt",
                  file=sys.stderr)
        return 0
    except (ProofBundleError, OSError, ValueError, KeyError) as exc:
        _err(exc)
        return 2


# ── anchor operations (WP-A/B/C): OpenTimestamps evidence-pack lifecycle ─────────────────────────────
def _resolve_canonical_root(args: argparse.Namespace) -> bytes:
    """The exact 32-byte root the OTS proof must commit to: SHA-256 of ``--target-file`` OR the raw
    ``--canonical-root-hex``. Exactly one is required (malformed input → ValueError → exit 2)."""
    import hashlib  # noqa: PLC0415
    tf = getattr(args, "target_file", None)
    rh = getattr(args, "canonical_root_hex", None)
    if tf is not None and rh is not None:
        raise ValueError("give either --target-file or --canonical-root-hex, not both")
    if tf is not None:
        # --target-file is the user's OWN artifact to anchor and MAY legitimately exceed the input_bytes
        # verify budget, so it is not capped — but hash it in 1 MiB chunks so a large file bounds memory
        # instead of read()-ing the whole file in at once (bug-hunt adversarial re-audit, 3.6.2).
        h = hashlib.sha256()
        with open(tf, "rb") as handle:
            for _chunk in iter(lambda: handle.read(1 << 20), b""):
                h.update(_chunk)
        return h.digest()
    if rh is not None:
        root = bytes.fromhex(rh.strip().lower())
        if len(root) != 32:
            raise ValueError("--canonical-root-hex must be a 32-byte (64 hex char) SHA-256")
        return root
    raise ValueError("need --target-file or --canonical-root-hex (the exact bytes the proof stamps)")


def _expected_pack_root(args: argparse.Namespace) -> bytes:
    """The 32-byte root the relying party expects the evidence pack's timestamp to commit to (Nachtrag 32, the
    High): the SHA-256 of ``--target-file`` OR the 32 bytes of ``--expected-root`` (standard base64). Exactly
    one is required; neither or both is malformed input (ValueError → exit 2). Computed INDEPENDENTLY of the
    pack, so it is compared to, never taken from, the pack's own canonicalRoot."""
    import hashlib  # noqa: PLC0415
    tf = getattr(args, "target_file", None)
    er = getattr(args, "expected_root", None)
    if (tf is None) == (er is None):
        raise ValueError("anchor verify-pack needs exactly one of --target-file or --expected-root: the proof "
                         "timestamps a root, and without the target you mean, a valid timestamp over an "
                         "attacker-chosen root proves nothing about your evidence")
    if tf is not None:
        h = hashlib.sha256()
        with open(tf, "rb") as handle:
            for _chunk in iter(lambda: handle.read(1 << 20), b""):
                h.update(_chunk)
        return h.digest()
    if er is None:   # never reached after the check above; it narrows the type for mypy
        raise ValueError("anchor verify-pack needs exactly one of --target-file or --expected-root")
    try:
        root = decode_b64(er)
    except (ValueError, TypeError) as exc:
        raise ValueError("--expected-root is not valid base64") from exc
    if len(root) != 32:
        raise ValueError("--expected-root must decode to 32 bytes (a SHA-256 canonical root)")
    return root


def _parse_bundled_headers(specs) -> dict:
    """Parse repeatable ``HEIGHT:MERKLEROOT_HEX`` into a ``{height: root_hex}`` map for the pack's frozen
    EVIDENCE block (WP-A1: producer-controlled, never trusted at verify). Malformed → ValueError."""
    out: dict = {}
    for spec in specs or []:
        height, root_hex = _parse_header_spec("--bundled-header", spec)
        out[height] = root_hex
    return out


def _cmd_anchor_upgrade(args: argparse.Namespace) -> int:
    """WP-A1: bundle an UPGRADED OpenTimestamps proof into a self-contained, calendar-independent
    evidence pack. A still-PENDING proof is refused (exit 3, never a fake pass): upgrading it (embedding
    the Bitcoin block-header path) needs the OpenTimestamps client + a Bitcoin confirmation, which is
    time-gated and outside this tool. Structural binding is fail-closed here (exit 2 on unbound)."""
    from .anchors_ots import ots_binding_held, verify_opentimestamps  # noqa: PLC0415
    from .evidence_pack import (  # noqa: PLC0415
        build_evidence_pack, describe_proof, ots_upgraded_proof_is_self_contained,
    )
    try:
        with _open_input(args.proof, binary=True) as handle:
            proof = _read_capped_bytes(handle)
        canonical_root = _resolve_canonical_root(args)
        # fail-closed structural binding: the proof MUST commit to exactly this root (a mismatch is a
        # malformed request, not a lifecycle state). needs_rp_trust/pending here are fine — they mean
        # bound-but-not-yet-confirmed. Everything else is a hard binding error, read by membership: the
        # list of refusals this line carried did not know `over_budget`, so an over-cap proof fell through
        # to the pending branch and was told to run `ots upgrade`, which can never help (229B-01).
        binding = verify_opentimestamps(proof, canonical_root, frozen={})
        if not ots_binding_held(binding):
            # RT-06 sweep follow-up (2026-09-05): this ERROR line was MISSED by the first pass, which
            # matched the literal `{exc}` instead of enumerating every stderr writer — the same
            # symptom-vs-class mistake the class is about. `binding['detail']` is built by
            # anchors_ots from the attacker's proof bytes (it renders the bytes it got), so it is
            # untrusted text on a labelled line.
            _err(binding["detail"])
            return 2
        info = describe_proof(proof)
        if not ots_upgraded_proof_is_self_contained(proof):
            # §7.1 invariant at the CLI: PENDING (or empty) is never a pass and never gets a pack.
            msg = {"schema": "proofbundle.anchor_upgrade.v1", "ok": False, "wrote": None,
                   "state": info["state"], "selfContained": False,
                   "detail": ("proof is not upgraded yet — no self-contained pack written. Upgrading a "
                              "pending proof embeds the Bitcoin block-header path and needs the "
                              "OpenTimestamps client after a Bitcoin confirmation (time-gated): run "
                              "`ots upgrade <proof>.ots`, then re-run `proofbundle anchor upgrade`."),
                   "provenCalendars": info["provenCalendars"],
                   "provenCalendarOperators": info["provenCalendarOperators"]}
            if getattr(args, "json", False):
                print(json.dumps(msg, indent=2, ensure_ascii=False))
            else:
                # dieselbe Klasse wie `anchor verify-pack` darunter: `msg['detail']` stammt aus
                # der OTS-Pruefung, die es aus einem Ausnahmetext bauen kann.
                print(f"[anchor upgrade] NOT UPGRADED ({_safe_line(str(info['state']))}) — "
                      f"{_safe_line(str(msg['detail']))}")
                if info["provenCalendars"]:
                    print(f"  calendars carrying it: {_safe_line(', '.join(map(str, info['provenCalendars'])))} "
                          f"(operators: {_safe_line(', '.join(map(str, info['provenCalendarOperators'])))})")
            return 3
        declared = list(getattr(args, "calendar_declared", None) or [])
        bundled = _parse_bundled_headers(getattr(args, "bundled_header", None))
        pack = build_evidence_pack(canonical_root, proof, declared_calendars=declared or None,
                                   bundled_headers=bundled or None)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(pack, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        report = {"schema": "proofbundle.anchor_upgrade.v1", "ok": True, "wrote": args.out,
                  "state": "upgraded", "selfContained": True,
                  "bitcoinHeights": info["bitcoinHeights"],
                  # provenCalendars = read from the proof's own attestations — an embedded-but-UNVERIFIED
                  # transparency hint (a PendingAttestation URI is unauthenticated, offline-constructible),
                  # NOT cryptographic evidence; declared = producer testimony (verified:false)
                  "provenCalendars": pack["provenCalendars"],
                  "provenCalendarOperators": pack["provenCalendarOperators"],
                  "operatorRedundancy": pack["operatorRedundancy"],
                  "declaredCalendars": pack.get("declaredCalendars", []),
                  "declaredCalendarsVerified": pack.get("declaredCalendarsVerified", False),
                  "bundledHeaderEvidence": pack["bundledHeaderEvidence"],
                  "detail": ("self-contained evidence pack written — verifiable OFFLINE against a "
                             "relying-party Bitcoin header, no calendar needed")}
        if getattr(args, "json", False):
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(f"[anchor upgrade] OK — self-contained pack written to {args.out}")
            print(f"  Bitcoin height(s): {_safe_line(str(report['bitcoinHeights']))}  ·  "
                  f"operator redundancy embedded in the proof (UNVERIFIED transparency hint, "
                  f"not audit evidence): {_safe_line(str(report['operatorRedundancy']))} "
                  f"{_safe_line(str(report['provenCalendarOperators']))}")
            if report["declaredCalendars"]:
                print(f"  declared calendars (producer-claimed, UNVERIFIED, not audit evidence): "
                      f"{_safe_line(', '.join(map(str, report['declaredCalendars'])))}")
            print("  verify offline:  proofbundle anchor verify-pack "
                  f"{args.out} --bitcoin-header <HEIGHT:MERKLEROOT_HEX>")
        return 0
    except (ProofBundleError, OSError, ValueError, KeyError) as exc:
        _err(exc)
        return 2


def _cmd_anchor_verify_pack(args: argparse.Namespace) -> int:
    """WP-A2/WP-C: verify an evidence pack OFFLINE (no network, no calendar). Confirms only against a
    relying-party Bitcoin header (``--bitcoin-header``; the pack's own bundled header is never trusted).
    Exit 0 confirmed · 3 pending / needs-relying-party-header (honest not-pass) · 1 hard fail
    (unbound / block mismatch / malformed pack) · 2 malformed input."""

    from .evidence_pack import describe_proof, verify_evidence_pack  # noqa: PLC0415
    try:
        with _open_input(args.pack) as handle:
            # PB-2026-0718-11 never-raise: route through the bounded strict parser so a pathologically
            # deep pack maps to a clean BundleFormatError (owned RecursionError) instead of a raw
            # RecursionError traceback out of `anchor verify-pack`. loads_strict also caps nodes + int-len.
            pack = loads_strict(_read_capped(handle))
        if not isinstance(pack, dict):
            raise ValueError("evidence pack must be a JSON object")
        # Nachtrag 32 (the High): bind the timestamp to the target the relying party means, BEFORE the OTS proof
        # is evaluated. verify_evidence_pack takes canonicalRoot from the pack itself, so a self-consistent
        # (proof, canonicalRoot) pair timestamps whatever root the pack carries — not necessarily the evidence
        # the verifier cares about. Compute the expected root independently and reject a mismatch here.
        expected_root = _expected_pack_root(args)   # exactly one of --target-file/--expected-root (else exit 2)
        try:
            pack_root = decode_b64(pack["canonicalRoot"])
        except (KeyError, ValueError, TypeError) as exc:
            detail = f"evidence pack is missing or has a non-base64 canonicalRoot: {exc}"
            if getattr(args, "json", False):
                print(json.dumps({"schema": "proofbundle.anchor_verify_pack.v1", "ok": False,
                                  "status": "malformed_pack", "detail": detail}, indent=2, ensure_ascii=False))
            else:
                print(f"[anchor verify-pack] MALFORMED_PACK — {_safe_line(detail)}")
            return 1
        if expected_root != pack_root:
            detail = ("the pack's canonicalRoot is not the expected target root (from --target-file/"
                      "--expected-root): the timestamp does not commit to the evidence you named, so it is "
                      "refused before the OpenTimestamps proof is even read (fail-closed)")
            if getattr(args, "json", False):
                print(json.dumps({"schema": "proofbundle.anchor_verify_pack.v1", "ok": False,
                                  "status": "target_mismatch", "detail": detail}, indent=2, ensure_ascii=False))
            else:
                print(f"[anchor verify-pack] TARGET_MISMATCH — {detail}")
            return 1
        rp = _build_rp_trust(args)   # bitcoin headers (relying-party trust material)
        res = verify_evidence_pack(pack, rp_trust=rp)
        # No-Fake (adversarial deep audit follow-up, 2026-07-17): NEVER echo the pack's own calendar/self-contained
        # fields into the authoritative report — a hand-edited pack can set operatorRedundancy /
        # provenCalendars / selfContained to anything (live repro: operatorRedundancy=3 with fabricated
        # operators under exit 0). RECOMPUTE them from the PROOF BYTES, exactly as `anchor inspect` does, so
        # the report reflects what the proof actually carries, not what the JSON claims. (These embedded
        # calendar figures remain UNVERIFIED transparency hints — a PendingAttestation URI is unauthenticated
        # and offline-constructible — NOT cryptographic redundancy evidence; see build_evidence_pack.)
        recomputed = {"selfContained": False, "provenCalendars": [],
                      "provenCalendarOperators": [], "operatorRedundancy": 0}
        try:
            info = describe_proof(decode_b64(pack["proof"]))
            recomputed = {"selfContained": bool(info["selfContained"]),
                          "provenCalendars": info["provenCalendars"],
                          "provenCalendarOperators": info["provenCalendarOperators"],
                          "operatorRedundancy": int(info["operatorRedundancy"])}
        except (KeyError, ValueError, TypeError):
            pass   # malformed/absent proof — verify_evidence_pack already returns a non-pass; keep safe zeros
        out = {"schema": "proofbundle.anchor_verify_pack.v1", "ok": bool(res.get("ok")),
               "status": res.get("status"), "warn": bool(res.get("warn")),
               "selfContained": recomputed["selfContained"],
               "provenCalendars": recomputed["provenCalendars"],
               "provenCalendarOperators": recomputed["provenCalendarOperators"],
               "operatorRedundancy": recomputed["operatorRedundancy"],
               # declaredCalendars are producer testimony, surfaced as documentation, never as evidence.
               # declaredCalendarsVerified is FORCED False (never mirrored from the pack): declared is
               # unverified BY DEFINITION, and a hand-edited pack must not flip it true — same
               # recompute-over-echo principle as the calendar fields above (No-Fake, 2026-07-17).
               "declaredCalendars": pack.get("declaredCalendars", []),
               "declaredCalendarsVerified": False,
               "detail": res.get("detail", "")}
        for f in ("rp_trusted", "needs_rp_trust", "frozenEvidence", "trustedTime"):
            if f in res:
                out[f] = res[f]
        if getattr(args, "json", False):
            print(json.dumps(out, indent=2, ensure_ascii=False))
        else:
            verdict = "CONFIRMED" if out["ok"] else out["status"].upper()
            # Gleiche Klasse wie `log-signature` / `sample-opening` / `enclave-attestation`: eine
            # beschriftete stdout-Zeile mit einem Wert, den der Aussteller des Beweises frei
            # waehlt. `anchors_ots.py:87`, `anchors_chia.py:163` und `anchors_rfc3161.py:81`
            # bauen dieses `detail` aus einem Ausnahmetext, der Beweis-Bytes tragen kann. Ein
            # Sweep dieser Runde hat die Stelle gefunden, nachdem eine Gegenlesung meldete, dass
            # die Zahl "drei" sich als vollstaendig liest und es nicht ist.
            print(f"[anchor verify-pack] {verdict} — {_safe_line(str(out['detail']))}")
        if out["ok"]:
            return 0
        # pending / needs-RP-header: not corruption, but the relying-party gate is unmet (mirrors
        # verify --require-anchor exit 3). A hard fail (unbound/mismatch/malformed pack) is exit 1.
        if res.get("warn") or res.get("status") in ("needs_rp_trust", "upgraded_unverified", "pending"):
            return 3
        return 1
    except (ProofBundleError, OSError, ValueError, json.JSONDecodeError) as exc:
        _err(exc)
        return 2


def _cmd_anchor_inspect(args: argparse.Namespace) -> int:
    """WP-B1 transparency: print the lifecycle state (pending/upgraded/self-contained) and the
    calendars/operators carrying an OpenTimestamps proof (.ots) or evidence pack. Read-only, no crypto
    trust — it reports state, it never confirms. Exit 0 unless the file cannot be read (exit 2)."""
    from .evidence_pack import describe_proof  # noqa: PLC0415
    try:
        with _open_input(args.path, binary=True) as handle:
            raw = _read_capped_bytes(handle)
        pack = None
        try:
            maybe = loads_strict(raw.decode("utf-8"))
            if isinstance(maybe, dict) and maybe.get("type") == "opentimestamps-evidence-pack":
                pack = maybe
        except (ValueError, UnicodeDecodeError, ProofBundleError):
            # PB-2026-0718-11: loads_strict maps deep nesting (RecursionError) / oversized input to a
            # ProofBundleError; a file that cannot be safely parsed as a pack is simply "not a pack" here,
            # falling through to the raw-proof inspect branch — never a raw RecursionError traceback.
            pack = None
        if pack is not None:
            proof = decode_b64(pack["proof"])
            info = describe_proof(proof)
            info["source"] = "evidence_pack"
            # No-Fake (2026-07-17): do NOT mirror the pack's own selfContained claim. `describe_proof`
            # already returns the AUTHORITATIVE `selfContained`, recomputed from the proof bytes; echoing a
            # second, raw, hand-editable `packSelfContained` field only invites a producer to contradict the
            # recomputed truth (the old field is dropped — the recomputed `info["selfContained"]` stands).
            # No-Fake (adversarial deep audit 2026-07-16): the PROVEN calendars come from describe_proof (the proof
            # itself). An upgraded proof retains none, and we do NOT borrow the producer's declared list into
            # operatorRedundancy — that would surface unverified testimony as evidence. Declared calendars are
            # shown SEPARATELY, always flagged unverified.
            declared = list(pack.get("declaredCalendars") or [])
            if declared:
                info["declaredCalendars"] = declared
                info["declaredCalendarOperators"] = list(pack.get("declaredCalendarOperators") or [])
                # declaredCalendarsVerified is FORCED False, never mirrored from the pack: declared is
                # unverified BY DEFINITION, and a hand-edited pack must not flip it true — consistent with
                # verify-pack (which forces it False for the same reason).
                info["declaredCalendarsVerified"] = False
        else:
            info = describe_proof(raw)
            info["source"] = "ots_proof"
        info["schema"] = "proofbundle.anchor_inspect.v1"
        if getattr(args, "json", False):
            print(json.dumps(info, indent=2, ensure_ascii=False))
        else:
            print(f"[anchor inspect] state={_safe_line(str(info['state']))}  "
                  f"self-contained={info['selfContained']}  "
                  f"heights={_safe_line(str(info['bitcoinHeights']))}")
            if info["provenCalendars"]:
                # RT-06: calendar URLs and operators are read from the PROOF BYTES (producer-controlled).
                print(f"  calendars embedded in the proof (UNVERIFIED transparency hint, not audit "
                      f"evidence): {_safe_line(', '.join(map(str, info['provenCalendars'])))}")
                print(f"  distinct operators (UNVERIFIED transparency hint): "
                      f"{_safe_line(', '.join(map(str, info['provenCalendarOperators'])))} "
                      f"(operator redundancy {_safe_line(str(info['operatorRedundancy']))})")
            else:
                print("  calendars embedded in the proof: none retained "
                      "(an upgraded proof no longer needs a calendar to verify)")
            if info.get("declaredCalendars"):
                print(f"  declared calendars (producer-claimed, UNVERIFIED, not audit evidence): "
                      f"{_safe_line(', '.join(map(str, info['declaredCalendars'])))}")
        return 0
    except (OSError, KeyError, ValueError, TypeError) as exc:
        # TypeError: fail-closed on a non-string declaredCalendars item reaching str.join (a
        # hand-edited pack could carry [123]) — exit 2, never a raw traceback (No-Fake, 2026-07-17).
        _err(exc)
        return 2


def _historical_now_posix(value):
    """Addendum 49b (CX-02/CX-05) / 49c: an explicit historical evaluation instant as POSIX seconds for a verify
    that takes a `now`. None stays None (the wall clock / not judged, unchanged). The value MUST be an ISO-8601
    UTC timestamp ending in a literal `Z` naming a WHOLE second; a zone offset (`+00:00` included) or a naive
    timestamp is a format error, NOT silently re-read as UTC, and a sub-second fraction is a format error, NOT
    silently truncated to the whole second (Addendum R6a-7). Any non-`Z` form, any fractional second, any
    otherwise-unparseable value, and any value not in the past is a fail-closed ValueError (never a silent back-
    or forward-date). The integer is the ONE evaluation time the receipt/attestation is judged at.

    Addendum 49c narrows ONLY this shared helper of the two 49b surfaces (`decision verify --verification-time`
    and `verify-enclave --verification-time`), whose help names the `Z` format. `policy._parse_iso_utc` — used by
    the older `verify --policy --verification-time` path and others — stays broad and unchanged."""
    if value is None:
        return None
    from datetime import datetime, timezone  # noqa: PLC0415
    from .policy import _parse_iso_utc  # noqa: PLC0415
    # 49c: require a literal-`Z` (UTC) instant. _parse_iso_utc would read an offset or a naive time as UTC, so
    # the `Z` promise is enforced HERE, before parsing — a non-`Z` string never reaches the lenient parser.
    dt = _parse_iso_utc(value) if isinstance(value, str) and value.endswith("Z") else None
    if dt is None:
        raise ValueError(f"--verification-time {value!r} is not an ISO-8601 UTC 'Z' timestamp "
                         "(e.g. 2026-01-01T00:00:00Z) — a zone offset or a naive time is not accepted")
    if dt >= datetime.now(timezone.utc):
        raise ValueError("--verification-time must be in the past — it evaluates AS OF a historical instant; "
                         "a future instant is not a historical query")
    # Addendum R6a-7 (`KRAXO-CLOUD-R6A-SIEBEN-P1-VOR-CRIT-JSON-01`): the evaluation time is POSIX-SECONDS. A
    # sub-second fraction cannot be represented and must NOT be silently truncated to the whole second (which
    # read `…00.750000Z` as `…00` and so BEFORE an expiry at `…00.500000Z`, passing an expired receipt). Reject
    # a nonzero fractional second fail-closed, naming the whole-second requirement; a whole second is unchanged.
    # 6.2.1 R6b-5 (Z309): the fraction is judged on the TEXT, before the parse can lose it. The parser keeps six
    # digits, so `…00.0000001Z` reached here as microsecond 0 and passed as the whole second. Every digit of a
    # written fraction must be 0, whatever its length. ISO 8601 allows a comma as the decimal sign, and the
    # parser of Python 3.11 and later accepts it, so the text check reads both separators.
    import re as _re  # noqa: PLC0415
    _frac = _re.search(r"[.,](\d+)Z\Z", value, _re.ASCII)
    if dt.microsecond or (_frac is not None and _frac.group(1).strip("0")):
        raise ValueError(f"--verification-time {value!r} must name a whole second — a sub-second fraction "
                         "is not a representable POSIX-seconds evaluation time and is never silently truncated "
                         "(fail-closed)")
    return int(dt.timestamp())


def _cmd_verify_enclave(args: argparse.Namespace) -> int:
    from .bundle import load_bundle  # noqa: PLC0415
    from .experimental.enclave import (enclave_binding_for,  # noqa: PLC0415
                                       verify_enclave_attestation)
    try:
        bundle = load_bundle(args.receipt)
        with _open_input(args.eat) as handle:
            eat = _read_capped(handle).strip()
        verifier_pub = decode_b64(args.verifier_key)
        # Nachtrag 49b CX-05: a relying party may pin the enclave evaluation time (historical, fixed integer) so
        # an expired EAT exits negative; without it the freshness is not judged (fresh None), the N49 behaviour.
        res = verify_enclave_attestation(
            eat, verifier_pubkey=verifier_pub, expected_binding=enclave_binding_for(bundle),
            expected_profile=args.profile,
            now=_historical_now_posix(getattr(args, "verification_time", None)))
    except (ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    # 6.2.1 R6b-7 (Z309): an explicit instant judges the EAT freshness AS OF that instant, so the output says so.
    _historical = getattr(args, "verification_time", None)
    if args.json:
        _rep = {k: res[k] for k in ("ok", "tier", "profile", "ueid", "nonce_ok", "fresh", "detail")}
        if _historical is not None:
            _rep["verification_time"] = {"mode": "HISTORICAL", "time": _historical}
        print(json.dumps(_rep))
    else:
        # `enclave.py` setzt `detail = f"malformed EAT token: {exc}"` — der Ausnahmetext kann
        # Token-Bytes tragen. Gleiche Behandlung wie oben.
        print(f"[{'PASS' if res['ok'] else 'FAIL'}] "
              f"enclave-attestation: {_safe_line(str(res['detail']))}")
        if res["ok"]:
            print(f"    tier    {_safe_line(str(res['tier']))}")
            print(f"    profile {_safe_line(str(res['profile']))}")
        if _historical is not None:
            print(f"VERIFICATION_TIME: HISTORICAL ({_safe_line(str(_historical))})")
        print("=> OK" if res["ok"] else "=> FAILED")
    return 0 if res["ok"] else 1


def _trace_trusted_keys(paths) -> list:
    """The relying party's keys for ``verify-trace``: each file holds one public JWK or a JWK Set."""
    keys: list = []
    for path in paths:
        with _open_input(path) as handle:
            doc = loads_strict(_read_capped(handle))
        if isinstance(doc, dict) and "keys" in doc:
            if not isinstance(doc["keys"], list) or not doc["keys"]:
                raise BundleFormatError(f"{path}: a JWK Set must hold a non-empty 'keys' array")
            keys.extend(doc["keys"])
        else:
            keys.append(doc)
    return keys


def _cmd_verify_trace(args: argparse.Namespace) -> int:
    from .adapters.trace_record import exit_code, verify_trace_record  # noqa: PLC0415
    try:
        keys = _trace_trusted_keys(args.key)
        with _open_input(args.record, binary=True) as handle:
            raw = _read_capped_bytes(handle)
    except (ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    # A compact JWS in a file usually ends with a newline; the library reads the token exactly, so the
    # surrounding ASCII whitespace is removed here and only here. A JSON record is passed as read.
    if raw.lstrip(b" \t\r\n")[:1] != b"{":
        raw = raw.strip(b" \t\r\n")
    verdict = verify_trace_record(
        raw, trusted_keys=keys, now=args.now, max_age_seconds=args.max_age,
        max_future_skew_seconds=args.max_future_skew, expected_nonce=args.nonce,
        expected_policy_hashes=args.policy_hash, expected_subjects=args.subject,
        expected_transcript_hash=args.transcript_hash)
    code = exit_code(verdict)
    if args.json:
        print(json.dumps(verdict.as_dict(), indent=2))
        return code
    form = f"{verdict.form} ({verdict.alg})" if verdict.form and verdict.alg else (verdict.form or "unknown")
    print(f"FORM: {_safe_line(form)}")
    for check in verdict.result.checks:
        print(f"[{'PASS' if check.ok is True else 'FAIL'}] {check.name}: {_safe_line(str(check.detail))}")
    if verdict.profile is not None:
        print(f"PROFILE: {_safe_line(verdict.profile)} (accepted: {', '.join(verdict.accepted_profiles)})")
    if verdict.policy == "NOT_EVALUATED":
        print("POLICY: NOT_EVALUATED (no relying-party expectation supplied)")
    else:
        print(f"POLICY: {verdict.policy}")
    print("REVOCATION: NOT_EVALUATED (no revocation bundle consumed; TRACE section 3.2.3: no revocation "
          "check was performed)")
    for path, permitted in verdict.unknown_fields:
        print(f"UNKNOWN FIELD: {_safe_line(path)} ({'permitted by the schema' if permitted else 'refused'})")
    for item in verdict.not_checked:
        print(f"NOT CHECKED: {item}")
    blockers = ", ".join(verdict.automation.get("automationBlockers", []))
    print(f"AUTOMATION: safeForAutomation={'true' if verdict.automation.get('safeForAutomation') else 'false'}"
          f" ({blockers})")
    print(f"=> {'OK' if code == 0 else 'FAILED'} (exit {code})")
    if code == 0:
        print("\nThis proves the record was signed by a key you trust, names that key in cnf, is fresh in "
              "your window and meets the expectations you supplied. It does not prove that anything the "
              "record states is true, and it is not a decision: a verified record is evidence for your "
              "policy.")
    return code


def _sigstore_identity(pairs) -> dict | None:
    """The relying party's ``--identity KEY=VALUE`` options as one mapping, or None when none is given. A
    pair without ``=`` and a key given twice are refused here; the reader judges the keys and values."""
    if pairs is None:
        return None
    identity: dict = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep:
            raise ValueError(f"--identity {pair!r} is not KEY=VALUE")
        if key in identity:
            raise ValueError(f"--identity names {key!r} twice")
        identity[key] = value
    return identity


#: The file options of `verify-sigstore`, by dest: each names a file read as wire bytes.
_SIGSTORE_FILES = ("bundle", "trusted_root", "registry_keys", "version_document", "package_json")


def _cmd_verify_sigstore(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone  # noqa: PLC0415

    from .adapters.sigstore_bundle import exit_code, verify_sigstore_bundle  # noqa: PLC0415
    try:
        identity = _sigstore_identity(args.identity)
        files: dict = {}
        for dest in _SIGSTORE_FILES:
            path = getattr(args, dest)
            if path is not None:
                with _open_input(path, binary=True) as handle:
                    files[dest] = _read_capped_bytes(handle)
    except (ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    verdict = verify_sigstore_bundle(
        files["bundle"], trusted_root=files["trusted_root"], artifact_digest=args.artifact_digest,
        profile=args.profile, identity=identity, registry_keys=files.get("registry_keys"),
        expected_subject_name=args.subject_name, tlog_threshold=args.tlog_threshold,
        version_document=files.get("version_document"), package_json=files.get("package_json"))
    code = exit_code(verdict)
    if args.json:
        print(json.dumps(verdict.as_dict(), indent=2))
        return code
    print(f"PROFILE: {_safe_line(str(verdict.profile))} (bundle {_safe_line(str(verdict.bundle_version))})")
    for check in verdict.result.checks:
        print(f"[{'PASS' if check.ok is True else 'FAIL'}] {check.name}: {_safe_line(str(check.detail))}")
    if verdict.signing_times:
        times = ", ".join(datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                          for t in verdict.signing_times)
        print(f"VERIFIED TIME: {times} (log integration or TSA timestamp)")
    if verdict.policy == "NOT_EVALUATED":
        print("POLICY: NOT_EVALUATED (an integrity check failed before the requirements were judged)")
    else:
        print(f"POLICY: {verdict.policy}")
    for note in verdict.notes:
        print(f"NOTE: {_safe_line(note)}")
    for item in verdict.not_checked:
        print(f"NOT CHECKED: {item}")
    blockers = ", ".join(verdict.automation.get("automationBlockers", []))
    print(f"AUTOMATION: safeForAutomation={'true' if verdict.automation.get('safeForAutomation') else 'false'}"
          f" ({blockers})")
    print(f"=> {'OK' if code == 0 else 'FAILED'} (exit {code})")
    if code == 0:
        print("\nThe attestation's signature verified under your supplied trust material, and the selected "
              "profile and supplied requirements passed. A subject names the artifact digest you supplied. "
              "Verified log or TSA timestamps are observer times, not the exact instant of signing. "
              "The predicate remains a claim by its signer; this does not establish that a build was honest.")
    return code


#: The options of `intoto` and `svr` that only one of their two modes reads, by dest and spelling. A mode refuses
#: an option it does not read instead of dropping it (631 part 2, P2 group 1, measured at 063b4e22: `intoto
#: --verify --predicate-version v0.2`, `--evaluator`, `--receipt-uri not-a-uri` and every other export option
#: ended `=> OK` with exit 0 exactly as without them, as did `svr --verify` with `--policy-uri` or `--key`, and
#: an export with `--pub`). `--subject-profile` and `--predicate-version` have no parser default for this reason:
#: the default is applied in the export, so a value given to `--verify` can be told from none.
_INTOTO_EXPORT_OPTIONS = (("out", "--out"), ("key", "--key"), ("new_key", "--new-key"),
                          ("subject_profile", "--subject-profile"), ("subject_name", "--subject-name"),
                          ("subject_sha256", "--subject-sha256"), ("predicate_version", "--predicate-version"),
                          ("evaluator", "--evaluator"), ("receipt_uri", "--receipt-uri"))
_SVR_EMIT_OPTIONS = (("out", "--out"), ("key", "--key"), ("new_key", "--new-key"), ("policy_uri", "--policy-uri"),
                     ("policy_sha256", "--policy-sha256"))


def _options_the_mode_does_not_read(args: argparse.Namespace, command: str, options: tuple) -> bool:
    """True (with a named error) when `args` carries an option of `options`, which the chosen mode does not read;
    an option is given when its value is not None, so an empty value counts as given."""
    given = [flag for dest, flag in options if getattr(args, dest, None) is not None]
    if given:
        mode = "--verify" if args.verify else "the export"
        print(f"ERROR: {command} {mode} does not read {', '.join(given)}; give only the options this mode reads",
              file=sys.stderr)
    return bool(given)


def _dsse_verify_reasons(res: dict, envelope: object, shown: tuple) -> list:
    """The reasons of a failed `intoto --verify` or `svr --verify` that the command has not printed yet.

    Measured on main f79d6c8e: both printed a reason only for the Statement layer and the v0.2 shape, so an
    envelope with empty `signatures` (HCTP vector OP17), a payload in base64 without its padding (OP20), a
    signature under another key, a non-canonical payload or a refused claim field printed `[FAIL]` and
    `=> FAILED` and nothing between. `content_root_detail` is the verifier's merged reason of every check
    but the signature, its parts joined by "; ", and the parts `shown` printed are taken out of it as whole
    parts, so no reason is printed twice. The signature gets its own line wherever the DSSE check ran, which
    is every case but a payload rejected before it: then the verifier read no statement and no content-root
    algorithm.

    A missing v0.1 claim member (`predicate_member_detail`) is printed after the signature line, not with
    the other parts of `content_root_detail` (review of the class fix, round 2): it is the reason added after
    v6.5.0, and with a broken signature it came first, where ac4129f7 printed the signature reason first.
    Every reason the command printed before keeps its place."""
    from .intoto import INTOTO_STATEMENT_PAYLOAD_TYPE  # noqa: PLC0415
    reasons = []
    rest = res.get("content_root_detail") or ""
    nachher = res.get("predicate_member_detail") or ""
    for part in (p for p in shown + (nachher,) if p):
        if rest == part:
            rest = ""
        elif rest.startswith(part + "; "):
            rest = rest[len(part) + 2:]
        elif rest.endswith("; " + part):
            rest = rest[:-len(part) - 2]
        elif "; " + part + "; " in rest:
            rest = rest.replace("; " + part + "; ", "; ", 1)
    if rest:
        reasons.append(rest)
    rejected = res.get("statement") is None and res.get("content_root_alg") is None
    if not res.get("signature_ok") and not rejected:
        ptype = envelope.get("payloadType") if isinstance(envelope, dict) else None
        if ptype != INTOTO_STATEMENT_PAYLOAD_TYPE:
            reasons.append(f"payloadType {ptype!r} is not {INTOTO_STATEMENT_PAYLOAD_TYPE}")
        else:
            reasons.append("no signature verifies under the key given with --pub")
    if nachher:
        reasons.append(nachher)
    return reasons


def _dsse_refused_before_signature(envelope, pub: bytes) -> bool:
    """True when the DSSE layer refuses ``envelope`` before any signature is checked: a payload that is not
    base64 in the required form, a payloadType or signatures member of the wrong form, signatures beyond the
    budget, an envelope that is no object. The same reading the in-toto verifiers make
    (`dsse._verify_and_load`), over the plain dict the strict reader returned. Such an envelope is malformed
    input, exit 2, as under decision, outcome and relation-statement verify (vectors OP17, OP20, F95)."""
    from . import dsse as _dsse  # noqa: PLC0415
    from .intoto import INTOTO_STATEMENT_PAYLOAD_TYPE  # noqa: PLC0415
    try:
        _dsse._verify_and_load(envelope, pub, payload_type=INTOTO_STATEMENT_PAYLOAD_TYPE)
    except (ProofBundleError, ValueError):
        return True
    return False


def _cmd_intoto(args: argparse.Namespace) -> int:

    from .bundle import load_bundle  # noqa: PLC0415
    from .intoto import (  # noqa: PLC0415
        EVAL_RESULT_PREDICATE_TYPE, EVAL_RESULT_PREDICATE_TYPES, export_eval_result_dsse,
        export_eval_result_v02_dsse, receipt_evidence, verify_eval_result_dsse,
    )
    if args.verify:
        if args.pub is None:
            # MJ-1: --verify needs --pub. --pub cannot be argparse-required (these commands also EMIT, where
            # --pub is unused), so guard here — a named error instead of a decode failure on None. The guard
            # still earns its place after the strict-decoder sweep: decode_b64(None) now raises a typed
            # binascii.Error rather than TypeError, which the handler below would turn into a generic
            # "ERROR: base64 field must be str or bytes, got NoneType" — true, but it does not tell the
            # caller which flag is missing.
            print("ERROR: --verify requires --pub", file=sys.stderr)
            return 2
        if _options_the_mode_does_not_read(args, "intoto", _INTOTO_EXPORT_OPTIONS):
            return 2
        try:
            with _open_input(args.receipt) as handle:
                envelope = loads_strict(_read_capped(handle))   # WP-C1: duplicate keys rejected
            pub = decode_b64(args.pub)
            # BOTH eval-result versions, each under its own contract: the library judges the type the
            # statement declares (v0.1 with the members it requires, v0.2 with its shape), and the type
            # check happens here, against the two types, so a signed v0.2 envelope is not refused for
            # being v0.2.
            res = verify_eval_result_dsse(envelope, pub, expected_predicate_type=None)
        except (OSError, ValueError, ProofBundleError, TypeError) as exc:
            _err(exc)
            return 2
        pt = res.get("predicate_type")
        ok = bool(res["ok"]) and isinstance(pt, str) and pt in EVAL_RESULT_PREDICATE_TYPES
        note = "" if pt == EVAL_RESULT_PREDICATE_TYPE else f"  (predicateType {_safe_line(repr(pt))})"
        print(f"[{'PASS' if ok else 'FAIL'}] eval-result attestation{note}")
        if res.get("statement_ok") is False:
            print(f"    {_safe_line(res['statement_detail'])}")
        if res.get("predicate_shape_ok") is False:
            print(f"    {_safe_line(res['predicate_shape_detail'])}")
        if not ok:
            shown = tuple(res[detail] for key, detail in (("statement_ok", "statement_detail"),
                                                          ("predicate_shape_ok", "predicate_shape_detail"))
                          if res.get(key) is False)
            for reason in _dsse_verify_reasons(res, envelope, shown):
                print(f"    {_safe_line(reason)}")
            if res.get("statement") is not None and not (isinstance(pt, str) and pt in EVAL_RESULT_PREDICATE_TYPES):
                types = ", ".join(EVAL_RESULT_PREDICATE_TYPES)
                print(f"    {_safe_line(f'predicateType {pt!r} is neither of {types}')}")
        print("=> OK" if ok else "=> FAILED")
        if not ok and _dsse_refused_before_signature(envelope, pub):
            return 2
        return 0 if ok else 1

    from .evalclaim import decode_eval_claim  # noqa: PLC0415
    # The version decides which flags mean something; a flag the chosen version does not read is refused,
    # never silently dropped. Checked before the signer, so --new-key writes no key for a refused call.
    if _options_the_mode_does_not_read(args, "intoto", (("pub", "--pub"),)):
        return 2
    if args.out is None:
        print("ERROR: the export needs --out <file>", file=sys.stderr)
        return 2
    version = args.predicate_version if args.predicate_version is not None else "v0.1"
    profile = args.subject_profile if args.subject_profile is not None else "receipt"
    evaluator = args.evaluator
    if version == "v0.1":
        if evaluator is not None or args.receipt_uri is not None:
            print("ERROR: --evaluator and --receipt-uri apply to --predicate-version v0.2 only",
                  file=sys.stderr)
            return 2
    elif version == "v0.2":
        if not isinstance(evaluator, str) or not evaluator:
            print("ERROR: --predicate-version v0.2 requires --evaluator <URI> (the party that ran the "
                  "evaluation; there is no default)", file=sys.stderr)
            return 2
    else:
        print(f"ERROR: unknown --predicate-version {_safe_line(repr(version))}", file=sys.stderr)
        return 2
    signer = _resolve_signer(args)
    if signer is None:
        return 2
    try:
        if version == "v0.2":
            # ONE READ: the evidence digest names exactly the bytes the claim is decoded from, the whole
            # receipt file with its signature, never its internal Merkle root.
            with _open_input(args.receipt, binary=True) as handle:
                raw = _read_capped_bytes(handle)
            bundle = loads_strict(raw.decode("utf-8"))
            if not isinstance(bundle, dict):
                raise BundleFormatError(f"bundle must be a JSON object, got {type(bundle).__name__}")
        else:
            bundle = load_bundle(args.receipt)
        claim = decode_eval_claim(bundle)
        if claim is None:
            print("=> FAILED: not a valid, issuer-bound eval receipt", file=sys.stderr)
            return 1
        roots = recompute_merkle_root_b64(bundle)
        if version == "v0.2":
            model = None
            if profile == "public-model":
                # The public model is disclosed as the subject; the predicate identifies it once, by the
                # same name and digest, instead of by a salted commitment.
                model = {"name": args.subject_name,
                         "digest": {"sha256": (args.subject_sha256 if args.subject_sha256 is not None else "").lower()}}
            envelope = export_eval_result_v02_dsse(
                claim, signer, evaluator_id=str(evaluator), subject_profile=profile,
                subject_name=args.subject_name, subject_sha256=args.subject_sha256,
                root_b64=roots.get("stated_b64"), model=model,
                evidence=[receipt_evidence(raw, uri=args.receipt_uri)])
        else:
            envelope = export_eval_result_dsse(
                claim, signer, subject_profile=profile, subject_name=args.subject_name,
                subject_sha256=args.subject_sha256, root_b64=roots.get("stated_b64"))
    except (OSError, ValueError, ProofBundleError) as exc:
        _err(exc)
        return 2
    _write_envelope(args.out, envelope)
    if version == "v0.2":
        print(f"wrote in-toto eval-result v0.2 attestation {args.out} (subject profile: {profile})")
    else:
        print(f"wrote in-toto eval-result attestation {args.out} (subject profile: {profile})")
    return 0


def _cmd_svr(args: argparse.Namespace) -> int:

    from .intoto import SVR_PREDICATE_TYPE, export_svr_dsse, verify_svr_dsse  # noqa: PLC0415
    if args.verify:
        if args.pub is None:
            # MJ-1: --verify needs --pub (cannot be argparse-required — this command also EMITs).
            print("ERROR: --verify requires --pub", file=sys.stderr)
            return 2
        if _options_the_mode_does_not_read(args, "svr", _SVR_EMIT_OPTIONS):
            return 2
        try:
            with _open_input(args.receipt) as handle:
                envelope = loads_strict(_read_capped(handle))   # WP-C1: duplicate keys rejected
            pub = decode_b64(args.pub)
            res = verify_svr_dsse(envelope, pub)
        except (OSError, ValueError, ProofBundleError, TypeError) as exc:
            _err(exc)
            return 2
        # RT-06 (L3-600-06): a validly signed SVR whose predicate is not an object / whose properties are
        # not a list of strings printed `[PASS] SVR attestation` and THEN crashed on the dereference. The
        # shape is now part of the library verdict (verify_svr_dsse: predicate_shape_ok); a malformed
        # statement is malformed input (exit 2) and no PASS line is ever printed before every dereference
        # this command performs has been type-checked.
        # ONLY A SIGNED STATEMENT HAS A MALFORMED PREDICATE (deep gate D for 7.0.0, C700R2-L2-01, P1 at J2): this
        # exit came before the signature verdict, so an envelope whose signature did not verify ended with exit 2
        # when its unsigned predicate was malformed, and a validly signed payload that is JSON but no Statement
        # object (`null`, `[1]`) ended with exit 2 while one that is no JSON at all ended with exit 1. The
        # changelog promises exit 1 for both, and `intoto --verify` gives it. The signature comes first, a payload
        # that is no statement is a failed check like under `intoto --verify`, and only a validly signed statement
        # whose SVR predicate has the wrong shape is malformed input here. Every other case takes the FAIL path
        # below, where `ok` is False, so no property is dereferenced.
        # A STATEMENT IS WHAT THE STATEMENT LAYER ACCEPTS, AN SVR STATEMENT ONE OF THE SVR TYPE (deep gate E of 7.0.0,
        # cloud lens L2, C700E-L2-02): the test was `isinstance(statement, dict)`, so a validly signed `{}`, which has
        # no `_type`, and a statement of a foreign predicateType each ended with exit 2 here, while `intoto --verify`
        # answers 1 for both. Both are a failed check now, and only a statement the layer accepts, of the SVR type,
        # with a predicate of the wrong shape is malformed input.
        if (res.get("predicate_shape_ok") is False and res.get("signature_ok") is True
                and isinstance(res.get("statement"), dict) and res.get("statement_ok") is True
                and res.get("predicate_type_ok") is True):
            _err(f"SVR predicate malformed: {res.get('content_root_detail') or 'shape check failed'}")
            return 2
        pt = res.get("predicate_type")
        note = "" if pt == SVR_PREDICATE_TYPE else f"  (predicateType {pt!r})"
        print(f"[{'PASS' if res['ok'] else 'FAIL'}] SVR attestation{note}")
        if res.get("statement_ok") is False:
            print(f"    {_safe_line(res['statement_detail'])}")
        if not res["ok"]:
            shown = (res["statement_detail"],) if res.get("statement_ok") is False else ()
            for reason in _dsse_verify_reasons(res, envelope, shown):
                print(f"    {_safe_line(reason)}")
        if res["ok"]:
            props = res["statement"].get("predicate", {}).get("properties", [])
            for p in (props if isinstance(props, list) else []):
                # RT-06 (L3-600-08): a property string is signer-controlled; `\n=> OK (forged)` printed as
                # its own row before the real one. One writer, one line per property.
                print(f"    {_safe_line(str(p))}")
        print("=> OK" if res["ok"] else "=> FAILED")
        if not res["ok"] and _dsse_refused_before_signature(envelope, pub):
            return 2
        return 0 if res["ok"] else 1

    from .bundle import load_bundle  # noqa: PLC0415
    if _options_the_mode_does_not_read(args, "svr", (("pub", "--pub"),)):
        return 2
    if args.out is None:
        print("ERROR: the export needs --out <file>", file=sys.stderr)
        return 2
    if args.policy_sha256 is not None and args.policy_uri is None:
        # The digest is written only as the digest OF a policy URI; alone it was dropped and the SVR written without it.
        print("ERROR: --policy-sha256 names the digest of --policy-uri and needs it", file=sys.stderr)
        return 2
    signer = _resolve_signer(args)
    if signer is None:
        return 2
    policy = None
    if args.policy_uri:
        policy = {"uri": args.policy_uri}
        if args.policy_sha256:
            policy["digest"] = {"sha256": args.policy_sha256}
    try:
        bundle = load_bundle(args.receipt)
        envelope = export_svr_dsse(bundle, signer, policy=policy)
    except (OSError, ValueError, ProofBundleError) as exc:
        _err(exc)
        return 2
    _write_envelope(args.out, envelope)
    print(f"wrote in-toto SVR attestation {args.out}")
    return 0


def _cmd_decision_emit(args: argparse.Namespace) -> int:
    from .decision import DecisionReceiptError, emit_decision_receipt  # noqa: PLC0415
    signer = _resolve_signer(args)
    if signer is None:
        return 2
    try:
        with open(args.predicate, encoding="utf-8") as handle:
            predicate = loads_strict(_read_capped(handle))   # WP-C1: a duplicate key must never be signed
        env = emit_decision_receipt(predicate, signer, strict=not args.lenient)
    except (DecisionReceiptError, ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    _write_envelope(args.out, env)
    print(f"wrote decision receipt {args.out}")
    return 0


#: Die Praedikattypen, deren Inhalt DIESES Paket liest. Nur fuer sie ist "predicate ist kein
#: Objekt" ein Formfehler; bei einer fremden Attestation waere dieselbe Aussage eine Anmassung,
#: und ihr Praedikat traegt ohnehin keine Kanten, die dieser Aufloeser lesen wuerde.
_EIGENE_PRAEDIKATTYPEN = (
    "https://b7n0de.com/proofbundle/predicates/decision-receipt/v0.1",
    "https://b7n0de.com/proofbundle/predicates/action-outcome/v0.1",
    "https://b7n0de.com/proofbundle/predicates/relation-statement/v0.1",
)


def _praedikat_ist_positiv_falsch(stmt: dict) -> bool:
    """Traegt ein Statement EINES UNSERER Typen ein `predicate`, das ein positiv falscher Typ ist?

    ENG GEFASST, und die Enge ist der Punkt (deep gate Lauf 8, Jury zu L4-800-01): meine erste
    Fassung fragte nur `"predicate" in stmt` und wies damit auch `predicate: null` ab. in-toto v1
    erlaubt ein fehlendes oder leeres Praedikat, und `relationships: null` ist hier eine bewusst
    gezogene Python/Rust-Paritaetslinie — die Jury hat den breiten Arm deshalb widerlegt, und sie
    hat recht. Ein FEHLENDES und ein NULL-Praedikat bleiben also unberuehrt.

    Positiv falsch heisst: vorhanden, nicht null, und kein Objekt — eine Liste, eine Zeichenkette,
    eine Zahl. Dann ist das Ziel nicht lesbar, und nicht lesbar ist nie Schweigen.
    """
    if str(stmt.get("predicateType") or "") not in _EIGENE_PRAEDIKATTYPEN:
        return False
    if "predicate" not in stmt:
        return False
    wert = stmt["predicate"]
    return wert is not None and not isinstance(wert, dict)


def _praedikat_strukturfehler(stmt: dict) -> list[str]:
    """The errors of the structure check that the standalone verifier of the predicate type applies (in the form
    `decision verify`, `outcome verify` and `relation-statement verify` check without --strict). For a type that is not
    in `_EIGENE_PRAEDIKATTYPEN`, an empty list: this place does not judge it."""
    from .decision import validate_decision_predicate  # noqa: PLC0415
    from .outcome import validate_outcome_predicate  # noqa: PLC0415
    from .relation_statement import validate_relation_statement_predicate  # noqa: PLC0415
    typ = str(stmt.get("predicateType") or "")
    praedikat = stmt.get("predicate")
    # THE `relationships` MEMBER OF A DECISION OR OUTCOME ATTACHMENT is judged by the relation profile, not by this
    # check (docs/predicates/relation.md): `null` counts as absent there, and an unreadable block has codes of its own,
    # `RELATION_MALFORMED_SUCCESSOR` on an attached neighbour and `relation:malformed_ancestor` in a chain. A copy
    # without that member is checked; the signed bytes and the content root stay as they are. The first version left
    # out only `null` (Codex, round 1 of the class fix, P1); a block such as 42 was then refused here, and the
    # conformance case relation-malformed-relationships-successor ended with exit 2 instead of the code of its profile
    # (the circle at 07f9ef3a). For a relation-statement, `relationships` is the required content of its type, and its
    # check keeps the member.
    if (typ in _EIGENE_PRAEDIKATTYPEN[:2] and isinstance(praedikat, dict) and "relationships" in praedikat) or (
            isinstance(praedikat, dict) and "relationships" in praedikat and praedikat["relationships"] is None):
        praedikat = {k: v for k, v in praedikat.items() if k != "relationships"}
    if typ == _EIGENE_PRAEDIKATTYPEN[0]:
        return validate_decision_predicate(praedikat, strict=False)
    if typ == _EIGENE_PRAEDIKATTYPEN[1]:
        return validate_outcome_predicate(praedikat, strict=False)
    if typ == _EIGENE_PRAEDIKATTYPEN[2]:
        return validate_relation_statement_predicate(praedikat)
    return []


def _load_related(paths, pub: bytes, related_pubs=None) -> tuple[dict, list[str]]:
    """relation/v0.1 (--with-related): load DSSE envelopes of RELATED receipts, verify each one
    STANDALONE and key it by its computed content root. Same-key is the default v0.1 contract; WP-A
    (3.4.0) adds POSITION-PAIRED per-target keys via ``--related-pub`` so cross-issuer chains can be
    verified: the i-th ``--related-pub`` is the key the i-th ``--with-related`` target verifies under
    (an empty/absent entry falls back to the main ``pub`` = same-key). Each entry records
    ``verified_under`` (the base64 key the target ACTUALLY verified under — relation_signer checks
    against this, never a claim) and ``subject_digest`` (the target's subject digest — WP-A2/O2
    gegenprobe). A file that fails to load is a usage error (exit 2); an envelope that loads but does
    NOT verify is kept with verified=False, so an attached-but-wrong target FAILS lineage."""
    import base64  # noqa: PLC0415
    from . import anchors as _anchors_mod  # noqa: PLC0415
    from . import dsse as _dsse  # noqa: PLC0415
    from ._statement_payload import load_statement_strict  # noqa: PLC0415
    from .relation import _SHA256_HEX as _RELATION_SHA256_HEX  # noqa: PLC0415
    related: dict = {}
    #: Alle gelesenen Kopien je content root — die Zusammenfuehrung passiert NACH der
    #: Schleife, damit das Ergebnis nicht von der Lesereihenfolge abhaengt (Fund L4-900-01).
    roh: dict[str, list[dict]] = {}
    errs: list[str] = []
    paths = paths or []
    related_pubs = related_pubs or []
    # ONE READER, ONE PAIRING CHECK (deep gate 6.6.0 at d8881edc, iteration 1, finding Z6). B22 put the check in
    # `decision verify` only; `outcome verify` and `relation-statement verify` read the same options through this
    # reader and accepted a `--related-pub` without its target, also one that is no base64 (exit 0), while
    # docs/predicates/relation.md calls it malformed input with exit 2. The reader now checks it itself.
    if len(related_pubs) > len(paths):
        return {}, [f"{len(related_pubs)} --related-pub given for {len(paths)} --with-related: each key is paired "
                    "with the target at its position, and a key without a target is checked by nothing"]
    for i, path in enumerate(paths):
        # position-paired per-target key; empty string or missing = same-key (main pub).
        rp_b64 = related_pubs[i] if i < len(related_pubs) else None
        try:
            verify_key = decode_b64(rp_b64) if rp_b64 else pub
        except (ValueError, TypeError) as exc:
            errs.append(f"cannot decode --related-pub for {path}: {exc}")
            continue
        try:
            with _open_input(path) as handle:
                env = loads_strict(_read_capped(handle))   # WP-C1: duplicate keys rejected
            # One reading, as at every verify site (round 11): the file is already a plain dict, so
            # this changes no verdict here, but no function pairs verify_envelope with load_payload.
            # L3-audit fix: inside the try so a malformed-envelope error names the offending file too.
            verified_raw, body = _dsse._verify_and_load(env, verify_key,
                                                        payload_type="application/vnd.in-toto+json")
            verified = bool(verified_raw)
            root_hex = _anchors_mod.statement_content_root(body).hex()
        except (ProofBundleError, OSError, ValueError) as exc:
            errs.append(f"cannot read --with-related {path}: {exc}")
            continue
        rels = None
        subject_digest = None
        payload_malformed = None
        # PB-2026-0717-01: classify the target's actual subject state so the verifier fails closed
        # on absent/ambiguous/malformed. NEVER silently pick subject[0] from a multi-subject
        # statement (that was the resolver half of the subject-pin fail-open).
        #
        # Deep gate 2026-09-05, finding L4-01 (P1): the SIGNED payload goes through the SAME strict,
        # canonical oracle the standalone verifiers use (`_statement_payload.load_statement_strict`).
        # Before this, a parse failure here (duplicate key, NaN, BOM, non-object) was swallowed into
        # "verified=True, relationships=None, subject absent" — an attached target whose bytes FAIL
        # standalone walked the chain as a verified, edge-less ancestor, and a failing chain hidden
        # behind a duplicate `predicate` key came out VERIFIED (parser-differential at the resolver
        # seam). Now such a target is `payload_malformed`, `verified=False`, and the engine FAILs it
        # with RELATION_TARGET_MALFORMED at any hop. "absent" is no longer a parse-failure disguise.
        subject_digest_state = "absent"
        try:
            stmt = load_statement_strict(body, require_canonical=True)
        except ProofBundleError as exc:
            payload_malformed = str(exc)
            verified = False
            subject_digest_state = "malformed"
            stmt = None
        if stmt is not None:
            if isinstance(stmt.get("predicate"), dict):
                rels = stmt["predicate"].get("relationships")
            elif _praedikat_ist_positiv_falsch(stmt):
                # DER SONST-ARM (deep gate Lauf 8, Fund L4-800-01, P1). Der Zweig darueber zaehlte
                # EINEN Typ auf und hatte kein Sonst — dieselbe Klasse, die der Absatz oben eine
                # Ebene hoeher am 2026-09-05 geschlossen hat, hier eine Ebene tiefer wieder offen.
                # GEMESSEN am Kopf 434e3a3: ein kanonisches, DSSE-gueltiges Statement mit
                # `predicate` als LISTE oder ZEICHENKETTE kam als `verified=True` mit
                # `relationships=None` durch — also stumm. Dieselben Bytes enden standalone mit
                # exit 2. Eine angehaengte Ruecknahme in so einem Statement war damit unsichtbar,
                # waehrend die identische Ruecknahme in einem lesbaren Nachbarn blockt.
                #
                # `predicate` ist im in-toto-Statement ein OBJEKT. Vorhanden und kein Objekt ist
                # deshalb dasselbe wie ein Parse-Fehler: das Ziel ist NICHT lesbar, und
                # "nicht lesbar" ist nie Schweigen. FEHLENDES `predicate` bleibt unberuehrt — das
                # ist ein Statement ohne Kanten und kein Formfehler.
                payload_malformed = (
                    "statement predicate is "
                    f"{type(stmt['predicate']).__name__}, not an object — an attached target whose "
                    "predicate cannot be read is never silence")
                verified = False
                subject_digest_state = "malformed"
                stmt = None
        if stmt is not None:
            # THE CHECK OF ITS OWN TYPE (deep gate 6.6.0 at d8881edc, iteration 1, finding Z4). The docstring
            # promises "verify each one STANDALONE", but only the signature, the strict reading and the shape of
            # the predicate were checked. MEASURED at d8881edc: a correctly signed decision receipt without its
            # required member `decision` arrived as verified=True; with no edge, `decision verify --with-related`
            # ended with exit 0 and ok true, while the same bytes alone give structure_ok false and exit 2. A
            # predicate of one of our types that fails the structure check of its type is now unreadable, as in
            # the two branches above. Foreign types are not judged here (`_praedikat_strukturfehler` answers them
            # with no error).
            # NOT ONLY FOR A PREDICATE THAT IS AN OBJECT (deep gate 6.6.0 at c3472f6f, L6 Z4, P1): the check ran under
            # `isinstance(predicate, dict)`, so a signed statement of one of our types WITHOUT a predicate, or with
            # `predicate: null`, stayed verified=True, and an edge-free `decision verify --with-related` exited 0
            # while the same bytes alone exit 2 ("predicate must be a JSON object"). In-toto lets a statement of a
            # foreign type carry no predicate (`_praedikat_ist_positiv_falsch`); our types each require one.
            struktur = _praedikat_strukturfehler(stmt)
            if struktur:
                payload_malformed = (
                    f"the predicate does not pass the structure check of its type, which the standalone "
                    f"verifier applies: {struktur[0]}")
                verified = False
                subject_digest_state = "malformed"
                stmt = None
        if stmt is not None:
            # WP-A2/O2: the target statement's own subject digest (subject[0].digest.sha256) — the
            # ground truth the edge's optional targetSubjectDigest is gegengeprueft against. Since
            # 2026-10-17 the oracle refuses a target without a usable subject above (malformed), so
            # "absent" is not reached from here; it stays as the second line, as in the Rust verifier.
            subj = stmt.get("subject")
            if not isinstance(subj, list) or not subj:
                subject_digest_state = "absent"
            elif len(subj) != 1:
                subject_digest_state = "ambiguous"   # multiple subjects — do NOT bind subject[0]
            elif (isinstance(subj[0], dict) and isinstance(subj[0].get("digest"), dict)
                  and isinstance(subj[0]["digest"].get("sha256"), str)
                  and _RELATION_SHA256_HEX.match(subj[0]["digest"]["sha256"])):
                subject_digest = subj[0]["digest"]["sha256"]
                subject_digest_state = "present"
            else:
                subject_digest_state = "malformed"   # single subject but no well-formed sha-256
        roh.setdefault(root_hex, []).append({
            "verified": verified, "relationships": rels,
            "verified_under": base64.b64encode(verify_key).decode(),
            "subject_digest": subject_digest,
            "subject_digest_state": subject_digest_state,
            "payload_malformed": payload_malformed,
        })
    # ---- Zusammenfuehrung statt last-wins (deep gate Lauf 9, Fund L4-900-01, P0) ----
    #
    # VORHER stand hier `related[root_hex] = {...}` direkt in der Schleife. Der Schluessel ist der
    # content root des SIGNIERTEN PAYLOADS — er wird also aus dem angehaengten Material ABGELEITET,
    # und der Wert traegt ein VERIFIKATIONSURTEIL. Zwei Anhaenge mit demselben Payload und
    # verschiedenen Umschlaegen kollidieren damit, und die zuletzt gelesene Kopie ersetzte die
    # fruehere still.
    #
    # GEMESSEN am Kopf 8626618: eine angehaengte Kopie mit VERFAELSCHTER SIGNATUR loeschte eine
    # gueltige, verifizierte Ruecknahme. `decision verify --with-related good.json` endet mit exit 3
    # und safeForAutomation=False; dieselbe Aufrufung mit zusaetzlich `--with-related bad.json`
    # endet mit exit 0, safeForAutomation=TRUE und lineage.supersededByAttached=None. Wer eine Datei
    # ANHAENGEN kann, hebt damit eine Ruecknahme auf, ohne einen einzigen Schluessel zu brechen.
    #
    # WARUM `verified` HIER EIN ODER IST und kein UND. Der naheliegende Vorschlag lautet "verified
    # nur, wenn ALLE Kopien verifizieren". Das waere ein Scheinfix: der Angreifer haengt dieselbe
    # kaputte Kopie an, `verified` faellt auf False, die Ruecknahme zaehlt wieder nicht, und der
    # Schaden ist derselbe unter anderem Namen. `verified` beantwortet die Frage "existiert eine
    # gueltige Signatur ueber DIESE Bytes" — und eine verfaelschte Kopie derselben Bytes beantwortet
    # sie nicht mit Nein. Sie beweist nur, dass jemand Bytes veraendern kann.
    #
    # DIE PAYLOAD-FELDER sind bei gleichem root_hex identisch, weil root_hex genau ueber diesen
    # Payload gebildet wird. Weichen sie doch ab, ist eine Annahme dieses Codes verletzt — dann
    # bricht die Aufloesung ab, statt eine der beiden Lesarten zu waehlen.
    #
    # `verified_under` wird DETERMINISTISCH gewaehlt (kleinster Schluessel unter den verifizierenden,
    # sonst kleinster ueberhaupt), damit das Urteil nicht von der Reihenfolge der --with-related
    # Argumente abhaengt. Die same-key-Regel in relation.py:720 vergleicht dieses Feld byte-genau;
    # eine reihenfolgeabhaengige Wahl waere dort eine reihenfolgeabhaengige Autorisierung.
    for root_hex, kopien in roh.items():
        erste = kopien[0]
        if len(kopien) == 1:
            related[root_hex] = erste
            continue
        for feld in ("relationships", "subject_digest", "subject_digest_state", "payload_malformed"):
            if any(k[feld] != erste[feld] for k in kopien):
                errs.append(
                    f"--with-related: {len(kopien)} attachments share content root {root_hex[:12]}… "
                    f"but disagree on {feld!r} — the content root is derived from exactly these "
                    "bytes, so this cannot happen without a broken assumption; refusing to pick one")
                break
        else:
            schluessel = sorted(k["verified_under"] for k in kopien)
            verifizierende = sorted(k["verified_under"] for k in kopien if k["verified"])
            if len({k["verified"] for k in kopien}) > 1 or len(set(schluessel)) > 1:
                # Widerspruch NENNEN statt still aufloesen: der Aufrufer hat zwei Kopien desselben
                # Statements uebergeben, die verschieden ausgehen. Der CLI-Pfad macht daraus exit 2.
                errs.append(
                    f"--with-related: {len(kopien)} attachments share content root {root_hex[:12]}… "
                    f"but verify differently (verified={sorted({k['verified'] for k in kopien})}, "
                    f"keys={len(set(schluessel))}) — a duplicate that disagrees is a contradiction, "
                    "not a tie to be broken silently")
            related[root_hex] = {
                **erste,
                "verified": any(k["verified"] for k in kopien),
                "verified_under": (verifizierende or schluessel)[0],
            }
    return related, errs


def _without_origin_token(obj):
    """Nachtrag 46g (Z309): return a deep copy of ``obj`` with every ``verified_origin`` key removed, at
    any nesting. The per-process origin token (``errors._origin_token`` / ``_compute_origin_token``) lives
    in a verify result and in the ``lineage`` sub-dict so that a downstream check IN THE SAME PROCESS can
    recompute and compare it; it is meaningless outside this process (the HMAC key is per-process and never
    serialised). It must not travel in the CLI's ``--json`` output, where it would otherwise survive a JSON
    round-trip and let a re-read copy confer a positive origin verdict in this process. Stripping it from the
    OUTPUT copy only — the live result dict is untouched — so no verdict changes (narrowing)."""
    if isinstance(obj, dict):
        return {k: _without_origin_token(v) for k, v in obj.items() if k != "verified_origin"}
    if isinstance(obj, list):
        return [_without_origin_token(v) for v in obj]
    return obj


def _cmd_decision_verify(args: argparse.Namespace) -> int:
    from .decision import verify_decision_receipt  # noqa: PLC0415
    if not args.pub:
        print("ERROR: --pub <base64 Ed25519 public key> is required", file=sys.stderr)
        return 2
    policy = None
    if args.policy is not None:   # `--policy ''` names a policy that cannot be read, never no policy
        from .policy import PolicyError, load_policy  # noqa: PLC0415
        from .policy_profiles import resolve_policy_source  # noqa: PLC0415
        try:
            # parity with the eval verify path (L5 audit L5-F3): accept a packaged profile NAME
            # (e.g. decision-receipt-template-v1), not only a file path, via resolve_policy_source.
            policy = load_policy(resolve_policy_source(args.policy))
        except PolicyError as exc:
            _err(exc)
            return 2
    anchors = None
    if getattr(args, "anchors", None) is not None:   # `--anchors ''` is a file that cannot be read
        try:
            with _open_input(args.anchors) as handle:
                anchors = loads_strict(_read_capped(handle))   # WP-C1
        except (ProofBundleError, OSError, ValueError) as exc:
            _err(f"cannot read --anchors: {exc}")
            return 2
        # A FILE WHOSE CONTENT IS THE LIBRARY'S "NO ANCHORS" IS REFUSED LIKE THE EMPTY VALUE (deep gate run 5
        # at d388ed3d, L3-620v5-T14-ANCHORS-NULL-FILE-01, two of three jurors P1). `null` became `anchors=None`, the value of a call
        # without the option, and an empty list is what the anchor layer reads None as
        # (`anchors._anker_lesen`), so both ended with exit 0 exactly like no `--anchors`, while `--anchors ''`
        # ends with exit 2. A relying party who names an anchors file asked for its anchors to be checked.
        if anchors is None or (type(anchors) is list and not anchors):
            _err("cannot use --anchors: the file holds no anchor (JSON null or an empty list); a file named "
                 "with --anchors must hold the anchors to check, and a verify without anchors omits the option")
            return 2
    # Step 10 of Section 3.2 of draft-gruszka-audit-decision-receipts-05 (finding B1, vector F5): the action bytes
    # the relying party holds, read as bytes from a regular file. `--action ''` names a file that cannot be read,
    # never no action; an empty FILE is an action whose bytes are empty and is checked like any other.
    # Section 3.3 (finding B3): the case the relying party chooses and, for the approval case, the approval record bytes
    # (a file, read as bytes). `--approval ''` names a file that cannot be read, never no record.
    approval_record = None
    if getattr(args, "approval", None) is not None:
        try:
            with _open_input(args.approval, binary=True) as handle:
                approval_record = _read_capped_bytes(handle)
        except (ProofBundleError, OSError, ValueError) as exc:
            _err(f"cannot read --approval: {exc}")
            return 2
    # Section 4 (finding B4, Owner choice A on OA-616feb8f26): the relying party's consumption state and the copies of
    # the approval it received, read as bytes and never written. `--consumed ''` names a file that cannot be read.
    # Each option is read by its own name, so that the file-option guard (tests/
    # test_an_option_given_an_empty_value_is_not_dropped.py) and a reader see which option reaches which reader.
    consumed_state = received_copies = None
    if getattr(args, "consumed", None) is not None:
        try:
            with _open_input(args.consumed, binary=True) as handle:
                consumed_state = _read_capped_bytes(handle)
        except (ProofBundleError, OSError, ValueError) as exc:
            _err(f"cannot read --consumed: {exc}")
            return 2
    if getattr(args, "received", None) is not None:
        try:
            with _open_input(args.received, binary=True) as handle:
                received_copies = _read_capped_bytes(handle)
        except (ProofBundleError, OSError, ValueError) as exc:
            _err(f"cannot read --received: {exc}")
            return 2
    action_bytes = None
    if getattr(args, "action", None) is not None:
        try:
            with _open_input(args.action, binary=True) as handle:
                action_bytes = _read_capped_bytes(handle)
        except (ProofBundleError, OSError, ValueError) as exc:
            _err(f"cannot read --action: {exc}")
            return 2
    # Every rule the policy sets is one this command applies (T16, `policy._regelfehler`): the decision section, the
    # relations rules but `reject_retracted`, the shared fields, and beside `--anchors` the anchor trust material.
    if policy is not None:
        from .policy import _regelfehler  # noqa: PLC0415
        _regel = _regelfehler(policy, "decision verify --anchors" if anchors is not None else "decision verify")
        if _regel is not None:
            _err(f"cannot use --policy: {_regel}")
            return 2
    # A policy the command reads as nothing is refused like the empty value (`_policy_ohne_abschnitt`). Its
    # `anchors` section gives the relying party's trust for the anchors of `--anchors` (`policy_anchor_trust`), so it
    # applies when anchors are checked, and only then (verify lane V4 on 8f2fa980: a policy with only that section
    # beside `--anchors` confirmed an anchor at d388ed3d and was refused here).
    if policy is not None and _policy_ohne_abschnitt(
            policy, ("decision_receipt", "relations") + (("anchors",) if anchors is not None else ())):
        _err("cannot use --policy: the policy holds no decision_receipt section, no relations rule and no anchor trust "
             "beside --anchors, so nothing in it applies to this verify; a verify without a policy omits the option")
        return 2
    try:
        with _open_input(args.envelope) as handle:
            env = loads_strict(_read_capped(handle))   # WP-C1: duplicate keys rejected
        pub = decode_b64(args.pub)
        # WP-A1: relying-party anchor trust for a statement time anchor (CLI flags ∪ policy anchors section;
        # a CLI value wins per key). Built here so a malformed --trusted-tsa-root/--bitcoin-header is exit 2.
        rp_trust = _build_rp_trust(args)
        # TRUST FOR NO ANCHOR (the sweep of deep gate run 7, L3-620v7-T18-SET-RULE-NOT-APPLIED-AT-VERIFY-01): the trust
        # flags give the relying party's trust for the anchors of `--anchors`, and without it no anchor is checked, so
        # they were applied by nothing and the verify ended as without them. The policy's anchors section is refused in
        # that case by `_regelfehler`; the flags are refused here, exit 2.
        if anchors is None and rp_trust:
            raise ValueError(f"anchor trust given without --anchors ({', '.join(sorted(rp_trust))}): the trust applies "
                             "to the anchors named by --anchors, and without them no anchor is checked")
        if policy is not None:
            from .policy import policy_anchor_trust  # noqa: PLC0415
            pol_trust = policy_anchor_trust(policy)
            if pol_trust:
                merged = dict(pol_trust)
                merged.update(rp_trust or {})
                rp_trust = merged
        # B22, the neighbour of the lens on a1b7d468: a `--related-pub` without its `--with-related` target is refused,
        # exit 2. Since the deep gate of 6.6.0 (finding Z6) the check lives in `_load_related`, the one reader of the
        # option, so `outcome verify` and `relation-statement verify` refuse it as this command does.
        related, rel_errs = _load_related(getattr(args, "with_related", None), pub,
                                          getattr(args, "related_pub", None))
        if rel_errs:
            for e in rel_errs:
                _err(e)
            return 2
        # The anchors section was applied above as the relying party's trust, so the verifier gets the policy
        # without it; it refuses any rule it does not apply itself (T16).
        _politik = None if policy is None else {k: v for k, v in policy.items() if k != "anchors"}
        # Nachtrag 49b CX-02: an explicit historical evaluation time (fixed integer) pins the receipt freshness
        # (validity.expiresAt) and, with a policy, the policy lifecycle at one instant; without it the wall clock.
        _eval_now = _historical_now_posix(getattr(args, "verification_time", None))
        result = verify_decision_receipt(env, pub, strict=args.strict, expected_audience=args.aud,
                                         expected_nonce=args.nonce, policy=_politik, anchors=anchors,
                                         rp_trust=rp_trust,
                                         require_derived_subject=args.require_derived_subject,
                                         related=related or None, now=_eval_now, action_bytes=action_bytes,
                                         case=getattr(args, "case", None), approval_record=approval_record,
                                         consumed_state=consumed_state, received_copies=received_copies)
    except (ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    # Addendum R6a-4 (`KRAXO-CLOUD-R6A-SIEBEN-P1-VOR-CRIT-JSON-01`, SPEC 403-410): label a HISTORICAL
    # verification, mirroring the eval verify path. The library already makes safeForAutomation present-tense
    # (a policy expired/not-yet-valid TODAY stays unsafe even when the historical POLICY verdict passes); this
    # surfaces the two lifecycle verdicts so a consumer sees why. CURRENT_POLICY_STATUS is the present-tense
    # lifecycle (read at the real current time); HISTORICAL_POLICY_STATUS is the verdict AS OF the instant.
    # 6.2.1 R6b-7 (Z309): the explicit instant also pins the receipt freshness without a policy, so every accepted
    # historical call is labelled; without a policy both policy statuses read NOT_EVALUATED.
    _vtr = None
    if getattr(args, "verification_time", None) is not None:
        if isinstance(policy, dict):
            from datetime import datetime, timezone  # noqa: PLC0415
            from .policy import policy_expired as _pexp, policy_not_yet_valid as _pnyv  # noqa: PLC0415
            _jetzt = datetime.now(timezone.utc)   # 6.2.1 ZT-01 (Z309): one present reading for both statuses
            _cur_exp, _cur_nyv = _pexp(policy, now=_jetzt), _pnyv(policy, now=_jetzt)
            if _cur_exp is True:
                _cur = "EXPIRED"
            elif _cur_nyv is True:
                _cur = "NOT_YET_VALID"
            elif _cur_exp is None and _cur_nyv is None:
                _cur = "NO_LIFECYCLE_WINDOW"
            else:
                _cur = "VALID"
        else:
            _cur = "NOT_EVALUATED"
        _vtr = {"mode": "HISTORICAL", "time": args.verification_time, "current_policy_status": _cur,
                "historical_policy_status": ("PASS" if result["policy_ok"] else
                                             "FAIL" if result["policy_ok"] is False else "NOT_EVALUATED")}
    code = _decision_verify_exit(result)
    if args.json:
        # Emit an explicit report projection (all check fields; booleans + static/field-derived strings — never
        # key material). Mirrors _cmd_verify/_cmd_verify_enclave: build a fresh dict instead of dumping the
        # opaque verify object verbatim, so a public-key value cannot flow into a clear-text log (CodeQL
        # py/clear-text-logging-sensitive-data).
        report = {k: result[k] for k in (
            "ok", "crypto_ok", "structure_ok", "predicate_type_ok", "signer_trusted", "policy_ok",
            "evidence_bound", "audience_ok", "nonce_ok", "freshness_ok", "anchors_ok",
            "action_outcome_proven", "subject_binding", "subject_derived_ok", "action_bytes_ok", "case_ok",
            "consumption_ok",
            "lineage_ok",   # B22: the outcome of --with-related/--related-pub, named beside the other bindings
            # Findings 01/03 (crypto-review X2): the uniform automation verdict + EvidenceLevel ladder are
            # part of the library result; a pipeline doing `... --json | jq .automation.safeForAutomation`
            # must not get null (indistinguishable from a real "not evaluated"). Emit them here too.
            "automation", "evidence_levels", "lineage", "relations_policy_codes", "warnings", "errors",
        ) if k in result}
        if _vtr is not None:
            report["verification_time"] = _vtr   # R6a-4: the labelled historical report (absent in current mode)
        # Nachtrag 46g: the per-process origin token never travels in CLI output (also not nested in lineage).
        print(json.dumps(_without_origin_token(report), indent=2, default=str))
    else:
        print(_statement_crypto_line(result))
        if result["policy_ok"] is None:
            print("POLICY: NOT_EVALUATED (no decision policy supplied)")
        else:
            print(f"POLICY: {'OK' if result['policy_ok'] else 'FAIL'}")
        print(f"STRUCTURE: {'OK' if result['structure_ok'] else 'FAIL'}")
        if result["audience_ok"] is not None:
            print(f"AUDIENCE: {'OK' if result['audience_ok'] else 'MISMATCH'}")
        if result["nonce_ok"] is not None:
            print(f"NONCE: {'OK' if result['nonce_ok'] else 'MISMATCH'}")
        if result.get("action_bytes_ok") is not None:
            print(f"ACTION: {'OK' if result['action_bytes_ok'] else 'MISMATCH'}")
        if result.get("case_ok") is not None:
            print(f"CASE: {'OK' if result['case_ok'] else 'FAIL'} ({_safe_line(str(args.case))})")
        if result.get("consumption_ok") is not None:
            _verbrauch_zeile = ("NOT CONSUMED (in the state given)" if result["consumption_ok"]
                                else "REFUSE (Section 4, relying party)")
            print(f"CONSUMPTION: {_verbrauch_zeile}")
        if result["anchors_ok"] is not None:
            print(f"ANCHORS: {'OK' if result['anchors_ok'] else 'FAIL'}")
        if result["action_outcome_proven"] is False:
            print("ASSURANCE: actionOutcome=executed is self-asserted (no signed outcomeRef)")
        # SPEC.md §7j: the lineage state is reported, as on the relation-statement verify path, so a
        # DECLARED_UNRESOLVED edge never reads like a VERIFIED one in the text report.
        if isinstance(result.get("lineage"), dict):
            print(f"LINEAGE: {_safe_line(str(result['lineage'].get('lineage')))}")
        if result["subject_binding"] is not None:
            print(f"SUBJECT: {result['subject_binding']['mode']}")
        if result["subject_derived_ok"] is not None:
            print(f"SUBJECT_DERIVED: {'OK' if result['subject_derived_ok'] else 'FAIL'}")
        if _vtr is not None:
            # R6a-4: historical verification is labelled (SPEC 403-410) — CURRENT is the present-tense
            # lifecycle (why safeForAutomation can be NO), HISTORICAL the verdict AS OF the instant.
            print(f"VERIFICATION_TIME: HISTORICAL ({_safe_line(str(args.verification_time))})")
            print(f"CURRENT_POLICY_STATUS: {_vtr['current_policy_status']}")
            print(f"HISTORICAL_POLICY_STATUS: {_vtr['historical_policy_status']}")
        for e in result["errors"]:
            print(f"  - {_safe_line(str(e))}", file=sys.stderr)
        for w in result["warnings"]:
            print(f"  ! {_safe_line(str(w))}", file=sys.stderr)
        # No-Overclaim (§7.4 / lens 1): only assert integrity when crypto actually held — on a crypto FAIL
        # the CRYPTO: FAIL line already says it, and a positive trailer would itself be an overclaim.
        # THE CLOSING SENTENCE SPEAKS FOR THE EXIT CODE, NOT FOR THE SIGNATURE ALONE (deep gate 6.6.0 at c3472f6f,
        # L6 Z6): it was chosen by `crypto_ok`, so a signed foreign predicate refused with exit 2 was told what a
        # verified receipt proves. The sentence of a verified receipt stands only where the command exits 0.
        if code == 0:
            print("\nThis proves the signed decision claim has not been altered. It does not prove the decision "
                  "was correct, legal, safe, or that the action was executed.")
        elif result["crypto_ok"]:
            print(f"\nThe signature holds, but a check this command was asked to make did not hold (exit {code}); "
                  "nothing about the decision is attested beyond the CRYPTO line.")
        elif result["crypto_ok"] is None:
            print("\nThis receipt is malformed; no signature was checked and nothing about the decision is attested.")
        else:
            from . import dsse  # noqa: PLC0415
            _warum = ("no signature was checked" if dsse._no_check_reason(result["errors"]) is not None
                      else "crypto failure")
            print(f"\nThis receipt did NOT verify ({_warum}); nothing about the decision is attested.")
    return code


def _decision_verify_exit(result: dict) -> int:
    """The exit code of `decision verify` for its result. The ladder stood at the end of the command; it moved here
    unchanged so that the command knows its code before it prints its closing sentence (L6 Z6)."""
    # Exit contract (Phase B): 1 crypto fail · 2 malformed/confusion, expiry, or a requested binding, action, case
    # or lineage check that does not hold · 3 crypto OK but policy not satisfied, or the Section 4 refusal.
    # An envelope refused before any signature was checked (crypto_ok None) is malformed input, never a
    # crypto failure (vector F95, a payload without its base64 padding, ended with exit 1).
    if result["crypto_ok"] is None:
        return 2
    if not result["crypto_ok"]:
        return 1
    if not result["structure_ok"]:
        return 2
    # A requested --aud/--nonce binding that does NOT match is a replay / wrong-context failure — fail-closed
    # like the eval verify path, never a silent exit 0 (lens 3 defect).
    if result["audience_ok"] is False or result["nonce_ok"] is False:
        return 2
    # Finding 05: a caller who explicitly requests --require-derived-subject is asking for the same kind of
    # fail-closed binding as --aud/--nonce — an EXTERNAL_ATTESTED subject then must not exit 0.
    if result["subject_derived_ok"] is False:
        return 2
    # A supplied anchor that FAILS to verify (broken / root-mismatched / unknown type) is a tamper
    # signal — fail-closed, never a silent exit 0 (fix-review Finding 3). None = no anchor supplied.
    if result["anchors_ok"] is False:
        return 1
    # Step 10 of Section 3.2 (finding B1, vector F5): supplied action bytes that do not hash to
    # proposedAction.parametersDigest are a requested binding that does not hold — exit 2 like --aud/--nonce here
    # and the decision binding of outcome verify, never exit 0.
    if result.get("action_bytes_ok") is False:
        return 2
    # Section 3.3 (finding B3): the chosen case does not hold — a requested check that fails, exit 2.
    if result.get("case_ok") is False:
        return 2
    # relation/v0.1: a REQUESTED lineage check (edges present or --with-related supplied) that FAILs
    # (cycle, depth, malformed ancestor, attached-but-unverified target) is a tamper/structure signal —
    # fail-closed exit 2, never a silent exit 0. DECLARED_UNRESOLVED stays exit 0 (declared-only is honest).
    if isinstance(result.get("lineage"), dict) and result["lineage"].get("lineage") == "FAIL":
        return 2
    # B22: an attached target that did not verify fails the requested lineage check (lineage_ok False) even
    # when no edge names it and the lineage label is not FAIL; exit 2 like the FAIL above.
    if result.get("lineage_ok") is False:
        return 2
    if result["policy_ok"] is False:
        return 3
    # Section 4 (finding B4, Owner choice A): the relying party refuses an approval its consumption state shows as
    # consumed, a state that is no complete view, or a T past the earliest validUntil of the copies — exit 3.
    if result.get("consumption_ok") is False:
        return 3
    # Nachtrag 49b CX-02: a declared validity.expiresAt that is expired or unreadable is a validity failure —
    # fail-closed, never a silent exit 0 (the Codex finding: an expired but otherwise-valid receipt exited 0).
    # It sits LAST, after the policy check, so it changes ONLY the would-be-exit-0 case: a receipt that is both
    # expired and policy-unmet keeps exit 3 (policy), matching the Rust verify-relation exit code on the same
    # bytes — placing it before the policy check would diverge from Rust (a finding). freshness_ok None = the
    # receipt declared no expiresAt (not applicable); result["ok"] already folds freshness. (outcome/relation
    # verify carry no freshness_ok axis — no sibling.)
    if result["freshness_ok"] is False:
        return 2
    return 0


def _cmd_decision_inspect(args: argparse.Namespace) -> int:
    try:
        with _open_input(args.receipt) as handle:
            obj = loads_strict(_read_capped(handle))   # WP-C1
    except (ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    try:
        statement = loads_strict(decode_b64(obj["payload"])) if isinstance(obj, dict) and "payload" in obj else obj
    except (ProofBundleError, ValueError, TypeError) as exc:   # bad base64 / dup key / not JSON → clean exit, not a traceback
        _err(exc)
        return 2
    predicate = statement.get("predicate", statement) if isinstance(statement, dict) else statement
    try:
        print(json.dumps(predicate, indent=2, ensure_ascii=False))
    except UnicodeEncodeError:
        # TCE-01/02/03 (RE-GATE never-raise): a lone surrogate in the payload crashes the human-readable
        # dump under strict utf-8 stdout — fall back to ascii-escaped output + a clean exit 2, never a raw
        # traceback.
        print(json.dumps(predicate, indent=2, ensure_ascii=True))
        return 2
    return 0


def _cmd_decision_init(args: argparse.Namespace) -> int:
    template = {
        "schemaVersion": "0.1.0",
        "decisionId": "urn:uuid:00000000-0000-0000-0000-000000000000",
        "decisionType": "preActionAuthorization",
        "decidedAt": "2026-01-01T00:00:00Z",
        "decisionMaker": {"id": "https://example.org/decision-platform/gate/v1", "version": {"proofbundle": __version__}},
        "agent": {"id": "agent://example/agent", "version": "0"},
        "principal": {"id": "workload://example/principal"},
        "proposedAction": {"actionType": "tool.call", "target": {"name": "mcp://example/action", "uri": "mcp://example/action"}, "method": "POST", "parametersDigest": {"sha256": "0" * 64}},
        "inputSnapshot": [{"name": "input", "uri": "urn:proofbundle:input:0", "digest": {"sha256": "0" * 64}, "mediaType": "application/json"}],
        "policyBoundary": {"policyEngine": "opa", "policyId": "https://example.org/policy/v1", "policyDigest": {"sha256": "0" * 64}, "decisionPath": "data.example.allow"},
        "evidenceRefs": [],
        "decision": {"verdict": "DENY", "reasonCodes": ["example.reason"], "humanReadableSummary": "", "obligations": [], "allowedScope": []},
        "notChecked": [{"field": "example", "reason": "template", "impact": ""}],
        "decisionChangeConditions": [{"conditionType": "additionalApproval", "description": "", "requiredEvidenceType": "approvalReceipt"}],
        "privacy": {"rawInputsIncluded": False, "redactionProfile": "https://example.org/redaction/v1", "erased": [], "masked": []},
    }
    out = json.dumps(template, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(out + "\n")
        print(f"wrote decision predicate template {args.out}")
    else:
        print(out)
    return 0


# ── Action Outcome Receipt (3.2.0, action-outcome/v0.1, EXPERIMENTAL) ──────────
def _cmd_outcome_init(args: argparse.Namespace) -> int:
    template = {
        "schemaVersion": "0.1.0",
        "outcomeId": "urn:uuid:00000000-0000-0000-0000-000000000000",
        "decisionRef": {"sha256": "0" * 64},
        "executor": {"id": "executor://example/runner", "keyId": ""},
        "requestedActionDigest": {"sha256": "0" * 64},
        "actualActionDigest": {"sha256": "0" * 64},
        "responseDigest": {"sha256": "0" * 64},
        "effectDigest": {"sha256": "0" * 64},
        "status": "executed",
        "performedAt": "2026-01-01T00:00:00Z",
        "policyPurpose": "outcome",
        "traceContext": {"traceparent": ""},
        "limitations": [],
    }
    out = json.dumps(template, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(out + "\n")
        print(f"wrote outcome predicate template {args.out}")
    else:
        print(out)
    return 0


def _cmd_outcome_emit(args: argparse.Namespace) -> int:
    from .outcome import OutcomeReceiptError, emit_outcome_receipt  # noqa: PLC0415
    signer = _resolve_signer(args)
    if signer is None:
        return 2
    try:
        with open(args.predicate, encoding="utf-8") as handle:
            predicate = loads_strict(_read_capped(handle))   # WP-C1: a duplicate key must never be signed
        env = emit_outcome_receipt(predicate, signer, strict=not args.lenient)
    except (OutcomeReceiptError, ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    _write_envelope(args.out, env)
    print(f"wrote outcome receipt {args.out}")
    return 0


def _cmd_outcome_verify(args: argparse.Namespace) -> int:
    from .outcome import verify_outcome_receipt  # noqa: PLC0415
    if not args.pub:
        print("ERROR: --pub <base64 Ed25519 public key> is required", file=sys.stderr)
        return 2
    policy = None
    if getattr(args, "policy", None) is not None:
        # WP-B (3.4.0): the outcome path enforces the trust-policy `relations` section identically to
        # the decision path (require_relation_resolution / reject_superseded / relation_signer /
        # require_relation_target). trust_pack role auth is separate and unchanged.
        from .policy import PolicyError, load_policy  # noqa: PLC0415
        from .policy_profiles import resolve_policy_source  # noqa: PLC0415
        try:
            policy = load_policy(resolve_policy_source(args.policy))
        except PolicyError as exc:
            _err(exc)
            return 2
        from .policy import _regelfehler  # noqa: PLC0415
        _regel = _regelfehler(policy, "outcome")   # T16: every rule the policy sets is one this command applies
        if _regel is not None:
            _err(f"cannot use --policy: {_regel}")
            return 2
        if _policy_ohne_abschnitt(policy, ("relations",)):
            _err("cannot use --policy: the policy holds no relations rule, the only part of a policy an outcome "
                 "receipt is judged by; a verify without a policy omits the option")
            return 2
    # Section 3.4 of draft-gruszka-audit-decision-receipts-05 (finding B2, vectors F6, F7, F8): the effect bytes (a
    # file, read as bytes; every content, the empty file included, is an effect), and the decision receipt the outcome
    # is bound to with its key. `--effect ''` and `--decision ''` name files that cannot be read, never no option;
    # --decision and --decision-pub come together or not at all.
    effect_bytes = None
    if getattr(args, "effect", None) is not None:
        try:
            with _open_input(args.effect, binary=True) as handle:
                effect_bytes = _read_capped_bytes(handle)
        except (ProofBundleError, OSError, ValueError) as exc:
            _err(f"cannot read --effect: {exc}")
            return 2
    decision_env = None
    decision_pub = None
    if (getattr(args, "decision", None) is None) != (getattr(args, "decision_pub", None) is None):
        _err("--decision and --decision-pub go together: the decision receipt is verified under its own key")
        return 2
    if getattr(args, "decision", None) is not None:
        try:
            with _open_input(args.decision) as handle:
                decision_env = loads_strict(_read_capped(handle))
            decision_pub = decode_b64(args.decision_pub)
        except (ProofBundleError, OSError, ValueError) as exc:
            _err(f"cannot read --decision or --decision-pub: {exc}")
            return 2
        if not isinstance(decision_env, dict):
            _err("cannot use --decision: the file holds no DSSE envelope (a JSON object)")
            return 2
    try:
        with _open_input(args.envelope) as handle:
            env = loads_strict(_read_capped(handle))   # WP-C1: duplicate keys rejected
        pub = decode_b64(args.pub)
        related, rel_errs = _load_related(getattr(args, "with_related", None), pub,
                                          getattr(args, "related_pub", None))
        if rel_errs:
            for e in rel_errs:
                _err(e)
            return 2
        result = verify_outcome_receipt(
            env, pub, strict=args.strict,
            expected_decision_ref=args.expected_decision_ref, decision_maker_id=args.decision_maker_id,
            expected_audience=args.aud, expected_nonce=args.nonce,
            require_derived_subject=args.require_derived_subject, related=related or None,
            policy=policy, expected_executor_id=getattr(args, "executor_id", None), effect_bytes=effect_bytes,
            decision_envelope=decision_env, decision_public_key=decision_pub, case=getattr(args, "case", None),
            # The evaluation time T of Section 3.1 for the bound decision's Section 3.2 (review 1 of the B1 to B4
            # series, finding 1), the one helper of decision verify: a whole past second in the 'Z' form, else exit 2.
            now=_historical_now_posix(getattr(args, "verification_time", None)))
    except (ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    code = _outcome_verify_exit(result)
    if args.json:
        report = {k: result[k] for k in (
            "ok", "crypto_ok", "structure_ok", "predicate_type_ok", "decision_bound", "role_separation_ok",
            "execution_proven", "audience_ok", "nonce_ok", "subject_binding", "subject_derived_ok",
            "executor_id_ok", "effect_bytes_ok", "bound_decision_ok", "case_ok",
            # Findings 01/03/16 (crypto-review X2): uniform automation verdict + EvidenceLevel ladder +
            # receiver-corroboration fields are part of the library result — emit them so a --json consumer
            # is not silently blind to them (a jq filter on an absent key is indistinguishable from a real
            # None). executor_role_trusted/receiver_* are None unless the caller supplied a trust_pack.
            "automation", "evidence_levels", "executor_role_trusted", "receiver_bound", "receiver_role_trusted",
            # WP-B: the relations trust-policy verdict on the outcome path (mirrors decision --json).
            "lineage", "lineage_ok", "policy_ok", "relations_policy_codes", "warnings", "errors",
        ) if k in result}
        # Nachtrag 46g: the per-process origin token never travels in CLI output (also not nested in lineage).
        print(json.dumps(_without_origin_token(report), indent=2, default=str))
    else:
        print(_statement_crypto_line(result))
        print(f"STRUCTURE: {'OK' if result['structure_ok'] else 'FAIL'}")
        if result["policy_ok"] is not None:
            print(f"POLICY: {'OK' if result['policy_ok'] else 'FAIL'}")
        if result["decision_bound"] is not None:
            print(f"DECISION_BINDING: {'OK' if result['decision_bound'] else 'MISMATCH'}")
        if result["role_separation_ok"] is not None:
            print(f"ROLE_SEPARATION: {'OK' if result['role_separation_ok'] else 'VIOLATED'}")
        if result.get("executor_id_ok") is not None:
            print(f"EXECUTOR_ID: {'OK' if result['executor_id_ok'] else 'MISMATCH'}")
        if result.get("effect_bytes_ok") is not None:
            print(f"EFFECT: {'OK' if result['effect_bytes_ok'] else 'MISMATCH'}")
        if result.get("bound_decision_ok") is not None:
            print(f"BOUND_DECISION: {'OK' if result['bound_decision_ok'] else 'FAIL'}")
        if result.get("case_ok") is not None:
            print(f"CASE: {'OK' if result['case_ok'] else 'FAIL'} ({_safe_line(str(args.case))})")
        if result["audience_ok"] is not None:
            print(f"AUDIENCE: {'OK' if result['audience_ok'] else 'MISMATCH'}")
        if result["nonce_ok"] is not None:
            print(f"NONCE: {'OK' if result['nonce_ok'] else 'MISMATCH'}")
        if result["execution_proven"] is False:
            print("ASSURANCE: status=executed is self-asserted (no effectDigest/actualActionDigest)")
        # SPEC.md §7j: the lineage state is reported, as on the relation-statement verify path, so a
        # DECLARED_UNRESOLVED edge never reads like a VERIFIED one in the text report.
        if isinstance(result.get("lineage"), dict):
            print(f"LINEAGE: {_safe_line(str(result['lineage'].get('lineage')))}")
        if result["subject_binding"] is not None:
            print(f"SUBJECT: {result['subject_binding']['mode']}")
        if result["subject_derived_ok"] is not None:
            print(f"SUBJECT_DERIVED: {'OK' if result['subject_derived_ok'] else 'FAIL'}")
        for e in result["errors"]:
            print(f"  - {_safe_line(str(e))}", file=sys.stderr)
        for w in result["warnings"]:
            print(f"  ! {_safe_line(str(w))}", file=sys.stderr)
        # THE CLOSING SENTENCE SPEAKS FOR THE EXIT CODE, NOT FOR THE SIGNATURE ALONE (deep gate 6.6.0 at c3472f6f,
        # L6 Z6): it was chosen by `crypto_ok`, so a signed foreign predicate refused with exit 2 was told what a
        # verified receipt proves. The sentence of a verified receipt stands only where the command exits 0.
        if code == 0:
            print("\nThis proves who signed what happened, bound to the referenced decision. It does not prove "
                  "the effect was good, correct or desired.")
        elif result["crypto_ok"]:
            print(f"\nThe signature holds, but a check this command was asked to make did not hold (exit {code}); "
                  "nothing about the outcome is attested beyond the CRYPTO line.")
        elif result["crypto_ok"] is None:
            print("\nThis receipt is malformed; no signature was checked and nothing about the outcome is attested.")
        else:
            from . import dsse  # noqa: PLC0415
            _warum = ("no signature was checked" if dsse._no_check_reason(result["errors"]) is not None
                      else "crypto failure")
            print(f"\nThis receipt did NOT verify ({_warum}); nothing about the outcome is attested.")
    return code


def _outcome_verify_exit(result: dict) -> int:
    """The exit code of `outcome verify` for its result. The ladder stood at the end of the command; it moved here
    unchanged so that the command knows its code before it prints its closing sentence (L6 Z6)."""
    # Exit contract mirrors decision verify: 1 crypto · 2 malformed/confusion/binding-mismatch, a wrong
    # policyPurpose of the predicate included (a structure finding) · 3 a supplied trust policy not satisfied.
    # An envelope refused before any signature was checked (crypto_ok None) is malformed input.
    if result["crypto_ok"] is None:
        return 2
    if not result["crypto_ok"]:
        return 1
    if not result["structure_ok"]:
        return 2
    if result["decision_bound"] is False or result["role_separation_ok"] is False:
        return 2
    # Section 3.4 (finding B2): a requested executor, effect or decision binding that does not hold is the same
    # class as the decision binding above, exit 2.
    if (result.get("executor_id_ok") is False or result.get("effect_bytes_ok") is False
            or result.get("bound_decision_ok") is False or result.get("case_ok") is False):
        return 2
    if result["audience_ok"] is False or result["nonce_ok"] is False:
        return 2
    # Finding 05: a caller who explicitly requests --require-derived-subject is asking for the same kind of
    # fail-closed binding as --aud/--nonce — an EXTERNAL_ATTESTED subject then must not exit 0.
    if result["subject_derived_ok"] is False:
        return 2
    # relation/v0.1 (adversarial-review finding, 2026-07-16): mirror of the decision-verify gate —
    # a REQUESTED lineage check (--with-related / edges present) that FAILs must never exit 0.
    if isinstance(result.get("lineage"), dict) and result["lineage"].get("lineage") == "FAIL":
        return 2
    # B22 on this command (deep gate 6.6.0, review of the fix of finding Z4): an attached target that did not
    # verify fails the requested lineage check (lineage_ok False) even where no edge names it; exit 2.
    if result.get("lineage_ok") is False:
        return 2
    # WP-B: the relations trust-policy gate is exit-3 class, IDENTICAL to the decision path
    # (RELATION_SIGNER_UNAUTHORIZED / RELATION_TARGET_MISMATCH / LINEAGE_REQUIREMENT_FAILED).
    if result["policy_ok"] is False:
        return 3
    return 0


def _cmd_outcome_inspect(args: argparse.Namespace) -> int:
    try:
        with _open_input(args.receipt) as handle:
            obj = loads_strict(_read_capped(handle))   # WP-C1
    except (ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    try:
        statement = loads_strict(decode_b64(obj["payload"])) if isinstance(obj, dict) and "payload" in obj else obj
    except (ProofBundleError, ValueError, TypeError) as exc:
        _err(exc)
        return 2
    predicate = statement.get("predicate", statement) if isinstance(statement, dict) else statement
    try:
        print(json.dumps(predicate, indent=2, ensure_ascii=False))
    except UnicodeEncodeError:
        # TCE-01/02/03 (RE-GATE never-raise): a lone surrogate in the payload crashes the human-readable
        # dump under strict utf-8 stdout — fall back to ascii-escaped output + a clean exit 2, never a raw
        # traceback.
        print(json.dumps(predicate, indent=2, ensure_ascii=True))
        return 2
    return 0


# ── relation-statement (3.5.0, relation-statement/v0.1, EXPERIMENTAL) ──────────
def _cmd_relation_statement_init(args: argparse.Namespace) -> int:
    template = {
        "schemaVersion": "0.1.0",
        "statementId": "urn:uuid:00000000-0000-0000-0000-000000000000",
        "relationships": [{
            "relation": "retracts",
            "targetReceiptDigest": {"digestAlgorithm": "jcs-sha256-v1", "digest": "0" * 64},
            "reasonCode": "withdrawal",
            "reason": "",
            "declaredAt": "2026-01-01T00:00:00Z",
        }],
    }
    out = json.dumps(template, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(out + "\n")
        print(f"wrote relation-statement predicate template {args.out}")
    else:
        print(out)
    return 0


def _cmd_relation_statement_emit(args: argparse.Namespace) -> int:
    from .relation_statement import RelationStatementError, emit_relation_statement  # noqa: PLC0415
    signer = _resolve_signer(args)
    if signer is None:
        return 2
    try:
        with open(args.predicate, encoding="utf-8") as handle:
            predicate = loads_strict(_read_capped(handle))   # WP-C1: a duplicate key must never be signed
        env = emit_relation_statement(predicate, signer)
    except (RelationStatementError, ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    _write_envelope(args.out, env)
    print(f"wrote relation statement {args.out}")
    return 0


def _cmd_relation_statement_verify(args: argparse.Namespace) -> int:
    from .relation_statement import verify_relation_statement  # noqa: PLC0415
    if not args.pub:
        print("ERROR: --pub <base64 Ed25519 public key> is required", file=sys.stderr)
        return 2
    policy = None
    if getattr(args, "policy", None) is not None:
        from .policy import PolicyError, load_policy  # noqa: PLC0415
        from .policy_profiles import resolve_policy_source  # noqa: PLC0415
        try:
            policy = load_policy(resolve_policy_source(args.policy))
        except PolicyError as exc:
            _err(exc)
            return 2
        from .policy import _regelfehler  # noqa: PLC0415
        _regel = _regelfehler(policy, "relation_statement")   # T16, as at outcome verify
        if _regel is not None:
            _err(f"cannot use --policy: {_regel}")
            return 2
        if _policy_ohne_abschnitt(policy, ("relations",), eigene_aussage=True):
            _err("cannot use --policy: the policy holds no relations rule, the only part of a policy a relation "
                 "statement is judged by; a verify without a policy omits the option")
            return 2
    try:
        with _open_input(args.envelope) as handle:
            env = loads_strict(_read_capped(handle))   # WP-C1: duplicate keys rejected
        pub = decode_b64(args.pub)
        related, rel_errs = _load_related(getattr(args, "with_related", None), pub,
                                          getattr(args, "related_pub", None))
        if rel_errs:
            for e in rel_errs:
                _err(e)
            return 2
        result = verify_relation_statement(
            env, pub, strict=args.strict,
            require_derived_subject=args.require_derived_subject,
            related=related or None, policy=policy)
    except (ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    code = _relation_statement_verify_exit(result)
    if args.json:
        report = {k: result[k] for k in (
            "ok", "crypto_ok", "structure_ok", "predicate_type_ok", "subject_binding",
            "subject_derived_ok", "lineage", "lineage_ok", "policy_ok", "relations_policy_codes",
            "warnings", "errors",
        ) if k in result}
        # Nachtrag 46g: the per-process origin token never travels in CLI output (also not nested in lineage).
        print(json.dumps(_without_origin_token(report), indent=2, default=str))
    else:
        print(_statement_crypto_line(result))
        print(f"STRUCTURE: {'OK' if result['structure_ok'] else 'FAIL'}")
        if result["policy_ok"] is not None:
            print(f"POLICY: {'OK' if result['policy_ok'] else 'FAIL'}")
        if isinstance(result.get("lineage"), dict):
            print(f"LINEAGE: {result['lineage'].get('lineage')}")
        if result["subject_binding"] is not None:
            print(f"SUBJECT: {result['subject_binding']['mode']}")
        if result["subject_derived_ok"] is not None:
            print(f"SUBJECT_DERIVED: {'OK' if result['subject_derived_ok'] else 'FAIL'}")
        for e in result["errors"]:
            print(f"  - {_safe_line(str(e))}", file=sys.stderr)
        for w in result["warnings"]:
            print(f"  ! {_safe_line(str(w))}", file=sys.stderr)
        # THE CLOSING SENTENCE SPEAKS FOR THE EXIT CODE, NOT FOR THE SIGNATURE ALONE (deep gate 6.6.0 at c3472f6f,
        # L6 Z6): it was chosen by `crypto_ok`, so a signed foreign predicate refused with exit 2 was told what a
        # verified statement proves. The sentence of a verified statement stands only where the command exits 0.
        if code == 0:
            print("\nThis proves the issuer DECLARED the relation over exact bytes. It does not "
                  "retract the target's cryptographic validity, and whether the issuer may declare "
                  "it is a relying-party policy decision.")
        elif result["crypto_ok"]:
            print(f"\nThe signature holds, but a check this command was asked to make did not hold (exit {code}); "
                  "nothing about the relation is attested beyond the CRYPTO line.")
        elif result["crypto_ok"] is None:
            print("\nThis statement is malformed; no signature was checked and nothing about the relation is "
                  "attested.")
        else:
            from . import dsse  # noqa: PLC0415
            _warum = ("no signature was checked" if dsse._no_check_reason(result["errors"]) is not None
                      else "crypto failure")
            print(f"\nThis statement did NOT verify ({_warum}); nothing about the relation is attested.")
    return code


def _relation_statement_verify_exit(result: dict) -> int:
    """The exit code of `relation-statement verify` for its result. The ladder stood at the end of the command; it moved here
    unchanged so that the command knows its code before it prints its closing sentence (L6 Z6)."""
    # Exit contract mirrors decision/outcome verify: 1 crypto · 2 malformed/confusion/lineage-FAIL · 3 policy.
    # An envelope refused before any signature was checked (crypto_ok None) is malformed input.
    if result["crypto_ok"] is None:
        return 2
    if not result["crypto_ok"]:
        return 1
    if not result["structure_ok"]:
        return 2
    if result["subject_derived_ok"] is False:
        return 2
    if isinstance(result.get("lineage"), dict) and result["lineage"].get("lineage") == "FAIL":
        return 2
    # B22 on this command (deep gate 6.6.0, review of the fix of finding Z4), as on decision and outcome verify.
    if result.get("lineage_ok") is False:
        return 2
    if result["policy_ok"] is False:
        return 3
    return 0


def _cmd_relation_statement_inspect(args: argparse.Namespace) -> int:
    try:
        with _open_input(args.receipt) as handle:
            obj = loads_strict(_read_capped(handle))   # WP-C1
    except (ProofBundleError, OSError, ValueError) as exc:
        _err(exc)
        return 2
    try:
        statement = loads_strict(decode_b64(obj["payload"])) if isinstance(obj, dict) and "payload" in obj else obj
    except (ProofBundleError, ValueError, TypeError) as exc:
        _err(exc)
        return 2
    predicate = statement.get("predicate", statement) if isinstance(statement, dict) else statement
    try:
        print(json.dumps(predicate, indent=2, ensure_ascii=False))
    except UnicodeEncodeError:
        # TCE-01/02/03 (RE-GATE never-raise): a lone surrogate in the payload crashes the human-readable
        # dump under strict utf-8 stdout — fall back to ascii-escaped output + a clean exit 2, never a raw
        # traceback.
        print(json.dumps(predicate, indent=2, ensure_ascii=True))
        return 2
    return 0


# ── scitt match (6.6.0, draft-gruszka-scitt-statement-identification-03, EXPERIMENTAL) ──────────
#: The schemes `scitt match` offers, the same as `scitt_statement_id.SCHEMES` (a test holds both equal). Written out
#: here so that building the parser does not import the reader: only the command itself does.
_SCITT_SCHEMES = ("ToBeSigned", "WholeBytes")
#: The exit code of each match result. 0 is MATCH and nothing else: it says the digest of the scheme's bytes equals the
#: reference, not that the signature verifies, the issuer is trusted or the statement is registered.
_SCITT_MATCH_EXIT = {"MATCH": 0, "NO_MATCH": 1, "INDETERMINATE": 3}


def _scitt_read(path, what: str) -> bytes:
    """One input file of `scitt match`, read once as bytes under the input budget; `''` names a file that cannot be
    read, never an input that is not supplied."""
    try:
        with _open_input(path, binary=True) as handle:
            return _read_capped_bytes(handle)
    except (ProofBundleError, OSError, ValueError) as exc:
        raise ValueError(f"cannot read {what}: {exc}") from exc


def _cmd_scitt_match(args: argparse.Namespace) -> int:
    from .scitt_statement_id import HASHES, NoVerdict, match_statement  # noqa: PLC0415
    try:
        reference = _scitt_read(args.reference, "--reference")
        candidate = _scitt_read(args.candidate, "the candidate")
        aad = None if args.external_aad is None else _scitt_read(args.external_aad, "--external-aad")
        detached = None if args.detached_payload is None else _scitt_read(args.detached_payload, "--detached-payload")
        pub = None
        if args.pub is not None:
            pub = decode_b64(args.pub)
            if len(pub) != 32:
                raise ValueError("--pub must decode to the 32 bytes of an Ed25519 public key")
        res = match_statement(reference, candidate, scheme=args.scheme, alg=args.alg, external_aad=aad,
                              detached_payload=detached, public_key=pub)
    except NoVerdict as exc:
        if args.json:
            print(json.dumps({"verdict": None, "error": str(exc)}))
        else:
            _err(exc)
            print("=> NO VERDICT (exit 2): this reader does not read the input; it is not judged as matching or not")
        return 2
    except (ProofBundleError, OSError, ValueError, TypeError) as exc:
        if args.json:
            print(json.dumps({"verdict": None, "error": str(exc)}))
        else:
            _err(exc)
        return 2
    code = _SCITT_MATCH_EXIT[res["match"]]
    if args.json:
        print(json.dumps(res, indent=2))
        return code

    def _ja(v) -> str:
        return {True: "yes", False: "no", None: "not evaluated"}[v]

    print(f"SCHEME: {res['scheme']} (alg {res['alg']}, {HASHES[res['alg']][0]})")
    print(f"REF_USABLE: {_ja(res['ref_usable'])}")
    print(f"MATCH: {res['match']}")
    print(f"IS_SCITT: {_ja(res['is_scitt'])}")
    print(f"SIG_VALID: NOT_EVALUATED ({res['sig_valid_reason']})")
    print(f"SIGNATURE: {_ja(res['signature'])}")
    if res["digest"] is not None:
        print(f"DIGEST: {res['digest']}")
    for reason in res["reasons"]:
        print(f"  - {_safe_line(str(reason))}")
    print(f"=> {res['match']} (exit {code}). A match says the digest of the scheme's bytes equals the reference; it is "
          "not a signature check, not issuer trust and not registration.")
    return code


def _cmd_policy_explain(args: argparse.Namespace) -> int:
    from .policy import PolicyError, explain_policy, load_policy, policy_warnings  # noqa: PLC0415
    from .policy_profiles import resolve_policy_source  # noqa: PLC0415
    try:
        policy = load_policy(resolve_policy_source(args.policy))
    except PolicyError as exc:   # malformed policy → exit 2; in --json emit an error object (six-lens
        if args.json:            # review: an empty stdout on the error path breaks a JSON consumer)
            print(json.dumps({"ok": False, "policy_id": None, "error": str(exc)}))
        else:
            _err(exc)
        return 2
    pins = explain_policy(policy)
    warns = policy_warnings(policy)
    if args.json:
        print(json.dumps({"policy_id": policy.get("policy_id"), "schema": policy.get("schema"),
                          "pins": pins, "warnings": warns}, indent=2, ensure_ascii=False))
        return 0
    print(f"policy   {_safe_line(str(policy.get('policy_id')))}  ({_safe_line(str(policy.get('schema')))})")
    if pins:
        for line in pins:
            print(f"  pins   {_safe_line(str(line))}")
    else:
        print("  pins   (none — this policy is wirkungslos; see `policy lint`)")
    for w in warns:
        print(f"  WARN   {_safe_line(str(w))}")
    return 0


def _cmd_policy_lint(args: argparse.Namespace) -> int:
    from .policy import PolicyError, lint_policy, load_policy  # noqa: PLC0415
    from .policy_profiles import resolve_policy_source  # noqa: PLC0415
    try:
        policy = load_policy(resolve_policy_source(args.policy))
    except PolicyError as exc:   # malformed policy is a lint failure too, with the parse reason
        if args.json:            # emit an error object in --json (mirror _cmd_verify; exit 2 unchanged)
            print(json.dumps({"ok": False, "policy_id": None, "error": str(exc)}))
        else:
            _err(exc)
        return 2
    res = lint_policy(policy, strict=args.strict)
    if args.json:
        print(json.dumps({"policy_id": policy.get("policy_id"), **res}, indent=2, ensure_ascii=False))
    else:
        print(f"[policy-lint] {'PASS' if res['ok'] else 'FAIL'} · {len(res['pins'])} pin(s) · "
              f"{len(res['errors'])} error(s) · {len(res['warnings'])} warning(s)")
        for e in res["errors"]:
            print(f"  ERROR {_safe_line(str(e))}")
        for w in res["warnings"]:
            print(f"  WARN  {_safe_line(str(w))}")
    return 0 if res["ok"] else 1


def _cmd_policy_list_profiles(args: argparse.Namespace) -> int:
    from .policy import explain_policy, load_policy  # noqa: PLC0415
    from .policy_profiles import list_profiles, profile_aliases, profile_path  # noqa: PLC0415
    aliases = profile_aliases()
    # canonical -> [deprecated old names] so each canonical row can list what still resolves to it.
    canonical_aliases: dict = {}
    for old, canonical in aliases.items():
        canonical_aliases.setdefault(canonical, []).append(old)
    rows = []
    for name in list_profiles():   # AP-2 §6.1: canonical names FIRST
        # load via the packaged file directly (no alias, no deprecation line) for the metadata
        policy = load_policy(profile_path(name))
        rows.append({"name": name, "policy_id": policy.get("policy_id"),
                     "schema": policy.get("schema"), "pin_count": len(explain_policy(policy)),
                     "deploymentReady": policy.get("deploymentReady"),
                     "requiresIdentityOverlay": policy.get("requiresIdentityOverlay"),
                     "is_template": policy.get("requiresIdentityOverlay") is True
                                    or policy.get("deploymentReady") is False,
                     "deprecated_aliases": sorted(canonical_aliases.get(name, []))})
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    for row in rows:
        kind = "template" if row["is_template"] else "profile "
        print(f"{row['name']:44} {kind} {row['schema']:32} {row['pin_count']} pin(s)   {row['policy_id']}")
        if row["deprecated_aliases"]:
            print(f"{'':44} (deprecated aliases: {', '.join(row['deprecated_aliases'])})")
    return 0


def _read_pubkey_line(text: str) -> str:
    """Extract a base64 Ed25519 public key from a key file's content: accepts a bare base64 string, an
    ``ed25519:<b64>`` issuer string, or a JSON object with ``public_key_b64`` / ``issuer_public_key_b64``.
    Returns the base64 string (empty if none found — the caller fail-closes on that)."""
    s = text.strip()
    if s.startswith("{"):
        try:
            obj = loads_strict(s)
        except (ValueError, ProofBundleError):   # PB-2026-0718-11: deep nesting -> clean "", never a raw crash
            return ""
        return obj.get("public_key_b64") or obj.get("issuer_public_key_b64") or ""
    if s.startswith("ed25519:"):
        return s[len("ed25519:"):].strip()
    return s


def _cmd_policy_instantiate(args: argparse.Namespace) -> int:
    """AP-2 §6.3: turn a shipped template into a deployment-ready org policy, offline. Reads the issuer
    key file(s) and optional expected-root file, pins them, and writes the instantiated policy JSON."""
    from .policy import PolicyError  # noqa: PLC0415
    from .policy_profiles import instantiate_template  # noqa: PLC0415
    try:
        keys = []
        for kf in args.issuer_key:
            with open(kf, encoding="utf-8") as fh:
                key = _read_pubkey_line(fh.read())
            if not key:
                raise PolicyError(f"issuer key file {kf!r} carries no public key")
            keys.append(key)
        expected_root = None
        if args.expected_root_file is not None:   # an empty path is refused, never a policy without the root
            with open(args.expected_root_file, encoding="utf-8") as fh:
                expected_root = fh.read().strip()
        inst = instantiate_template(args.template, issuer_keys=keys, policy_id=args.policy_id,
                                    expected_root=expected_root, valid_until=args.valid_until)
    except (PolicyError, OSError, ValueError) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            _err(exc)
        return 2
    out = json.dumps(inst, indent=2, ensure_ascii=False)
    if not inst.get("deploymentReady"):
        # honest, loud: the instance is missing a required field (e.g. an authenticated-root template
        # instantiated without --expected-root-file). It is written so it can be completed, but it is NOT
        # production-ready and `policy lint --strict` will refuse it (No-Fake).
        print("[policy-instantiate] WARNING: result is deploymentReady=false — a required field is "
              "missing (this template needs --expected-root-file); complete it before deploying.",
              file=sys.stderr)
    if args.output and args.output != "-":
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
        print(f"[policy-instantiate] {args.template} -> {args.output}  "
              f"deploymentReady={inst.get('deploymentReady')}  policy_id={inst.get('policy_id')}",
              file=sys.stderr)
    else:
        print(out)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proofbundle",
        description="Emit and verify portable cryptographic evidence bundles, offline.",
        formatter_class=_TopHelpFormatter,
        epilog=_grouped_epilog(), allow_abbrev=False,
    )
    parser.add_argument("--version", action=_VersionAction)
    sub = parser.add_subparsers(dest="command", required=True, metavar="<command>")

    verify = sub.add_parser(
        "verify", help="verify an evidence bundle JSON file",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Exit codes (verify contract):\n"
               "  0  CRYPTO OK, and the trust policy was satisfied or none was supplied, and the\n"
               "     --require-anchor requirement was met or none was requested\n"
               "  1  crypto / verification failure (a signature, merkle or key-binding check FAILED)\n"
               "  2  malformed input (unreadable file, bad JSON, malformed policy, or aud/policy ambiguity)\n"
               "  3  CRYPTO OK but a supplied --policy was NOT satisfied, or a --require-anchor\n"
               "     requirement was NOT met\n"
               "Without --policy the output shows 'POLICY: NOT_EVALUATED' and without --require-anchor\n"
               "the receipt's anchors are not evaluated at all — verify makes NO trust decision on its own.", allow_abbrev=False)
    verify.add_argument("bundle", help="path to the bundle JSON file")
    verify.add_argument("--json", action="store_true", help="machine readable output")
    verify.add_argument("--matrix", action="store_true",
                        help="print the per-check status matrix + the honest 'what => OK proves / does "
                             "not prove' block (always present in --json)")
    verify.add_argument("--verbose", action="store_true",
                        help="print the recomputed Merkle root next to the stated root")
    verify.add_argument("--aud", default=None,
                        help="expected KB-JWT audience (RFC 9901 §7.3 replay/audience binding); required to "
                             "bind a Key Binding JWT presentation to this verifier. A positive audience/nonce/"
                             "holder-binding verdict is reported only under a TRUSTED issuer (an eval receipt "
                             "bound to the signed payload, or --policy with sd_jwt.issuer_key_pin); without an "
                             "anchor the KB-JWT presentation fails closed (Nachtrag 38, Z309)")
    verify.add_argument("--nonce", default=None,
                        help="expected KB-JWT nonce (RFC 9901 §7.3 replay binding); reported positive only under "
                             "a trusted issuer, see --aud")
    verify.add_argument("--expected-root", dest="expected_root", default=None, metavar="B64",
                        help="authenticate the merkle root against a base64 value the relying party "
                             "obtained OUT OF BAND (a pinned root, a signed checkpoint). The stated root "
                             "is NOT signed, so a coherent one-leaf rewrap verifies under a different "
                             "root; supplying this closes it — a mismatch FAILS (exit 1). Without it, "
                             "root authenticity reads NOT_EVALUATED")
    verify.add_argument("--expected-tree-size", dest="expected_tree_size", default=None, type=int,
                        metavar="N", help="require the merkle tree_size to equal N (guards tree-size "
                             "substitution); a mismatch FAILS")
    verify.add_argument("--trusted-checkpoint", dest="trusted_checkpoint", default=None, metavar="FILE",
                        help="A-P0-1: a signed C2SP checkpoint note file (SPEC §7c) as the ONE "
                             "authenticated source of BOTH the expected root AND tree size — the "
                             "atomic tree context. Needs --checkpoint-vkey. A bundle whose root or "
                             "tree_size differs from the checkpoint FAILS (exit 1); a checkpoint "
                             "that does not verify under the vkey FAILS (exit 1). Only this (or a "
                             "policy trusted_checkpoints match, or supplying BOTH --expected-root "
                             "and --expected-tree-size) reaches TREE_CONTEXT_AUTHENTICITY: PASS")
    verify.add_argument("--checkpoint-vkey", dest="checkpoint_vkey", default=None, metavar="VKEY",
                        help="the checkpoint log's C2SP verifier key (name+hexKeyID+base64KeyMaterial) "
                             "for --trusted-checkpoint")
    verify.add_argument("--expected-origin", dest="expected_origin", default=None, metavar="ORIGIN",
                        help="pin WHICH log the --trusted-checkpoint must come from (its C2SP origin "
                             "line, e.g. example.com/log). A signature proves that SOME log signed, "
                             "not which one: without this, a validly signed checkpoint from a "
                             "DIFFERENT log is accepted as the authenticated source of the root and "
                             "tree size. The comparison is EXACT — a prefix, a different case or a "
                             "trailing slash is a mismatch. Default: origin unconstrained (the "
                             "documented pre-3.8.0 behaviour); same flag name and semantics as "
                             "verify-proof --expected-origin")
    verify.add_argument("--verification-time", dest="verification_time", default=None, metavar="ISO8601",
                        help="A-P0-2 §6.3: verify the supplied --policy AS OF this explicit PAST "
                             "instant (e.g. 2026-01-01T00:00:00Z; a future instant is a usage error). "
                             "Output is labelled VERIFICATION_TIME: HISTORICAL with both the CURRENT and "
                             "the HISTORICAL policy status — never a silent backdating. safeForAutomation "
                             "is a present-tense verdict and stays false for a policy expired OR "
                             "not-yet-valid TODAY (or an expired-today checkpoint), even in historical "
                             "mode. Requires --policy")
    verify.add_argument("--policy", default=None,
                        help="path to a trust-policy JSON (proofbundle/trust-policy/v0.1), OR the name "
                             "of a packaged profile (WP3, e.g. strict-eval-v1 — see "
                             "docs/POLICY_PROFILES.md; `policy list-profiles` lists them all). Applies a "
                             "fail-closed, offline trust decision OVER the crypto result: without it "
                             "POLICY reads NOT_EVALUATED; a policy failure is exit 3, distinct from a "
                             "crypto failure (exit 1)")
    verify.add_argument("--require-anchor", action="store_true",
                        help="require a verifying external time anchor on the receipt (a relying-party "
                             "gate OVER the crypto result, like --policy): ANY verifying anchor "
                             "satisfies it unless --anchor-type narrows it. A receipt with no such "
                             "anchor → exit 3 (a policy failure, distinct from a crypto failure). "
                             "Without this flag (and without --anchor-type) the receipt's anchors are "
                             "not evaluated at all (default behaviour unchanged)")
    verify.add_argument("--anchor-type", default=None, metavar="TYPE",
                        help="require a verifying anchor of THIS type specifically (e.g. rfc3161-tsa, "
                             "opentimestamps); implies --require-anchor")
    verify.add_argument("--anchor-target", default=None,
                        choices=("receipt", "preRegistration", "statement"),
                        help="require the verifying anchor to stamp THIS target (WP-A1; implies "
                             "--require-anchor). Without it --require-anchor matches the TYPE only — "
                             "a receipt anchor stamped today would satisfy a relying party who meant "
                             "backdating protection (preRegistration)")
    verify.add_argument("--allow-pending", action="store_true",
                        help="with --require-anchor / --anchor-type, also accept a PENDING anchor (e.g. "
                             "an un-upgraded OpenTimestamps proof) as satisfying the requirement — "
                             "weaker, since a pending proof is not yet a full external-time anchor")
    verify.add_argument("--trusted-tsa-root", action="append", default=None, metavar="PATH",
                        help="WP-A1: a relying-party-supplied TSA root certificate (DER or PEM), repeatable. "
                             "This is the ONLY trust source for an rfc3161-tsa anchor — the bundle's own "
                             "frozen root is producer-controlled evidence, never trusted. Without it a "
                             "required rfc3161 anchor is unmet (exit 3)")
    verify.add_argument("--bitcoin-header", action="append", default=None, metavar="HEIGHT:MERKLEROOT_HEX",
                        help="WP-A1: a relying-party-supplied Bitcoin block header merkle root for a height "
                             "(internal byte order, reverse the bytes of the verbose getblockheader RPC "
                             "merkleroot once), repeatable. The ONLY "
                             "trust source that CONFIRMS an OpenTimestamps anchor — the bundle's frozen "
                             "header is never trusted. Without it a required OTS anchor is unmet (exit 3)")
    verify.set_defaults(func=_cmd_verify)

    emit = sub.add_parser("emit", help="sign and anchor a payload into a bundle", allow_abbrev=False)
    emit.add_argument("--payload-file", required=True, help="file whose bytes become the payload")
    emit.add_argument("--out", required=True, help="path to write the bundle JSON")
    emit.add_argument("--key", help="use an existing 32 byte raw Ed25519 seed file")
    emit.add_argument("--new-key", help="generate a signing key and save it to this new file, mode 0600 (an existing path is refused)")
    emit.set_defaults(func=_cmd_emit)

    emit_eval = sub.add_parser("emit-eval", help="emit a signed eval receipt from a claim JSON", allow_abbrev=False)
    emit_eval.add_argument("--claim", required=True, help="path to the eval-claim JSON")
    emit_eval.add_argument("--out", required=True, help="path to write the receipt bundle JSON")
    emit_eval.add_argument("--key", help="use an existing 32 byte raw Ed25519 seed file")
    emit_eval.add_argument("--new-key", help="generate a signing key and save it to this new file, mode 0600 (an existing path is refused)")
    emit_eval.add_argument("--format", choices=("v0.1", "eval-receipt-v1"), default="v0.1",
                           help="v0.1 (default): the eval-claim v0.1 receipt bundle. eval-receipt-v1 "
                                "(EXPERIMENTAL): the receipt of draft-gruszka-signed-evaluation-receipts-04; "
                                "--claim is then the Payload of that draft's Table 1")
    emit_eval.set_defaults(func=_cmd_emit_eval)

    show_eval = sub.add_parser("show-eval", help="verify an eval receipt and print the claim", allow_abbrev=False)
    show_eval.add_argument("receipt", help="path to the eval receipt bundle JSON")
    show_eval.add_argument("--context", dest="context", default=None,
                           help="require the receipt's signed context_binding to equal this (cross-context replay guard)")
    show_eval.add_argument("--eat", default=None,
                           help="[EXPERIMENTAL v2.0] path to a TEE Attestation Result (EAT) that corroborates "
                                "assurance_level=enclave_attested (see verify-enclave); with --verifier-key, "
                                "show-eval reports whether the level is PROVEN or merely issuer-declared")
    show_eval.add_argument("--verifier-key", default=None,
                           help="[EXPERIMENTAL v2.0] the RATS Verifier's Ed25519 public key (base64), used with --eat")
    show_eval.add_argument("--profile", default=None,
                           help="[EXPERIMENTAL v2.0] pin an expected eat_profile URI (optional, used with --eat)")
    show_eval.add_argument("--expect-issuer", dest="expect_issuer", action="append", default=None,
                           metavar="ISSUER",
                           help="pin the accepted issuer (the receipt's signing key, e.g. 'ed25519:…'); "
                                "repeatable for key rotation. Without it the receipt is verified against "
                                "its own embedded key (self-attested scope) — a re-signed forgery would "
                                "pass; with it, an issuer mismatch fails with exit 1. A pin naming a "
                                "low-order, non-canonical or mixed-order Ed25519 key is refused (exit 2, SPEC 4b)")
    show_eval.add_argument("--format", choices=("v0.1", "eval-receipt-v1"), default="v0.1",
                           help="v0.1 (default): an eval-claim v0.1 receipt bundle, as before. eval-receipt-v1 "
                                "(EXPERIMENTAL): a Signed Evaluation Receipt of "
                                "draft-gruszka-signed-evaluation-receipts-04, verified under exactly one "
                                "--expect-issuer; exit 1 names the first failing step of the draft's Section 5, "
                                "and exit 4 is no verdict, when the procedure stops at a resource limit or the "
                                "file is larger than the input limit")
    show_eval.set_defaults(func=_cmd_show_eval)

    verify_proof = sub.add_parser(
        "verify-proof", help="verify a C2SP .tlog-proof file offline (v1.3)", allow_abbrev=False)
    verify_proof.add_argument("proof", help="path to the .tlog-proof file")
    verify_proof.add_argument("--payload-file", required=True,
                              help="file with the exact logged leaf bytes (the bundle payload)")
    verify_proof.add_argument("--log-vkey", required=True,
                              help="the log's verifier key (0x01 vkey)")
    verify_proof.add_argument("--expected-origin", default=None,
                              help="require the checkpoint's origin line to equal this exact string; "
                                   "omitted means the origin is not constrained")
    verify_proof.add_argument("--witness-vkey", action="append",
                              help="a witness verifier key (0x04 Ed25519 or 0x06 ML-DSA-44); repeatable")
    verify_proof.add_argument("--threshold", type=int, default=0,
                              help="required number of distinct valid witnesses (default 0)")
    verify_proof.add_argument("--json", action="store_true", help="machine readable output")
    verify_proof.set_defaults(func=_cmd_verify_proof)

    hf_token = sub.add_parser(
        "hf-token",
        help="pack a receipt into a pb1. token for HF eval_results, or verify one (v1.4)", allow_abbrev=False)
    hf_token.add_argument("bundle_or_token",
                          help="bundle JSON path (emit) or pb1. token / token file (--verify)")
    hf_token.add_argument("--verify", action="store_true",
                          help="verify a pb1. token instead of emitting one")
    hf_token.set_defaults(func=_cmd_hf_token)

    challenge = sub.add_parser(
        "audit-challenge",
        help="derive k audit indices from a samples root (v1.5; supply --nonce for real audits)", allow_abbrev=False)
    challenge.add_argument("root", help="the receipt's samples root (base64)")
    challenge.add_argument("n", type=int, help="committed sample count")
    challenge.add_argument("k", type=int, help="number of samples to challenge")
    challenge.add_argument("--nonce", help="fresh auditor nonce (hex, >=32 hex chars recommended)")
    challenge.add_argument("--beacon-randomness",
                           help="raw randomness (hex) of a public beacon pulse — non-interactive, "
                                "publicly re-derivable (use a round AFTER the receipt timestamp)")
    challenge.add_argument("--beacon", help="beacon id (e.g. 'drand:<chain-hash>' or 'nist')")
    challenge.add_argument("--round", type=int, help="the beacon round/pulse index")
    challenge.add_argument("--json", action="store_true", help="machine readable output")
    challenge.set_defaults(func=_cmd_audit_challenge)

    verify_opening = sub.add_parser(
        "verify-opening", help="verify one sample opening against a samples root (v1.5)", allow_abbrev=False)
    verify_opening.add_argument("opening", help="opening JSON file (index/disclosure/proof_b64)")
    verify_opening.add_argument("--root", required=True, help="the receipt's samples root (base64)")
    verify_opening.add_argument("--n", required=True, type=int, help="committed sample count")
    verify_opening.add_argument("--json", action="store_true", help="machine readable output")
    verify_opening.set_defaults(func=_cmd_verify_opening)

    verify_enclave = sub.add_parser(
        "verify-enclave",
        help="[EXPERIMENTAL v2.0] verify a TEE Attestation Result (EAT) bound to a receipt", allow_abbrev=False)
    verify_enclave.add_argument("eat", help="path to the EAT (compact JWS) file")
    verify_enclave.add_argument("--receipt", required=True, help="the receipt bundle JSON the EAT must bind")
    verify_enclave.add_argument("--verifier-key", required=True,
                                help="the RATS Verifier's Ed25519 public key (base64)")
    verify_enclave.add_argument("--profile", help="pin an expected eat_profile URI (optional)")
    verify_enclave.add_argument("--json", action="store_true", help="machine readable output")
    verify_enclave.add_argument("--verification-time", dest="verification_time", default=None, metavar="ISO8601",
                                help="Nachtrag 49b: judge the EAT freshness AS OF this past instant "
                                     "(ISO-8601 'Z'); without it the attestation freshness is not judged")
    verify_enclave.set_defaults(func=_cmd_verify_enclave)

    verify_trace = sub.add_parser(
        "verify-trace",
        help="verify a TRACE v0.2 Trust Record (compact JWS or embedded signature) against your keys",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Exit codes:\n"
               "  0  verified: signed by a trusted key, cnf names that key, well formed, fresh, and every\n"
               "     supplied expectation holds\n"
               "  1  cryptographic or structural failure (signature, cnf binding, canonical payload,\n"
               "     profile, schema, a record member the schema does not define)\n"
               "  2  unreadable input under this profile, a JWS header member other than alg, typ\n"
               "     and kid included, or unusable trust material\n"
               "  3  sound record, but a relying-party requirement is unmet (time window, nonce,\n"
               "     policy hash, subject, transcript hash)\n"
               "Trust comes only from the options: the record's own cnf key, policy hash and time are\n"
               "never trusted on their own. A verified record is evidence for a policy, never a decision,\n"
               "and never safeForAutomation: revocation and platform evidence are not checked.", allow_abbrev=False)
    verify_trace.add_argument("record", help="path to the record: a compact JWS or a JSON object with an "
                                             "embedded Ed25519 signature")
    verify_trace.add_argument("--key", action="append", required=True, metavar="JWK_FILE",
                              help="a trusted public key (JWK or JWK Set file); repeatable")
    verify_trace.add_argument("--now", type=int, default=None,
                              help="the verification instant, Unix seconds within +-(2**53 - 1) (default: the clock)")
    verify_trace.add_argument("--max-age", dest="max_age", type=int, default=86400,
                              help="maximum record age in seconds, 0 to 2**53 - 1 (default 86400, TRACE section 3.2.2)")
    verify_trace.add_argument("--max-future-skew", dest="max_future_skew", type=int, default=300,
                              help="allowed future clock skew in seconds, 0 to 2**53 - 1 (default 300)")
    verify_trace.add_argument("--nonce", default=None, help="the challenge runtime.nonce must echo")
    verify_trace.add_argument("--policy-hash", dest="policy_hash", action="append", default=None,
                              metavar="DIGEST", help="an expected policy.bundle_hash (sha256:/sha384:); "
                                                     "repeatable")
    verify_trace.add_argument("--subject", action="append", default=None,
                              help="an accepted subject (workload identity); repeatable")
    verify_trace.add_argument("--transcript-hash", dest="transcript_hash", default=None, metavar="DIGEST",
                              help="the tool_transcript.hash of the transcript you hold")
    verify_trace.add_argument("--json", action="store_true", help="machine readable output")
    verify_trace.set_defaults(func=_cmd_verify_trace)

    verify_sigstore = sub.add_parser(
        "verify-sigstore",
        help="[PROPOSED] verify a Sigstore bundle of a GitHub Artifact Attestation or npm provenance offline, "
             "against your trusted root",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Exit codes:\n"
               "  0  verified under the supplied trust material and selected profile; every supplied\n"
               "     requirement holds. Verified times are log integration or TSA timestamps.\n"
               "  1  cryptographic or structural failure (signature, log entry, certificate chain, SCT,\n"
               "     statement, predicate, registry signature)\n"
               "  2  unreadable input, a feature not implemented, or unusable trust material or options\n"
               "  3  sound bundle, but a relying-party requirement is unmet (identity, artifact digest,\n"
               "     subject name, package.json)\n"
               "Trust comes only from the options: nothing is fetched, and nothing the bundle says about\n"
               "itself is trusted. Profiles: github-artifact-attestation, npm-provenance, npm-publish.\n"
               "A verified attestation is evidence for a policy, never safeForAutomation: revocation and\n"
               "log consistency over time are not checked (docs/SIGSTORE_BUNDLE_VERIFIER.md).", allow_abbrev=False)
    verify_sigstore.add_argument("bundle", help="path to the Sigstore bundle (JSON)")
    verify_sigstore.add_argument("--trusted-root", dest="trusted_root", required=True, metavar="FILE",
                                 help="the trusted_root.json of the Sigstore instance you trust")
    verify_sigstore.add_argument("--artifact-digest", dest="artifact_digest", required=True, metavar="DIGEST",
                                 help="the digest of the artifact you hold: sha256:<hex>, sha512:<hex> or an "
                                      "SRI string such as npm's dist.integrity")
    verify_sigstore.add_argument("--profile", required=True,
                                 help="github-artifact-attestation, npm-provenance or npm-publish")
    verify_sigstore.add_argument("--identity", action="append", default=None, metavar="KEY=VALUE",
                                 help="an exact value the certificate must carry: san, issuer or a Fulcio "
                                      "extension such as source_repository_uri or build_signer_uri; repeatable")
    verify_sigstore.add_argument("--registry-keys", dest="registry_keys", default=None, metavar="FILE",
                                 help="npm-publish: the registry's keys document (/-/npm/v1/keys)")
    verify_sigstore.add_argument("--version-document", dest="version_document", default=None, metavar="FILE",
                                 help="npm-publish: the registry's version document of the package, to check "
                                      "the registry signature in dist.signatures")
    verify_sigstore.add_argument("--package-json", dest="package_json", default=None, metavar="FILE",
                                 help="npm-provenance: the package.json of the tarball you hold, to match its "
                                      "repository against the certificate")
    verify_sigstore.add_argument("--subject-name", dest="subject_name", default=None,
                                 help="a name a subject of the statement must carry")
    verify_sigstore.add_argument("--tlog-threshold", dest="tlog_threshold", type=int, default=1,
                                 help="trusted transparency logs whose entries must verify, 0 to 8 (default 1)")
    verify_sigstore.add_argument("--json", action="store_true", help="machine readable output")
    verify_sigstore.set_defaults(func=_cmd_verify_sigstore)

    demo = sub.add_parser(
        "demo",
        help="run the whole trust story in memory (pip-only, offline): honest receipt verifies, "
             "six tampers fail, a swapped sample is caught", allow_abbrev=False)
    demo.add_argument("--json", action="store_true", help="machine readable output")
    demo.set_defaults(func=_cmd_demo)

    intoto = sub.add_parser(
        "intoto",
        help="[PROPOSED] export an eval receipt as a DSSE-signed in-toto eval-result attestation "
             "(in-toto/attestation#565), or verify one with --verify", allow_abbrev=False)
    intoto.add_argument("receipt", help="the eval receipt bundle JSON (export) or the attestation JSON (--verify)")
    intoto.add_argument("--out", help="path to write the DSSE attestation JSON (export)")
    intoto.add_argument("--key", help="issuer's 32 byte raw Ed25519 seed file to sign the attestation")
    intoto.add_argument("--new-key", help="generate a signing key and save it to this new file, mode 0600 (an existing path is refused)")
    intoto.add_argument("--subject-profile", choices=("receipt", "public-model", "release-gate"),
                        default=None,
                        help="what the Statement subject IS (default: receipt — binds without revealing the model)")
    intoto.add_argument("--subject-name", help="subject name (required for public-model / release-gate)")
    intoto.add_argument("--subject-sha256", help="subject artifact sha256, 64-char hex "
                                                 "(required for public-model / release-gate)")
    intoto.add_argument("--predicate-version", choices=("v0.1", "v0.2"), default=None,
                        help="eval-result predicate to write (default v0.1, the shape released versions wrote; "
                             "v0.2 is the revised in-toto/attestation#575 draft and needs --evaluator)")
    intoto.add_argument("--evaluator", help="v0.2: URI of the party that ran the evaluation (evaluator.id); "
                                            "required, no default")
    intoto.add_argument("--receipt-uri", help="v0.2: where the receipt can be fetched, written as the uri of "
                                              "its evidence entry (optional)")
    intoto.add_argument("--verify", action="store_true",
                        help="verify an exported attestation instead of emitting one (needs --pub); accepts "
                             "eval-result v0.1 with every member v0.1 requires and v0.2 with its shape "
                             "checked, each as an in-toto Statement v1 whose every subject carries a digest")
    intoto.add_argument("--pub", help="issuer Ed25519 public key (base64) to verify against")
    intoto.set_defaults(func=_cmd_intoto)

    svr = sub.add_parser(
        "svr",
        help="[PROPOSED] emit an in-toto Summary Verification Result (svr/v0.1) for a PASSING receipt, "
             "or verify one with --verify", allow_abbrev=False)
    svr.add_argument("receipt", help="the eval receipt bundle JSON (emit) or the SVR JSON (--verify)")
    svr.add_argument("--out", help="path to write the SVR attestation JSON (emit)")
    svr.add_argument("--key", help="the verifier's 32 byte raw Ed25519 seed file to sign the SVR")
    svr.add_argument("--new-key", help="generate a signing key and save it to this new file, mode 0600 (an existing path is refused)")
    svr.add_argument("--policy-uri", help="optional verifier.policy URI (SVR v0.1 extension field)")
    svr.add_argument("--policy-sha256", help="optional verifier.policy digest (sha256 hex)")
    svr.add_argument("--verify", action="store_true", help="verify an SVR instead of emitting one (needs --pub)")
    svr.add_argument("--pub", help="verifier Ed25519 public key (base64) to verify against")
    svr.set_defaults(func=_cmd_svr)

    policy_cmd = sub.add_parser(
        "policy", help="inspect a trust policy: explain its effective pins, lint for vacuousness", allow_abbrev=False)
    psub = policy_cmd.add_subparsers(dest="policy_command", required=True)
    _profile_help = ("path to a trust-policy JSON, OR the name of a packaged profile (WP3, "
                     "see docs/POLICY_PROFILES.md) such as strict-eval-v1 — a real file of the "
                     "same name always wins over a packaged profile")
    p_explain = psub.add_parser(
        "explain", help="list the effective pins a trust policy makes (what POLICY: OK will mean)", allow_abbrev=False)
    p_explain.add_argument("policy", help=_profile_help)
    p_explain.add_argument("--json", action="store_true", help="machine readable output")
    p_explain.set_defaults(func=_cmd_policy_explain)
    p_lint = psub.add_parser(
        "lint", help="fail (exit 1) on a WIRKUNGSLOSE policy that would produce a vacuous "
                     "POLICY: OK; --strict also fails on attributes-to-nobody", allow_abbrev=False)
    p_lint.add_argument("policy", help=_profile_help)
    p_lint.add_argument("--strict", action="store_true",
                        help="promote warnings (attributes to nobody) to lint failures")
    p_lint.add_argument("--json", action="store_true", help="machine readable output")
    p_lint.set_defaults(func=_cmd_policy_lint)
    p_list = psub.add_parser(
        "list-profiles", help="list the named trust-policy profiles shipped with this package (WP3); "
                              "canonical template names first, deprecated aliases marked", allow_abbrev=False)
    p_list.add_argument("--json", action="store_true", help="machine readable output")
    p_list.set_defaults(func=_cmd_policy_list_profiles)
    p_inst = psub.add_parser(
        "instantiate", help="AP-2 §6.3: turn a shipped TEMPLATE into a deployment-ready org policy by "
                            "pinning your signer identity (and root, when required); offline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example:\n"
               "  proofbundle policy instantiate strict-eval-template-v1 \\\n"
               "    --issuer-key org-eval.pub --policy-id org/strict-eval-v1 \\\n"
               "    --output org-strict-eval-v1.json\n"
               "The result pins the issuer key(s), sets requiresIdentityOverlay=false, and is\n"
               "deploymentReady=true only when every required field is filled (an authenticated-root\n"
               "template also needs --expected-root-file). Exit 0 on success, 2 on any error.", allow_abbrev=False)
    p_inst.add_argument("template", help="a template profile name, e.g. strict-eval-template-v1 "
                                         "(deprecated aliases resolve with a warning)")
    p_inst.add_argument("--issuer-key", action="append", required=True, metavar="FILE",
                        help="file with a base64 Ed25519 public key to pin (repeat to pin several)")
    p_inst.add_argument("--policy-id", required=True,
                        help="the new policy_id in YOUR organisation namespace (must differ from the "
                             "template's)")
    p_inst.add_argument("--expected-root-file", metavar="FILE",
                        help="file with a base64 merkle root to pin as trusted_roots — REQUIRED for a "
                             "template that sets merkle.require_authenticated_root, optional otherwise")
    p_inst.add_argument("--valid-until", metavar="ISO8601",
                        help="optional expiry stamped onto the instance (e.g. 2027-01-01T00:00:00Z); "
                             "policy lint --strict fails once it is in the past")
    p_inst.add_argument("--output", "-o", metavar="FILE",
                        help="write the instantiated policy JSON here (default: stdout)")
    p_inst.add_argument("--json", action="store_true",
                        help="on error, emit a JSON error object instead of a stderr line")
    p_inst.set_defaults(func=_cmd_policy_instantiate)

    prereg = sub.add_parser(
        "prereg",
        help="hash an eval protocol file to commit to it BEFORE the run (--check verifies a receipt)", allow_abbrev=False)
    prereg.add_argument("protocol", help="path to the protocol/plan file to hash")
    prereg.add_argument("--check", metavar="RECEIPT",
                        help="verify the protocol matches a receipt's prereg_sha256 instead of hashing")
    prereg.add_argument("--json", action="store_true", help="machine readable output")
    prereg.set_defaults(func=_cmd_prereg)

    evalcard = sub.add_parser(
        "evalcard",
        help="hash an external Eval Card document to reference it from a claim (--check verifies a receipt)", allow_abbrev=False)
    evalcard.add_argument("card", help="path to the Eval Card document to hash")
    evalcard.add_argument("--check", metavar="RECEIPT",
                          help="verify the card matches a receipt's evaluation_card_sha256 instead of hashing")
    evalcard.add_argument("--json", action="store_true", help="machine readable output")
    evalcard.set_defaults(func=_cmd_evalcard)

    # decision-receipt/v0.1 predicate (vendored). Nested group: init / emit / verify / inspect.
    decision = sub.add_parser("decision", help="decision-receipt/v0.1: init/emit/verify/inspect an agent decision", allow_abbrev=False)
    dsub = decision.add_subparsers(dest="decision_command", required=True)

    d_init = dsub.add_parser("init", help="print a template decision predicate (fill in and sign with 'decision emit')", allow_abbrev=False)
    d_init.add_argument("--out", default=None, help="write the template to a file instead of stdout")
    d_init.set_defaults(func=_cmd_decision_init)

    d_emit = dsub.add_parser("emit", help="sign a decision predicate into a DSSE receipt", allow_abbrev=False)
    d_emit.add_argument("predicate", help="path to the decision predicate JSON")
    d_emit.add_argument("--out", required=True, help="output path for the signed decision receipt")
    d_emit.add_argument("--key", help="load an existing Ed25519 signing key from file")
    d_emit.add_argument("--new-key", dest="new_key", help="generate a new signing key and write it to this new file, mode 0600 (an existing path is refused)")
    d_emit.add_argument("--lenient", action="store_true", help="allow non-strict predicates (skip strict-mode required fields)")
    d_emit.set_defaults(func=_cmd_decision_emit)

    d_verify = dsub.add_parser(
        "verify", help="verify a decision receipt (crypto + structure; optional audience/nonce)",
        description=("Exit codes: 0 crypto+structure OK · 1 crypto/verification failure · 2 malformed input, "
                     "predicateType confusion, an expired receipt, or a requested binding, action, case or "
                     "lineage check that does not hold (expiry is judged last, so an expired receipt whose "
                     "only other failure is the policy exits 3) · 3 the trust "
                     "policy is not satisfied, or the relying party refuses the approval under Section 4 "
                     "(--consumed, --received). Without a decision policy the output shows POLICY: NOT_EVALUATED, "
                     "and exit 3 then comes only from Section 4. A verified ALLOW receipt is a record of a decision, NOT an "
                     "authorization or bearer token — the executing system makes its own authorization "
                     "check. --aud/--nonce bind the receipt to this context: a receipt whose "
                     "validity.audience does not hold the expected audience, or whose validity.nonce "
                     "differs, fails (exit 2), and so does a receipt without a validity object; a v0.2 "
                     "policy's require_audience/require_nonce require their presence even without "
                     "--aud/--nonce (see docs/NON_CLAIMS.md)."), allow_abbrev=False)
    d_verify.add_argument("envelope", help="path to the DSSE decision receipt")
    d_verify.add_argument("--pub", required=True, help="issuer Ed25519 public key (base64) to verify against")
    d_verify.add_argument("--policy", default=None,
                          help="trust policy JSON (v0.2 decision_receipt section); a policy violation exits 3")
    d_verify.add_argument("--json", action="store_true", help="machine readable output")
    d_verify.add_argument("--strict", action="store_true", help="enforce strict-v0.1 required fields")
    d_verify.add_argument("--aud", default=None, help="expected audience (checks validity.audience against replay)")
    d_verify.add_argument("--nonce", default=None, help="expected nonce (checks validity.nonce against replay)")
    d_verify.add_argument("--anchors", default=None,
                          help="path to a JSON array of DETACHED anchor evidence for the statement's own "
                               "content root (anchors are never inside the signed predicate)")
    d_verify.add_argument("--trusted-tsa-root", action="append", default=None, metavar="PATH",
                          help="WP-A1: a relying-party-supplied TSA root certificate (DER/PEM) that confirms "
                               "an rfc3161 statement anchor — the bundle's frozen root is never trusted")
    d_verify.add_argument("--bitcoin-header", action="append", default=None, metavar="HEIGHT:MERKLEROOT_HEX",
                          help="WP-A1: a relying-party-supplied Bitcoin block header (internal byte order) "
                               "that confirms an OpenTimestamps statement anchor — frozen is never trusted")
    d_verify.add_argument("--with-related", dest="with_related", action="append", default=None, metavar="PATH",
                          help="relation/v0.1 (EXPERIMENTAL): attach a RELATED receipt's DSSE envelope for "
                               "offline lineage resolution (repeatable). Each target is verified standalone "
                               "under the SAME --pub (same-key contract) unless a position-paired "
                               "--related-pub is given; an attached target that does not verify FAILS lineage "
                               "— relationship declared by issuer, not a statement of correctness")
    d_verify.add_argument("--related-pub", dest="related_pub", action="append", default=None, metavar="B64",
                          help="WP-A (3.4.0): position-paired issuer key (base64) for the i-th --with-related "
                               "target, enabling cross-issuer chains. Empty/absent = same-key (--pub). The "
                               "trust policy's relation_signer pin decides WHO may replace")
    d_verify.add_argument("--require-derived-subject", dest="require_derived_subject", action="store_true",
                          help="Finding 05: fail closed (exit 2) unless the Statement subject is a DERIVED "
                               "commitment to the predicate (subject_binding.classify_subject) — rejects a "
                               "self-attested/rehung subject_sha256 override. Default off: an "
                               "EXTERNAL_ATTESTED subject is still warned, never silent")
    d_verify.add_argument("--action", dest="action", default=None, metavar="PATH",
                          help="the action bytes the relying party holds (a file, read as bytes): their SHA-256 "
                               "must equal proposedAction.parametersDigest, step 10 of Section 3.2 of "
                               "draft-gruszka-audit-decision-receipts. A mismatch, or a receipt without that "
                               "digest, exits 2 like --aud/--nonce")
    d_verify.add_argument("--case", dest="case", default=None, metavar="CASE",
                          help="the case of Section 3.3 of draft-gruszka-audit-decision-receipts the relying party "
                               "checks the receipt under: approval (with --approval) or declined. The receipt never "
                               "chooses its case. A case that does not hold exits 2")
    d_verify.add_argument("--approval", dest="approval", default=None, metavar="PATH",
                          help="the approval record bytes for --case approval (a file, read as bytes): exactly one "
                               "inputSnapshot entry named \"approval record\" must hash to them, they must be their own "
                               "RFC 8785 form, and their bounds must hold at the evaluation time")
    d_verify.add_argument("--consumed", dest="consumed", default=None, metavar="PATH",
                          help="Section 4: the relying party's consumption state (a JSON array of approval identities "
                               "or an object of generations), read only, never written. With --case approval an "
                               "approval whose identity is in any generation, or a state that is no complete view, "
                               "exits 3. An OK says only that the identity is not in the state given")
    d_verify.add_argument("--received", dest="received", default=None, metavar="PATH",
                          help="Section 4 item 2: the copies of the approval the relying party received (a JSON array); "
                               "T must be earlier than the earliest validUntil of the same identity, else exit 3")
    d_verify.add_argument("--verification-time", dest="verification_time", default=None, metavar="ISO8601",
                          help="Nachtrag 49b: evaluate the receipt AS OF this past instant (ISO-8601 'Z') — it "
                               "pins validity.expiresAt freshness and, with --policy, the policy lifecycle at "
                               "one time; without it the wall clock. An expired/unreadable expiresAt exits 2")
    d_verify.set_defaults(func=_cmd_decision_verify)

    d_inspect = dsub.add_parser("inspect", help="print a decision receipt's predicate (no crypto verification)", allow_abbrev=False)
    d_inspect.add_argument("receipt", help="path to a DSSE receipt or a raw in-toto Statement")
    d_inspect.set_defaults(func=_cmd_decision_inspect)

    # ── Action Outcome Receipt (3.2.0, action-outcome/v0.1, EXPERIMENTAL) ──
    outcome = sub.add_parser("outcome", help="action-outcome/v0.1 (EXPERIMENTAL): init/emit/verify/inspect an action outcome", allow_abbrev=False)
    osub = outcome.add_subparsers(dest="outcome_command", required=True)

    o_init = osub.add_parser("init", help="print a template outcome predicate (fill in and sign with 'outcome emit')", allow_abbrev=False)
    o_init.add_argument("--out", default=None, help="write the template to a file instead of stdout")
    o_init.set_defaults(func=_cmd_outcome_init)

    o_emit = osub.add_parser("emit", help="sign an outcome predicate into a DSSE receipt", allow_abbrev=False)
    o_emit.add_argument("predicate", help="path to the outcome predicate JSON")
    o_emit.add_argument("--out", required=True, help="output path for the signed outcome receipt")
    o_emit.add_argument("--key", help="load an existing Ed25519 signing key from file")
    o_emit.add_argument("--new-key", dest="new_key", help="generate a new signing key and write it to this new file, mode 0600 (an existing path is refused)")
    o_emit.add_argument("--lenient", action="store_true", help="allow non-strict predicates")
    o_emit.set_defaults(func=_cmd_outcome_emit)

    o_verify = osub.add_parser(
        "verify", help="verify an outcome receipt (crypto + structure; decision binding + role separation)",
        description=("Exit codes: 0 OK · 1 crypto/verification failure · 2 malformed / predicateType confusion "
                     "/ decision-binding or role-separation mismatch. --expected-decision-ref binds the outcome "
                     "to a specific decision content root (replay across decisions fails). --decision-maker-id "
                     "enforces role separation (executor must differ from the decision maker). status=executed "
                     "without an effect/actual digest is a self-asserted claim, not proof of the effect."), allow_abbrev=False)
    o_verify.add_argument("envelope", help="path to the DSSE outcome receipt")
    o_verify.add_argument("--pub", required=True, help="executor Ed25519 public key (base64) to verify against")
    o_verify.add_argument("--expected-decision-ref", dest="expected_decision_ref", default=None,
                          help="expected decision content root (sha256 hex); a mismatch is a cross-decision replay, fail-closed")
    o_verify.add_argument("--decision-maker-id", dest="decision_maker_id", default=None,
                          help="the bound decision's maker id; executor==maker violates role separation (fail-closed)")
    o_verify.add_argument("--json", action="store_true", help="machine readable output")
    o_verify.add_argument("--strict", action="store_true", help="enforce strict-v0.1 required fields")
    o_verify.add_argument("--aud", default=None, help="expected audience (checks validity.audience against replay)")
    o_verify.add_argument("--nonce", default=None, help="expected nonce (checks validity.nonce against replay)")
    o_verify.add_argument("--policy", default=None,
                          help="WP-B (3.4.0): trust policy JSON — the `relations` section is enforced on the "
                               "outcome path identically to decision verify; a violation exits 3")
    o_verify.add_argument("--with-related", dest="with_related", action="append", default=None, metavar="PATH",
                          help="relation/v0.1 (EXPERIMENTAL): attach a RELATED receipt's DSSE envelope for "
                               "offline lineage resolution (repeatable; same-key unless --related-pub given)")
    o_verify.add_argument("--related-pub", dest="related_pub", action="append", default=None, metavar="B64",
                          help="WP-A (3.4.0): position-paired issuer key (base64) for the i-th --with-related "
                               "target (cross-issuer); empty/absent = same-key (--pub)")
    o_verify.add_argument("--require-derived-subject", dest="require_derived_subject", action="store_true",
                          help="Finding 05: fail closed (exit 2) unless the Statement subject is a DERIVED "
                               "commitment to the predicate (subject_binding.classify_subject) — rejects a "
                               "self-attested/rehung subject_sha256 override. Default off: an "
                               "EXTERNAL_ATTESTED subject is still warned, never silent")
    o_verify.add_argument("--executor-id", dest="executor_id", default=None, metavar="ID",
                          help="the expected executor.id; given beside --pub it says this key may attest that id "
                               "(step 5 of Section 3.4 of draft-gruszka-audit-decision-receipts). A mismatch exits 2")
    o_verify.add_argument("--effect", dest="effect", default=None, metavar="PATH",
                          help="the effect bytes (a file, read as bytes): effectDigest must be present and equal "
                               "their SHA-256, whatever the status (step 6). A mismatch or no effectDigest exits 2")
    o_verify.add_argument("--decision", dest="decision", default=None, metavar="PATH",
                          help="the decision receipt this outcome is bound to (with --decision-pub): decisionRef must "
                               "be its content root, requestedActionDigest its parametersDigest, the keys and ids "
                               "must differ, and decidedAt <= performedAt < its validity.expiresAt (steps 4, 5, 7). "
                               "A failure exits 2")
    o_verify.add_argument("--decision-pub", dest="decision_pub", default=None, metavar="B64",
                          help="the decision maker's Ed25519 public key (base64) the --decision receipt is verified "
                               "under; required with --decision")
    o_verify.add_argument("--case", dest="case", default=None, metavar="CASE",
                          help="Case 3 of Section 3.3: executed (with --decision): the decision's verdict must be "
                               "ALLOW and the outcome's status executed, after the checks of Section 3.4 this verifier "
                               "applies hold (docs/NON_CLAIMS.md names draft rules it does not apply). A failure exits 2")
    o_verify.add_argument("--verification-time", dest="verification_time", default=None, metavar="ISO8601",
                          help="the evaluation time T (ISO-8601 'Z', a whole past second) at which the --decision "
                               "receipt must pass decision verify, its freshness included; without it the wall clock. No "
                               "step of Section 3.4 compares the outcome itself with T. A malformed value exits 2")
    o_verify.set_defaults(func=_cmd_outcome_verify)

    o_inspect = osub.add_parser("inspect", help="print an outcome receipt's predicate (no crypto verification)", allow_abbrev=False)
    o_inspect.add_argument("receipt", help="path to a DSSE receipt or a raw in-toto Statement")
    o_inspect.set_defaults(func=_cmd_outcome_inspect)

    # relation-statement/v0.1 (3.5.0, EXPERIMENTAL): a standalone signed statement OVER a target
    # receipt (retroactive retraction/supersession without touching the original).
    relstmt = sub.add_parser(
        "relation-statement",
        help="relation-statement/v0.1 (EXPERIMENTAL): init/emit/verify/inspect a standalone signed "
             "relation OVER a target receipt (retract/supersede without touching the original)", allow_abbrev=False)
    rsub = relstmt.add_subparsers(dest="relation_statement_command", required=True)

    rs_init = rsub.add_parser("init", help="print a template relation-statement predicate (fill in and sign with 'emit')", allow_abbrev=False)
    rs_init.add_argument("--out", default=None, help="write the template to a file instead of stdout")
    rs_init.set_defaults(func=_cmd_relation_statement_init)

    rs_emit = rsub.add_parser("emit", help="sign a relation-statement predicate into a DSSE statement", allow_abbrev=False)
    rs_emit.add_argument("predicate", help="path to the relation-statement predicate JSON")
    rs_emit.add_argument("--out", required=True, help="output path for the signed relation statement")
    rs_emit.add_argument("--key", help="load an existing Ed25519 signing key from file")
    rs_emit.add_argument("--new-key", dest="new_key", help="generate a new signing key and write it to this new file, mode 0600 (an existing path is refused)")
    rs_emit.set_defaults(func=_cmd_relation_statement_emit)

    rs_verify = rsub.add_parser(
        "verify",
        help="verify a relation statement (crypto + structure + offline lineage + relations policy)",
        description=("Exit codes: 0 OK · 1 crypto/verification failure · 2 malformed / predicateType "
                     "confusion / lineage FAIL · 3 crypto OK but relations policy not satisfied. A "
                     "retracts statement never invalidates the target's crypto — it sets a visible "
                     "state; reject_retracted/reject_superseded turn continued automated use of the "
                     "target into an exit-3 block. Whether the issuer MAY declare the relation is a "
                     "relying-party policy decision (relation_signer pin)."), allow_abbrev=False)
    rs_verify.add_argument("envelope", help="path to the DSSE relation statement")
    rs_verify.add_argument("--pub", required=True, help="issuer Ed25519 public key (base64) to verify against")
    rs_verify.add_argument("--json", action="store_true", help="machine readable output")
    rs_verify.add_argument("--strict", action="store_true", help="enforce strict-v0.1 canonicality")
    rs_verify.add_argument("--policy", default=None,
                           help="trust policy JSON — the `relations` section (require_relation_resolution / "
                                "relation_signer / require_relation_target / reject_retracted / "
                                "reject_superseded) is enforced; a violation exits 3")
    rs_verify.add_argument("--with-related", dest="with_related", action="append", default=None, metavar="PATH",
                           help="attach the TARGET receipt's DSSE envelope for offline lineage resolution "
                                "(repeatable; same-key unless --related-pub given)")
    rs_verify.add_argument("--related-pub", dest="related_pub", action="append", default=None, metavar="B64",
                           help="position-paired issuer key (base64) for the i-th --with-related target "
                                "(cross-issuer); empty/absent = same-key (--pub)")
    rs_verify.add_argument("--require-derived-subject", dest="require_derived_subject", action="store_true",
                           help="fail closed (exit 2) unless the Statement subject is a DERIVED commitment "
                                "to the predicate — rejects a self-attested/rehung subject override")
    rs_verify.set_defaults(func=_cmd_relation_statement_verify)

    rs_inspect = rsub.add_parser("inspect", help="print a relation statement's predicate (no crypto verification)", allow_abbrev=False)
    rs_inspect.add_argument("receipt", help="path to a DSSE statement or a raw in-toto Statement")
    rs_inspect.set_defaults(func=_cmd_relation_statement_inspect)

    # scitt (6.6.0, EXPERIMENTAL): the reader of draft-gruszka-scitt-statement-identification-03, Section 6.
    scitt = sub.add_parser(
        "scitt", allow_abbrev=False,
        help="[EXPERIMENTAL] SCITT statement identification: match a reference to a candidate COSE_Sign1 "
             "(draft-gruszka-scitt-statement-identification-03, Section 6)")
    ssub = scitt.add_subparsers(dest="scitt_command", required=True)
    s_match = ssub.add_parser(
        "match", allow_abbrev=False,
        help="report ref_usable, match, is_scitt and the signature of a candidate under one named scheme",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Exit codes:\n"
               "  0  MATCH: the digest of the scheme's bytes equals the reference. Nothing else: a MATCH may come\n"
               "     with a signature that does not verify or without tag 18 (cases C6, C9 and C11 of the draft)\n"
               "  1  NO_MATCH: the comparison was made and differs, or the candidate is not a statement under the\n"
               "     read check of Section 6 while the reference is usable\n"
               "  2  unreadable input or option, or no verdict: input this reader does not read (a map key it does\n"
               "     not represent, input over its budget), never reported as matching or not\n"
               "  3  INDETERMINATE: the reference is not usable for the scheme, or a needed input (external_aad, a\n"
               "     detached payload) is not supplied\n"
               "The scheme is named by you, never taken from the reference, and there is no fallback to another\n"
               "scheme. sig_valid of Section 6 is reported as not evaluated, since this reader does not apply its\n"
               "rule 2; SIGNATURE is Ed25519 under the profile of SPEC.md section 4a (docs/SCITT_STATEMENT_MATCH.md).")
    s_match.add_argument("candidate", help="path to the candidate COSE_Sign1, bare or with tag 18, as binary CBOR")
    s_match.add_argument("--reference", required=True, metavar="FILE",
                         help="path to the reference, the CBOR array [alg, scheme, digest], as binary CBOR")
    s_match.add_argument("--scheme", required=True, choices=_SCITT_SCHEMES,
                         help="ToBeSigned (Section 5.1 of the draft) or WholeBytes (the digest of the candidate bytes "
                              "as given, a local experimental scheme)")
    s_match.add_argument("--alg", required=True, type=int, metavar="N",
                         help="the scheme's hash function as a COSE algorithm number: -16 SHA-256, -43 SHA-384, -44 "
                              "SHA-512, -17 SHA-512/256, -15 SHA-256/64, -18 SHAKE128, -45 SHAKE256, -14 SHA-1")
    s_match.add_argument("--external-aad", dest="external_aad", default=None, metavar="FILE",
                         help="the external_aad bytes for ToBeSigned; a file of 0 bytes is a supplied empty value. "
                              "Without the option it is not supplied, and a ToBeSigned match is INDETERMINATE")
    s_match.add_argument("--detached-payload", dest="detached_payload", default=None, metavar="FILE",
                         help="the payload bytes for a candidate whose payload is nil; an embedded payload is used "
                              "even when this is given")
    s_match.add_argument("--pub", default=None, metavar="B64",
                         help="the Ed25519 public key (base64 of 32 bytes) the SIGNATURE axis is checked under; "
                              "without it SIGNATURE is not evaluated")
    s_match.add_argument("--json", action="store_true", help="machine readable output")
    s_match.set_defaults(func=_cmd_scitt_match)

    # ── anchor operations (OTS hardening + calendar-risk, EXPERIMENTAL, the [anchors] extra) ──
    anchor = sub.add_parser(
        "anchor",
        help="external time-anchor operations (EXPERIMENTAL): package an UPGRADED OpenTimestamps proof "
             "into a self-contained, calendar-independent evidence pack; verify one OFFLINE; inspect "
             "the lifecycle and the calendars carrying it", allow_abbrev=False)
    ansub = anchor.add_subparsers(dest="anchor_command", required=True)

    a_up = ansub.add_parser(
        "upgrade",
        help="bundle an UPGRADED OpenTimestamps proof into a self-contained evidence pack "
             "(calendar-independent verification). A still-PENDING proof is refused (exit 3)",
        description=("Exit codes: 0 self-contained pack written · 2 malformed input / unbound proof / "
                     "proof over the size cap · "
                     "3 proof not upgraded yet (PENDING — upgrading embeds the Bitcoin block-header "
                     "path and needs the OpenTimestamps client after a Bitcoin confirmation, which is "
                     "time-gated; run `ots upgrade` first). The pack verifies OFFLINE against a "
                     "relying-party Bitcoin header — no calendar needed."), allow_abbrev=False)
    a_up.add_argument("--proof", required=True, help="path to the detached OpenTimestamps proof (.ots)")
    a_up.add_argument("--target-file", dest="target_file", default=None,
                      help="the exact bytes that were stamped; its SHA-256 is the canonical root the "
                           "proof must commit to")
    a_up.add_argument("--canonical-root-hex", dest="canonical_root_hex", default=None,
                      help="the canonical root as 64-char hex (alternative to --target-file)")
    a_up.add_argument("--calendar-declared", dest="calendar_declared", action="append", default=None,
                      metavar="URL",
                      help="a producer-DECLARED calendar URL (repeatable), recorded verbatim as "
                           "declaredCalendars with verified:false — documentation only, NOT audit evidence "
                           "and never counted toward operator redundancy. The proof-embedded calendar set "
                           "read from the proof's own attestations is itself an embedded-but-UNVERIFIED "
                           "transparency hint (a PendingAttestation URI is unauthenticated and "
                           "offline-constructible), NOT cryptographic evidence")
    a_up.add_argument("--bundled-header", dest="bundled_header", action="append", default=None,
                      metavar="HEIGHT:MERKLEROOT_HEX",
                      help="OPTIONAL Bitcoin block header (internal byte order) copied into the pack as "
                           "EVIDENCE only — never trusted at verify (WP-A1); the relying party still "
                           "supplies their own header to confirm")
    a_up.add_argument("--out", required=True, help="output path for the evidence pack JSON")
    a_up.add_argument("--json", action="store_true", help="machine readable output")
    a_up.set_defaults(func=_cmd_anchor_upgrade)

    a_vp = ansub.add_parser(
        "verify-pack",
        help="verify an evidence pack OFFLINE (no network, no calendar); confirms only against a "
             "relying-party Bitcoin header",
        description=("Exit codes: 0 confirmed · 1 hard fail (unbound / block mismatch / malformed "
                     "pack) · 2 malformed input · 3 pending or upgraded-without-a-relying-party-header "
                     "(honest not-pass). The pack's OWN bundled header is producer-controlled evidence "
                     "and is never trusted (WP-A1); supply your own header from a pruned Bitcoin node "
                     "or a trusted checkpoint."), allow_abbrev=False)
    a_vp.add_argument("pack", help="path to the evidence pack JSON")
    # Nachtrag 32 (the High): bind the timestamp to the target the relying party means. Exactly one of these is
    # REQUIRED; the expected root is computed/decoded INDEPENDENTLY and compared to the pack's canonicalRoot
    # before the OTS proof is evaluated (a timestamp over a root nobody pinned proves nothing about your evidence).
    a_vp.add_argument("--target-file", dest="target_file", default=None, metavar="FILE",
                      help="the artifact the proof must commit to; its SHA-256 must equal the pack's "
                           "canonicalRoot (required unless --expected-root is given)")
    a_vp.add_argument("--expected-root", dest="expected_root", default=None, metavar="B64",
                      help="the expected canonical root as standard base64 of 32 bytes; must equal the pack's "
                           "canonicalRoot (required unless --target-file is given)")
    a_vp.add_argument("--bitcoin-header", dest="bitcoin_header", action="append", default=None,
                      metavar="HEIGHT:MERKLEROOT_HEX",
                      help="relying-party-supplied Bitcoin block header (internal byte order, from your "
                           "own pruned node or a trusted checkpoint); the pack's frozen header is never "
                           "trusted")
    a_vp.add_argument("--json", action="store_true", help="machine readable output")
    a_vp.set_defaults(func=_cmd_anchor_verify_pack)

    a_in = ansub.add_parser(
        "inspect",
        help="print the lifecycle state (pending/upgraded/self-contained) and the calendars/operators "
             "carrying an OpenTimestamps proof (.ots) or evidence pack — transparency, no crypto trust", allow_abbrev=False)
    a_in.add_argument("path", help="path to a detached OTS proof (.ots) or an evidence pack JSON")
    a_in.add_argument("--json", action="store_true", help="machine readable output")
    a_in.set_defaults(func=_cmd_anchor_inspect)

    return parser


# RT-06 backstop family (deep gate 2026-09-05, L3-600-05/06/07): the exception classes a hostile input has
# been MEASURED to push out of a per-command handler — UnicodeEncodeError (a lone surrogate reaching a
# strict stdout), OverflowError (a parseable ISO timestamp that overflows on astimezone/timestamp), and
# the type-confusion family a malformed-but-signed statement produces on a dereference. Named, not
# `Exception`: a KeyboardInterrupt / SystemExit stays what it is, and the list is a documented contract.
_CLI_BACKSTOP_FAMILY = (OverflowError, ValueError, TypeError, KeyError, AttributeError, IndexError,
                        RecursionError, MemoryError)


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ProofBundleError as exc:
        # Never-raise backstop (bug-hunt 3.6.2, adversarial re-audit): NO ProofBundleError sibling
        # (BundleFormatError / BudgetExceeded / PQUnavailable / EvalClaimError / …) may escape the CLI as a
        # raw traceback. A per-command handler that catches only a subclass (or misses a step) would
        # otherwise leak one on hostile input; an uncaught format/budget/verify error is a malformed-input
        # class → clean exit 2. Per-command handlers keep their specific exit codes (1 fail / 3 policy);
        # this only catches what escapes them.
        _err(exc)
        return 2
    except UnicodeEncodeError:
        # RT-06 (L3-600-05): a lone UTF-16 surrogate in an untrusted string reached a strict stdout/stderr
        # through a path that did not go through `_safe_line`. The per-site writer is the fix; this is the
        # documented floor: no traceback, the malformed-input exit code, an ASCII-safe message.
        sys.stderr.write("ERROR: output could not be encoded (a lone UTF-16 surrogate in an untrusted "
                         "string reached a strict text stream); treated as malformed input\n")
        return 2
    except _CLI_BACKSTOP_FAMILY as exc:
        # RT-06 floor for the named family: a consumer surface returns a verdict and a documented exit
        # code for ANY input, never a traceback. Per-command handlers keep their specific codes; this
        # catches only what escapes them, says so honestly, and keeps the traceback reachable for a
        # developer via PROOFBUNDLE_DEBUG=1 (a hidden bug must not become invisible).
        import os  # noqa: PLC0415
        _err(f"unexpected {type(exc).__name__} on the CLI path (treated as malformed input): {exc}")
        if os.environ.get("PROOFBUNDLE_DEBUG"):
            import traceback  # noqa: PLC0415
            traceback.print_exc()
        return 2
    except BaseException as exc:
        # The panic of a library written in Rust derives from BaseException and cryptography's InternalError from
        # Exception alone, so nothing above holds them. The readers of foreign certificates turn both into their own
        # verdict; this is the floor under a call nobody thought of.
        from .signature import _library_gave_up  # noqa: PLC0415
        if not _library_gave_up(exc):
            raise
        _err("a library this command uses gave up on the input (treated as malformed input)")
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
