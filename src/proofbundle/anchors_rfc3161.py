"""RFC 3161 Time-Stamp Authority anchor (EXPERIMENTAL; the `[anchors]` extra).

Verification is OFFLINE (Trail of Bits ``rfc3161-client`` — deliberately no network in verify): an RFC
3161 token is checked against the TSA certificate chain **frozen into the anchor at emit time**. Freezing
matters because a TSA can rotate its certificate (FreeTSA rotated in March 2026); an old token is then
only re-verifiable against the chain that was current when it was issued. The frozen material lives in the
anchor's ``frozen`` block as base64 DER, so no PEM files travel with a receipt.

``proof`` is the base64 DER of the RFC 3161 response; ``canonicalRoot`` is the exact bytes that were
timestamped (the anchor layer has already matched it to the receipt's target root). Creating an anchor
(``create_rfc3161_anchor``) does the network call to the TSA and writes a NEW anchor object; a network
error there never touches the local receipt.
"""
from __future__ import annotations

import base64
from ._wire_b64 import decode_b64
from .errors import BundleFormatError
from typing import Optional
from .canonical import _abbild_stand, _ein_stand


def _load_der_cert(b64: str):
    from cryptography import x509  # noqa: PLC0415
    from .signature import _panic_is_an_error  # noqa: PLC0415
    raw = decode_b64(b64)
    with _panic_is_an_error():
        return x509.load_der_x509_certificate(raw)


#: Bounds of the path search below: issuers above the signer's own certificate, and candidates asked for one signer. A
#: real TSA path has one to three issuers.
_MAX_PATH_DEPTH = 8
_MAX_ISSUER_CHECKS = 64


def _token_time(response):
    """The ``gen_time`` of a decoded RFC 3161 response in UTC; one without a time zone is UTC."""
    from datetime import timezone  # noqa: PLC0415
    at = response.tst_info.gen_time
    return at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at.astimezone(timezone.utc)


def _usable_roots(roots: list, at) -> list:
    """The roots of the relying party that can be read, are valid at ``at`` and whose key
    ``signature._certificate_key_refusal`` does not refuse. Only these reach the library and the path rule, so a root
    that can vouch for nothing neither ends a path nor stands in the way of another root. ValueError with the first
    reason when none is left."""
    from .signature import _require_readable_certificate  # noqa: PLC0415
    usable, reasons = [], []
    for cert in roots:
        try:
            _require_readable_certificate(cert)
            _require_sound_certificate(cert, at)
            usable.append(cert)
        except ValueError as exc:
            reasons.append(str(exc))
    if not usable:
        raise ValueError(f"no root of the relying party can be used: {reasons[0] if reasons else 'none was given'}")
    return usable


def _der_element(buf: bytes, pos: int, end: int) -> "tuple[int, int]":
    """Where the content of the DER element at ``buf[pos:end]`` starts, and where the element ends: definite,
    shortest-form lengths and low tag numbers only; anything else raises ValueError. It stands here because this module
    is part of the verification core and imports no module outside it (scripts/core_layer_gate.py)."""
    if end - pos < 2 or buf[pos] & 0x1F == 0x1F:
        raise ValueError("a certificate of the path is not DER")
    length, pos = buf[pos + 1], pos + 2
    if length & 0x80:
        n = length & 0x7F
        if not 1 <= n <= 4 or end - pos < n or buf[pos] == 0:
            raise ValueError("a certificate of the path is not DER")
        length, pos = int.from_bytes(buf[pos:pos + n], "big"), pos + n
        if length < 0x80:
            raise ValueError("a certificate of the path is not DER")
    if end - pos < length:
        raise ValueError("a certificate of the path is not DER")
    return pos, pos + length


def _written_names(cert) -> "tuple[bytes, bytes]":
    """Issuer and subject of a loaded certificate as the bytes that stand in its signed part (RFC 5280 section 4.1): an
    optional version, then serial number, signature algorithm, issuer, validity, subject. Read as bytes, because section
    4.1.2.6 asks for the same encoding."""
    tbs = cert.tbs_certificate_bytes
    at, end = _der_element(tbs, 0, len(tbs))
    if tbs[at] == 0xA0:
        at = _der_element(tbs, at, end)[1]
    fields = []
    for _ in range(5):
        stop = _der_element(tbs, at, end)[1]
        fields.append(tbs[at:stop])
        at = stop
    return fields[2], fields[4]


def _require_signer_path(response, *, roots: list, untrusted: list, only=None) -> None:
    """ValueError unless the signer of a decoded RFC 3161 response chains to one of ``roots``.

    WHY THIS CHECK STANDS BESIDE THE LIBRARY'S. Which certificates end a path is the relying party's decision and no
    one else's: a root that came with the token or with the anchor is path-building material (WP-A1). So the path is
    built here once more, from the roots of the relying party alone, whatever the library accepted.

    THE RULE. EVERY certificate of the serial number the token names for its signer, from the token and from
    ``untrusted``, must chain to a root of the relying party and be a time-stamping certificate or a CA of that path.
    The issuer name is not asked, which is the stricter reading. A root of the relying party is asked only when no
    other certificate has that serial number: it needs no path, and an unrelated root may share the number. When several
    roots share it, one of them has to be a time-stamping certificate or a CA; the relying party trusts them all.
    ``only`` is the one TSA certificate the relying party itself names, if it does: then no other certificate of the
    token may carry that serial number. A path is accepted only when each step is a verified signature by a CA certificate
    whose subject is encoded exactly as the issuer below it, that is valid at the token's time, may sign certificates,
    allows the path length and the purpose, carries no critical extension but basicConstraints, keyUsage,
    extendedKeyUsage and certificatePolicies (the policies themselves are not evaluated), and has a key
    ``signature._certificate_key_refusal`` does not refuse. Everything else is refused (fail-closed), and the refusal
    names the first reason met."""
    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives.serialization import Encoding  # noqa: PLC0415

    from .signature import _panic_is_an_error  # noqa: PLC0415

    def der(cert) -> bytes:
        return cert.public_bytes(Encoding.DER)

    at = _token_time(response)
    signed = response.signed_data
    anchors = {der(c): c for c in roots}
    pool = {der(c): c for c in list(untrusted) + ([only] if only is not None else [])}
    with _panic_is_an_error():
        carried = {bytes(raw): x509.load_der_x509_certificate(bytes(raw)) for raw in signed.certificates}
    for raw, cert in carried.items():
        pool.setdefault(raw, cert)
    serials = {s.serial_number for s in signed.signer_infos}
    if not serials:
        raise ValueError("the token names no signer")
    checks = [0]
    reasons: list = []

    def issued(parent, cert) -> bool:   # RFC 5280 section 4.1.2.6: the subject is encoded exactly as the issuer
        return _written_names(parent)[1] == _written_names(cert)[0] and der(parent) != der(cert)

    def self_issued(cert) -> bool:
        issuer, subject = _written_names(cert)
        return issuer == subject

    def chains(cert, depth: int, below: int) -> bool:
        if der(cert) in anchors:
            return True
        if depth >= _MAX_PATH_DEPTH:
            reasons.append(f"the path has more than {_MAX_PATH_DEPTH} issuers")
            return False
        for parent in list(anchors.values()) + list(pool.values()):
            if not issued(parent, cert):
                continue
            checks[0] += 1
            if checks[0] > _MAX_ISSUER_CHECKS:
                raise ValueError(f"more than {_MAX_ISSUER_CHECKS} candidate issuers for the signer of the token")
            refusal = _issue_refusal(cert, parent, below, at, der(parent) in anchors)
            if refusal is not None:
                reasons.append(refusal)
            elif chains(parent, depth + 1, below + (not self_issued(parent))):
                return True
        return False

    for serial in serials:
        if only is not None and any(c.serial_number == serial and raw != der(only) for raw, c in carried.items()):
            raise ValueError("the token carries a certificate of the signer's serial number that is not the TSA "
                             "certificate the relying party names")
        others = [c for d, c in pool.items() if c.serial_number == serial and d not in anchors]
        signers = others or [c for c in anchors.values() if c.serial_number == serial]
        if not signers:
            raise ValueError("no certificate of the serial number the token names as its signer")
        for cert in signers:
            _require_sound_certificate(cert, at)
        if not (all if others else any)(_is_ca(cert) or _is_time_stamping(cert) for cert in signers):
            raise ValueError("a certificate of the signer's serial number is no time-stamping certificate")
        for cert in signers:
            reasons.clear()
            if not chains(cert, 0, 0):
                raise ValueError("the signer's certificate does not chain to a root of the relying party: "
                                 + (reasons[0] if reasons else "no known certificate carries the name of its issuer")
                                 + " (a root that came with the token or the bundle is no trust anchor)")


def _require_sound_certificate(cert, at) -> None:
    """ValueError unless ``cert`` is valid at ``at`` and its key is one the rule for a pinned key does not refuse."""
    from .signature import _certificate_key_refusal  # noqa: PLC0415
    if not cert.not_valid_before_utc <= at <= cert.not_valid_after_utc:
        raise ValueError("a certificate of the path is not valid at the time of the token")
    refusal = _certificate_key_refusal(cert)
    if refusal is not None:
        raise ValueError(f"a certificate of the path carries a refused key: {refusal}")


def _is_ca(cert) -> bool:
    from cryptography import x509  # noqa: PLC0415
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def _is_time_stamping(cert) -> bool:
    """RFC 3161 section 2.3: the extended key usage is critical and names id-kp-timeStamping."""
    from cryptography import x509  # noqa: PLC0415
    from cryptography.x509.oid import ExtendedKeyUsageOID  # noqa: PLC0415
    try:
        purposes = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        return False
    return purposes.critical and ExtendedKeyUsageOID.TIME_STAMPING in purposes.value


def _require_issued_by(child, parent) -> None:
    """InvalidSignature or a reader's error unless the key of ``parent`` signed ``child``, whose issuer name the caller
    compared. The library verifies no certificate signed with SHA-1; archived tokens have them and verified before
    this rule came, so that one signature is checked here, with the same key and the scheme the certificate names."""
    from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa  # noqa: PLC0415
    from cryptography.x509.oid import SignatureAlgorithmOID  # noqa: PLC0415

    from .signature import _panic_is_an_error  # noqa: PLC0415
    with _panic_is_an_error():
        key = parent.public_key()
    scheme = child.signature_algorithm_oid
    if isinstance(child.signature_hash_algorithm, hashes.SHA1):
        signed = child.signature, child.tbs_certificate_bytes
        if isinstance(key, rsa.RSAPublicKey):   # PKCS #1 v1.5 or PSS
            return key.verify(*signed, child.signature_algorithm_parameters, hashes.SHA1())
        if isinstance(key, ec.EllipticCurvePublicKey) and scheme == SignatureAlgorithmOID.ECDSA_WITH_SHA1:
            return key.verify(*signed, ec.ECDSA(hashes.SHA1()))
        if isinstance(key, dsa.DSAPublicKey) and scheme == SignatureAlgorithmOID.DSA_WITH_SHA1:
            return key.verify(*signed, hashes.SHA1())
    with _panic_is_an_error():
        child.verify_directly_issued_by(parent)
    return None


def _issue_refusal(child, parent, below: int, at, is_root: bool) -> "str | None":
    """Why ``parent`` is no CA certificate that issued ``child`` with ``below`` CA certificates between it and the
    signer, or None when it is. A self-issued certificate, the form a CA changes its key with, is not counted in
    ``below`` (RFC 5280 section 6.1.4 (l)). A root of the relying party may lack basicConstraints (an X.509 v1 root has
    no extensions); what its other extensions say is asked all the same."""
    from cryptography import x509  # noqa: PLC0415
    from cryptography.exceptions import InvalidSignature  # noqa: PLC0415
    from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID  # noqa: PLC0415

    from .signature import _x509_lesefehler  # noqa: PLC0415
    try:
        _require_issued_by(child, parent)
        _require_sound_certificate(parent, at)
        extensions = parent.extensions
    except InvalidSignature:
        return "a certificate of the issuer's name did not sign it"
    except _x509_lesefehler() as exc:
        return str(exc) or "a certificate of the path cannot be read"
    processed = {ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE, ExtensionOID.EXTENDED_KEY_USAGE,
                 ExtensionOID.CERTIFICATE_POLICIES}
    for extension in extensions:
        if extension.critical and extension.oid not in processed:
            return ("a CA certificate has the critical extension "
                    f"{extension.oid.dotted_string}, which this check does not process")

    def value(kind):
        try:
            return extensions.get_extension_for_class(kind).value
        except x509.ExtensionNotFound:
            return None

    basic, usage, purposes = value(x509.BasicConstraints), value(x509.KeyUsage), value(x509.ExtendedKeyUsage)
    if basic is None and not is_root:
        return "an issuer has no basicConstraints"
    if basic is not None and not basic.ca:
        return "an issuer is no CA"
    if basic is not None and basic.path_length is not None and below > basic.path_length:
        return "the path is longer than a CA certificate allows"
    if usage is not None and not usage.key_cert_sign:
        return "a CA certificate may not sign certificates"
    if purposes is not None and ExtendedKeyUsageOID.TIME_STAMPING not in purposes \
            and ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in purposes:
        return "a CA certificate is limited to other purposes than time stamping"
    return None


@_ein_stand(frozen=_abbild_stand, rp_trust=_abbild_stand)
def verify_rfc3161(proof: bytes, canonical_root: bytes, *, frozen: dict, now: Optional[int] = None,
                   rp_trust: Optional[dict] = None) -> dict:
    """Fail-closed offline verify of an RFC 3161 token. Returns {ok, detail}.

    **WP-A1 (Owner-GO, trust from the relying party).** The TSA **root certificate(s)** are the TRUST
    anchor and MUST come from the relying party (``rp_trust.trusted_tsa_roots`` — CLI ``--trusted-tsa-root``
    / policy ``anchors.trusted_tsa_roots``), NEVER from the bundle's own ``frozen`` block: a malicious
    producer could freeze its OWN self-signed root and a backdated token and self-certify. The frozen root
    is surfaced as EVIDENCE (``frozenEvidence``) but is never trusted. Without RP roots the token cannot be
    verified → ``needs_rp_trust`` (ok=False), so ``--require-anchor`` is unmet → exit 3. The frozen
    ``intermediateCertsDerB64`` / ``tsaCertDerB64`` are only path-building material (they are still
    validated up to the RP root), so they stay in ``frozen``.

    **Certificate expiration / verification time.** The chain is validated at the token's OWN
    ``gen_time`` (the trusted TSA-asserted time inside the token), NOT at the current wall clock — an old
    token stays offline re-verifiable after the TSA certificate has since expired or rotated, because the
    certificate only has to have been valid WHEN the timestamp was created. A certificate that was NOT
    valid at ``gen_time`` fails closed. ``now`` is accepted for interface parity but deliberately unused.

    **Policy OID.** No TSA policy OID is pinned by default. A relying party MAY pin one via
    ``rp_trust.trusted_tsa_policy_oids`` (the FIRST listed OID is pinned), or the producer MAY declare a
    stricter-only pin via ``frozen.policyOid``; either way the token's ``TSTInfo.policy`` MUST match or it
    fails closed.
    """
    # TYPE FLOOR on the trust-config arguments (self-gate finding F3, 2026-07-31; still reproducing on
    # main sixteen days later, re-measured 2026-08-16). `register_anchor_type` prescribes to THIRD-PARTY
    # authors that a verifier "MUST be fail-closed … never raise for an ordinary bad proof". This
    # first-party implementation did not hold its own rule: `frozen` and `rp_trust` are consumed with
    # `.get(...)` below, so a non-dict raised a raw `AttributeError` out of a verdict-returning surface.
    #
    # Measured before the fix, with `[anchors]` installed so the code actually reaches these lines (without
    # it the function returns at the import guard above and the probe is green for a reason that has
    # nothing to do with the defence it names):
    #   rp_trust=123 -> AttributeError: 'int' object has no attribute 'get'
    #   frozen=123   -> AttributeError: 'int' object has no attribute 'get'
    #
    # Why the floor and not a wider except: the same reason the evalcard/prereg floors (L1-01) exist. An
    # `except AttributeError` would close this one shape and let the next type-confusion sibling through,
    # and it would swallow a genuine internal AttributeError too. `BundleFormatError` is in the family's
    # accepted, fail-closed set, so the surface still DECIDES instead of crashing.
    #
    # Honest severity, unchanged from the finding: this surface is not exported at package level and
    # `verify_anchor` wraps every verifier in `except Exception`, so nothing leaked over the public path.
    # The contradiction is what mattered — the project's own implementation not keeping the rule it
    # prescribes to others.
    # The check is `Mapping`, not `dict`, and the difference is not pedantry. The counter-read rejected
    # the first attempt for testing the IMPLEMENTATION instead of the INTERFACE, and measuring settled it:
    # every use of these two arguments in this function is `.get(...)` — six call sites, no subscript, no
    # dict-only method, no mutation. `.get` is part of the `Mapping` protocol, so `MappingProxyType`,
    # `OrderedDict` and any dict-like object work here and were being rejected for no reason. A floor that
    # refuses valid input is a defect of its own, just a quieter one than the crash it replaced.
    from collections.abc import Mapping as _Mapping  # noqa: PLC0415

    def _nutzbares_mapping(x) -> bool:
        # isinstance(x, Mapping) beweist `.get` NICHT: `Mapping.register(cls)` macht isinstance True ohne
        # die Mixin-Methoden (Deep-Gate iter9 Linse 3a, ueber register_anchor_type erreichbar). Die
        # sechs .get-Aufrufe unten wuerden sonst roh stuerzen — also `.get`-Aufrufbarkeit mitpruefen.
        # (Dasselbe Muster ist in anchors_ots gefixt; hier dieselbe Klasse, andere Konvention: raise.)
        return isinstance(x, _Mapping) and callable(getattr(x, "get", None))

    if not _nutzbares_mapping(frozen):
        # frozen ist ein REQUIRED dict-Argument (Signatur); `frozen=None` ist ein Fehlaufruf, der bisher
        # den `frozen is not None`-Guard passierte und dann roh an `frozen.get("rootCertsDerB64")` stuerzte
        # (Deep-Gate iter9: reproduziert bei frozen=None + fehlenden roots). Jetzt typisiert abgewiesen,
        # konsistent mit anchors_ots (das None ebenfalls als Nicht-Mapping ablehnt).
        from .errors import BundleFormatError as _BFE  # noqa: PLC0415
        raise _BFE(f"frozen must be a usable mapping (with .get), got {type(frozen).__name__} (fail-closed)")
    if rp_trust is not None and not _nutzbares_mapping(rp_trust):
        from .errors import BundleFormatError as _BFE  # noqa: PLC0415
        raise _BFE(f"rp_trust must be a usable mapping (with .get), got {type(rp_trust).__name__} (fail-closed)")
    # ONE READING of both mappings (`canonical._abbild_von`, verify lane on pull request 312), as in
    # anchors_ots: every read below is of the plain copy, and a mapping holding a value that is no JSON
    # value is refused the way a mapping without `.get` is.
    from .canonical import _abbild_von  # noqa: PLC0415
    _frozen_kopie = _abbild_von(frozen)
    _rp_kopie = _abbild_von(rp_trust) if rp_trust is not None else None
    if _frozen_kopie is None or (rp_trust is not None and _rp_kopie is None):
        from .errors import BundleFormatError as _BFE  # noqa: PLC0415
        raise _BFE("frozen and rp_trust must hold only JSON values (fail-closed)")
    frozen, rp_trust = _frozen_kopie, _rp_kopie
    try:
        import rfc3161_client as tsp  # noqa: PLC0415
    except ImportError:
        return {"ok": False, "detail": "rfc3161-tsa anchor needs proofbundle[anchors] (rfc3161-client)"}
    rp = rp_trust or {}
    roots = rp.get("trusted_tsa_roots") or []
    if not roots:
        frozen_roots = frozen.get("rootCertsDerB64") or []
        return {"ok": False, "status": "needs_rp_trust", "needs_rp_trust": True,
                "frozenEvidence": bool(frozen_roots),
                "detail": "RFC 3161 token needs a relying-party-supplied TSA root certificate "
                          "(--trusted-tsa-root / policy anchors.trusted_tsa_roots). The bundle's own frozen "
                          "root is producer-controlled evidence, not trust; not claiming a pass"}
    # A PRESENT POLICY OID PIN OF ANOTHER SHAPE IS REFUSED, never read as no pin (verify lens on the cross-check
    # fix at bc3d275f, 2026-09-29). `... or []` read 0, False, "", {} and None as no pin, and a list whose FIRST
    # entry is falsy ("", None, 0, []) pinned nothing either, so a token under another TSA policy verified; the
    # loader refuses each of these values in `anchors.trusted_tsa_policy_oids`. An empty list stays "no pin".
    rp_policy_oids = rp.get("trusted_tsa_policy_oids", [])
    if not (type(rp_policy_oids) is list and all(type(o) is str and o for o in rp_policy_oids)):
        return {"ok": False, "status": "rp_trust_malformed",
                "detail": "rp_trust.trusted_tsa_policy_oids must be a list of dotted-decimal strings; a pin of "
                          "another shape is refused, never read as no pin (fail-closed)"}
    from .signature import _panic_is_an_error  # noqa: PLC0415
    try:
        from cryptography.x509 import ObjectIdentifier  # noqa: PLC0415
        with _panic_is_an_error():
            response = tsp.decode_timestamp_response(proof)
        builder = tsp.VerifierBuilder()
        root_certs = _usable_roots([_load_der_cert(rb) for rb in roots], _token_time(response))
        for cert in root_certs:   # WP-A1: trust anchors are the RP roots, never the frozen ones
            with _panic_is_an_error():
                builder = builder.add_root_certificate(cert)
        intermediates = [_load_der_cert(ib) for ib in frozen.get("intermediateCertsDerB64", []) or []]
        for cert in intermediates:
            with _panic_is_an_error():
                builder = builder.add_intermediate_certificate(cert)
        tsa_b64 = frozen.get("tsaCertDerB64")
        tsa_cert = _load_der_cert(tsa_b64) if tsa_b64 else None
        if tsa_cert is not None:
            with _panic_is_an_error():
                builder = builder.tsa_certificate(tsa_cert)
        # policy OID pin: the RP's first listed OID takes precedence; else the producer's stricter-only frozen pin
        policy_oid = rp_policy_oids[0] if rp_policy_oids else frozen.get("policyOid")
        if policy_oid:   # pin the TSA policy OID (fail-closed on mismatch / malformed OID)
            builder = builder.policy_id(ObjectIdentifier(policy_oid))
        with _panic_is_an_error():
            builder.build().verify_message(response, canonical_root)
        # Who signed is decided against the RP roots alone.
        _require_signer_path(response, roots=root_certs,
                             untrusted=intermediates + ([tsa_cert] if tsa_cert is not None else []))
    except Exception as exc:   # any verify failure is a FAIL, never a silent pass (fail-closed)
        return {"ok": False, "status": "chain_fail", "rp_trusted": True,
                "detail": f"RFC 3161 token did not verify against the relying-party TSA root: {exc}"}
    out = {"ok": True, "rp_trusted": True,
           "detail": "RFC 3161 token verified offline against the relying-party TSA root"}
    # WP-A2: structured trusted time from the VERIFIED token's own gen_time (the TSA-asserted time
    # the whole anchor exists to establish). Best-effort extraction from the verified response —
    # if the library exposes no gen_time, the field is simply absent (never guessed, never taken
    # from the informative anchoredAt).
    try:
        from datetime import timezone  # noqa: PLC0415
        gen_time = response.tst_info.gen_time
        # WP-A2 (six-lens review): normalize to UTC before formatting with a literal 'Z'. RFC 3161
        # genTime is Zulu, but the parsed value may be naive (assume UTC) or tz-aware in another
        # zone (convert) — a bare strftime('…Z') on a non-UTC-aware value would mis-label the time.
        gt = gen_time.replace(tzinfo=timezone.utc) if gen_time.tzinfo is None else gen_time.astimezone(timezone.utc)
        out["trustedTime"] = {"source": "rfc3161_gen_time",
                              "time": gt.strftime("%Y-%m-%dT%H:%M:%SZ"), "tz": "Z"}
    except Exception:   # noqa: BLE001 — structured time is additive; its absence is honest
        pass
    return out


@_ein_stand
def create_rfc3161_anchor(canonical_root: bytes, target: str, *, tsa_url: str,
                          root_certs_der: list, tsa_cert_der: Optional[bytes] = None,
                          intermediate_certs_der: Optional[list] = None,
                          anchored_at: Optional[str] = None, timeout: int = 30) -> dict:
    """Stamp ``canonical_root`` at ``tsa_url`` and return a NEW anchor object with the chain frozen in.

    Network call (POST an RFC 3161 query). The caller supplies the TSA's root cert(s) (and, for TSAs that
    do not embed it, the TSA cert) so the chain can be frozen for offline re-verification. This function
    only builds and returns the anchor dict — writing it into a receipt is the caller's job, so a network
    failure here never corrupts the local receipt.

    The root is read once (lens run 8 at fddc00f4, the sweep of finding B): the request, the self-check
    and the written `canonicalRoot` each read it through its buffer, which a class can answer for from
    Python 3.12 on; the stored bytes are stamped, checked and written.
    """
    from .signature import plain_bytes  # noqa: PLC0415
    root_bytes = plain_bytes(canonical_root)
    if root_bytes is None:
        raise ValueError(f"canonical_root must be bytes or bytearray, got {type(canonical_root).__name__}")
    canonical_root = root_bytes
    import urllib.request  # noqa: PLC0415

    import rfc3161_client as tsp  # noqa: PLC0415
    if not isinstance(tsa_url, str):
        # urllib renders the URL with str() before it parses it: 10**5000 raised ValueError (the
        # int->str cap) and a list 3000 deep RecursionError, out of this function (d6d89763).
        raise BundleFormatError(f"tsa_url must be a str, not {type(tsa_url).__name__}")
    request = tsp.TimestampRequestBuilder().data(canonical_root).cert_request().build()
    http = urllib.request.Request(
        tsa_url, data=request.as_bytes(), method="POST",
        headers={"Content-Type": "application/timestamp-query",
                 "Accept": "application/timestamp-reply"})
    with urllib.request.urlopen(http, timeout=timeout) as resp:
        token = resp.read()
    # sanity: the response must be granted and verify against the supplied chain before we freeze it
    frozen: dict = {
        "rootCertsDerB64": [base64.b64encode(c).decode("ascii") for c in root_certs_der],
    }
    if tsa_cert_der:
        frozen["tsaCertDerB64"] = base64.b64encode(tsa_cert_der).decode("ascii")
    if intermediate_certs_der:
        frozen["intermediateCertsDerB64"] = [base64.b64encode(c).decode("ascii")
                                             for c in intermediate_certs_der]
    # self-check at emit time: the producer HAS the roots it just used, so verify against them as the
    # RP-trust material (WP-A1: frozen roots are no longer a trust source at verify time; a relying party
    # must supply their own — but the emitter legitimately trusts the roots it stamped with).
    check = verify_rfc3161(token, canonical_root, frozen=frozen,
                           rp_trust={"trusted_tsa_roots": frozen["rootCertsDerB64"]})
    if not check["ok"]:
        raise RuntimeError(f"refusing to build anchor: fresh token did not verify — {check['detail']}")
    return {
        "type": "rfc3161-tsa",
        "target": target,
        "canonicalRoot": base64.b64encode(canonical_root).decode("ascii"),
        "proof": base64.b64encode(token).decode("ascii"),
        "anchoredAt": anchored_at,
        "frozen": frozen,
    }
