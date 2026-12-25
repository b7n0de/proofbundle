#!/usr/bin/env python3
"""Orthogonal mutation suite — proves the tests still KILL broken implementations (v1.4).

Anti-Goodhart guard: a green test suite only means something if it goes red when the code is
broken. Each operator below mutates ONE independent fault dimension (binding, framing, key
domain separation, quorum counting, fail-open, output truthfulness); the suite passes iff every
non-equivalent mutant is KILLED (strictly more red than the unmutated baseline — the baseline may
carry environment-only failures, so the comparison is differential, never absolute).

Documented-equivalent mutants are asserted to SURVIVE — if one starts getting killed, the
equivalence argument is stale and must be revisited (that is a failure too: honesty both ways).

Isolation contract (v1.4, incident 2026-07-23): mutants are applied in a THROWAWAY COPY of the
tracked tree under a tempdir; the real working tree is never written to, so even a SIGKILL
mid-probe cannot leave a live mutant (or a stray backup file) behind. try/finally alone cannot
give that guarantee: a hard kill skips finally, and exactly that left an `if False:` mutant plus
a .mutbak file in the working tree. Belt and braces, the run additionally compares
`git status --porcelain` before/after and fails closed on any left-over working tree change.

Usage:  python3 scripts/mutation_check.py            # exit 0 = all as expected, 1 = gap found
CI:     runs in the mutation job (see .github/workflows/ci.yml).
"""
from __future__ import annotations

import ast
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent

# (relative file, exact old text, new text, label, expect_killed)
MUTATIONS = [
    # relation/v0.1 (3.3.0) — lineage profile: the three load-bearing guards.
    # BOTH cycle checks, because since #139 there are two and either one alone still catches.
    # The look-ahead was added on purpose ("detecting the back-edge first makes the cycle code
    # independent of sibling order"); it is not redundancy to remove, it is redundancy the
    # operator has to account for. Measured: one site alone -> suite green; both -> 4 tests red,
    # among them tests/test_relation_property.py::…test_injected_back_edge_onto_path_is_caught…
    ("src/proofbundle/relation.py",
     ("        if node_hex in path:",
      "            if nxt is not None and nxt in path:"),
     ("        if False and node_hex in path:",
      "            if False and nxt is not None and nxt in path:"),
     "relation: cycle detection disabled (both sites)", True),
    ("src/proofbundle/relation.py",
     'if not (isinstance(digest, str) and _SHA256_HEX.match(digest)):', "if False:",
     "relation: malformed-digest guard disabled (never-raise vector must catch)", True),
    # Same shape: the direct-edge arm and the ancestor walker both apply this gate since #139.
    # Laxening one lets the other catch the vector one level down.
    ("src/proofbundle/relation.py",
     ('elif target.get("verified") is not True:',
      '        if node.get("verified") is not True:'),
     ('elif target.get("verified") is False:',
      '        if node.get("verified") is False:'),
     "relation: verified-flag laxened at both arms (truthy sneaks past strict is-True)", True),
    # v1.2 — KB-JWT / bundle / cosignature / CLI
    ("src/proofbundle/kbjwt.py",
     "if _b64url_nopad(h.digest()) != sd_hash:", "if False:",
     "kbjwt: sd_hash binding disabled", True),
    ("src/proofbundle/kbjwt.py",
     'if kb_header.get("typ") != "kb+jwt":', "if False:",
     "kbjwt: typ check disabled", True),
    ("src/proofbundle/bundle.py",
     "if kb is not None:", "if False:",
     "bundle: KB check unwired", True),
    ("src/proofbundle/checkpoint.py",
     "_COSIG_V1_SIG_TYPE = 0x04", "_COSIG_V1_SIG_TYPE = 0x01",
     "cosign: keyID domain separation removed", True),
    ("src/proofbundle/checkpoint.py",
     'return (_COSIG_V1_PREFIX + f"time {timestamp}\\n" + note_text).encode("utf-8")',
     'return (_COSIG_V1_PREFIX + "time 0\\n" + note_text).encode("utf-8")',
     "cosign: timestamp unbound from signature", True),
    ("src/proofbundle/bundle.py",
     'recomputed_b64 = base64.b64encode(recomputed).decode("ascii")',
     "recomputed_b64 = stated_b64",
     "cli --verbose: fake recomputed root", True),
    # v1.3 — tlog-proof / ML-DSA / status list
    # 2026-09-05: die Zielzeile auf den heutigen Quelltext gezogen. Das deep gate ersetzte am
    # selben Tag den direkten `hmac.compare_digest(computed, log_res["root"])`-Vergleich durch
    # `merkle.verify_inclusion(...)` (ein Orakel, das zusaetzlich die merkle_path-Kappe, die
    # int_bits-Schranke und die Typboeden traegt, siehe tlogproof.py); der Operator nannte
    # weiter den alten Wortlaut und war damit STALE — er meldete eine Luecke im PRUEFER, nicht
    # im Code (`GAP [tlogproof: inclusion check disabled] pattern not found`). Ersatz
    # mitgezogen; das Verdikt bleibt dasselbe (Inklusion komplett deaktiviert) — belegt in
    # einem Wegwerfbaum als KILLED gegen die Baseline, nicht nur behauptet.
    ("src/proofbundle/tlogproof.py",
     'inclusion_ok = merkle.verify_inclusion(\n'
     '                leaf_data, parsed["index"], log_res["tree_size"], parsed["proof"], log_res["root"])',
     "inclusion_ok = True",
     "tlogproof: inclusion check disabled", True),
    ("src/proofbundle/tlogproof.py",
     'return {"ok": log_ok and witnesses_ok and inclusion_ok,',
     'return {"ok": log_ok or witnesses_ok or inclusion_ok,',
     "tlogproof: verdict conjunction -> disjunction", True),
    # ORIGIN-SCHRANKE, zwei Lockerungen. Der Gate-Meta-Test der DEEP-Runde hat beide eingepflanzt
    # und gemessen, dass KEINER von 2030 Tests sie faengt: die zwei Origin-Tests prueften nur einen
    # voellig FREMDEN Wert, und gegen einen fremden Wert verhaelt sich ein gelockerter Vergleich
    # genau wie ein exakter. Der Beinahe-Treffer war der fehlende Fall -- und im Feld der
    # gefaehrliche, denn wer einen eigenen Log betreibt, waehlt dessen Namen selbst.
    # Gefangen werden sie jetzt von OriginVergleichIstExakt in
    # tests/test_verify_proof_expected_origin.py; diese zwei Operatoren halten fest, DASS sie es
    # tun -- ein Korpus ohne Mutant ist eine Behauptung ueber sich selbst.
    # 2026-09-29: the target follows today's source (the pin is read by its characters since round 12); the verdict is unchanged.
    ("src/proofbundle/tlogproof.py",
     'log_res["origin"] == _zeichen_von(expected_origin))',
     'str(log_res["origin"]).startswith(str(_zeichen_von(expected_origin))))',
     "tlogproof: origin equality -> startswith (a prefix would pass)", True),
    # 2026-09-29: the target follows today's source (the pin is read by its characters since round 12); the verdict is unchanged.
    ("src/proofbundle/tlogproof.py",
     'log_res["origin"] == _zeichen_von(expected_origin))',
     'str(log_res["origin"]).casefold() == str(_zeichen_von(expected_origin)).casefold())',
     "tlogproof: origin comparison becomes case-insensitive", True),
    # DREI OPERATOREN, die eine Gegenlesung als fehlend GEMESSEN hat. Der Befund war nicht "der
    # Defekt kommt durch" — er kommt nicht durch —, sondern: fuenf Klassen haengen an EINER
    # Testdatei, und faellt sie je weg, meldet das Mutations-Tor still gruen statt SURVIVED. Ein
    # Operator ist die Anti-Goodhart-Ebene: er merkt, wenn das Korpus schrumpft.
    # 2026-09-29: the target follows today's source (the pin is read by its characters since round 12); the verdict is unchanged.
    ("src/proofbundle/tlogproof.py",
     'log_res["origin"] == _zeichen_von(expected_origin))',
     '__import__("unicodedata").normalize("NFC", str(log_res["origin"])) == __import__("unicodedata").normalize("NFC", str(_zeichen_von(expected_origin))))',
     "tlogproof: origin comparison normalises canonically (NFC) — a decomposed name would pass", True),
    # 2026-09-29: the target follows today's source (the pin is read by its characters since round 12); the verdict is unchanged.
    ("src/proofbundle/tlogproof.py",
     'log_ok = bool(log_res["ok"]) and (expected_origin is None\n',
     'log_ok = bool(log_res["ok"]) and (not expected_origin\n',
     "tlogproof: absent collapses into empty — an empty expectation would skip the check", True),
    ("src/proofbundle/cli.py",
     'f"log-signature: {_safe_line(str(res[\'origin\']))}{origin_note}")',
     'f"log-signature: {str(res[\'origin\'])}{origin_note}")',
     "cli: control-character neutralisation dropped on the origin line (forged verdict line)", True),
    ("src/proofbundle/checkpoint.py",
     "_MLDSA_LABEL = b\"subtree/v1\\n\\x00\"", "_MLDSA_LABEL = b\"subtree/v2\\n\\x00\"",
     "mldsa: domain separation label changed", True),
    # 2026-09-29: the target follows today's source (the expected URI is read by its characters since round 12); the verdict is unchanged.
    ("src/proofbundle/statuslist.py",
     'if (expected_uri is not None and _uri is None) or payload.get("sub") != _uri:', "if False:",
     "statuslist: sub/uri binding disabled", True),
    ("src/proofbundle/statuslist.py",
     "return (bit_array[byte_i] >> (slot * bits)) & ((1 << bits) - 1)",
     "return 0",
     "statuslist: every status reads VALID", True),
    # v1.4 — HF token / promptfoo adapter
    ("src/proofbundle/hf_evals.py",
     'if require_verified:', 'if False:',
     "hf: broken-receipt guard disabled", True),
    ("src/proofbundle/hf_evals.py",
     'return verify_bundle(bundle, sd_jwt_issuer_key_pin=sd_jwt_issuer_key_pin), bundle',
     'from .errors import VerificationResult as _VR; r=_VR(); r.add("x", True, ""); return r, bundle',
     "hf: token verify returns fake OK", True),
    ("src/proofbundle/adapters/promptfoo.py",
     'if version != 3:', 'if False:',
     "promptfoo: version gate disabled", True),
    ("src/proofbundle/adapters/promptfoo.py",
     'rate = (Decimal(successes) / Decimal(total)).quantize(Decimal(1).scaleb(-_SCALE))',
     'rate = (Decimal(successes) / Decimal(max(successes, 1))).quantize(Decimal(1).scaleb(-_SCALE))',
     "promptfoo: failures dropped from pass_rate", True),
    # v1.5 — per-sample tree / audit challenge
    ("src/proofbundle/persample.py",
     'if record.get("idx") != index:', "if False:",
     "persample: replay guard disabled", True),
    ("src/proofbundle/persample.py",
     "if not merkle.verify_inclusion(disclosure_bytes, index, n, proof, root):",
     "if False:",
     "persample: inclusion check disabled", True),
    ("src/proofbundle/persample.py",
     "if v >= limit:\n        return None", "if False:\n        return None",
     "challenge: rejection sampling removed", True),
    ("src/proofbundle/persample.py",
     '_CHALLENGE_DOMAIN = b"proofbundle/v2/audit-challenge"',
     '_CHALLENGE_DOMAIN = b"proofbundle/v3/audit-challenge"',
     "challenge: domain separation changed", True),
    ("src/proofbundle/persample.py",
     '_SALT_DOMAIN = b"proofbundle/v2/leaf-salt"',
     '_SALT_DOMAIN = b"proofbundle/v2/leaf-SALT"',
     "persample: salt domain changed", True),
    ("src/proofbundle/evalclaim.py",
     "if s_n != n:", "if False:",
     "claim: samples.n == n binding disabled", True),
    # v1.6 — external-review fixes (each must be killed by its regression test)
    ("src/proofbundle/bundle.py",
     "        elif not sd_res.get(\"sig_checked\"):", "        elif False:",
     "bundle: cnf-without-issuer-key fail-closed removed (P0)", True),
    # 2026-09-27: target moved with the claim checks into `_field_violation` (62e8bbab removed the old
    # inline `c_n` spelling, so the operator reported `pattern not found`). Verdict unchanged.
    ("src/proofbundle/evalclaim.py",
     " or not isinstance(s_n, int) or s_n != n:",
     " or not isinstance(s_n, int) or False:",
     "decode: verify-side samples.n==n binding removed", True),
    # 2026-09-29: the target follows today's source (the expected context is read by its characters since round 12); the verdict is unchanged.
    ("src/proofbundle/evalclaim.py",
     "if erwartet is None or claim.get(\"context_binding\") != erwartet:",
     "if False:",
     "decode: context_binding enforcement removed", True),
    ("src/proofbundle/statuslist.py",
     "if exp is None and ttl is None:", "if False:",
     "statuslist: unbounded-token fresh=None removed", True),
    # v1.8 — provenance / prereg / HF value-consistency
    ("src/proofbundle/prereg.py",
     "if actual == expected:", "if True:",
     "prereg: hash match check bypassed", True),
    ("src/proofbundle/hf_evals.py",
     "if cmp_ok != bool(claim[\"passed\"]):", "if False:",
     "hf: value-vs-verdict consistency check removed", True),
    # v1.9 — public beacon audit binding
    # 2026-09-29: the target follows today's source (pulse and round are read once by `_beacon_once` since lens run 8); the verdict is unchanged.
    ("src/proofbundle/beacon.py",
     "+ rnd.to_bytes(8, \"big\") + pulse).digest()",
     "+ pulse).digest()",
     "beacon: round no longer bound into the nonce", True),
    # v1.9.1 — status-list self-issued trust-anchor separation
    # 2026-09-29: the target follows today's source (both keys are read by the bytes they store since round 12); the verdict is unchanged.
    ("src/proofbundle/statuslist.py",
     "_hmac.compare_digest(_a, _b)", "_hmac.compare_digest(b\"\", _b)",
     "statuslist: self_issued compare defeated", True),
    # v2.0 preview — TEE-attestation binding
    ("src/proofbundle/experimental/enclave.py",
     "if not _match_nonce(claims.get(\"eat_nonce\"), expected_binding):", "if False:",
     "enclave: receipt-binding check disabled", True),
    # Documented-equivalent mutant (v1.2 report): oversized cosignature blobs already die at
    # verify_ed25519's hard 64-byte signature length check — must keep SURVIVING.
    ("src/proofbundle/checkpoint.py",
     "if len(payload) != blob_len:", "if len(payload) < blob_len:",
     "cosign: blob length exact -> lax (EQUIVALENT)", False),
    # v1.9.2 — F3: verify-path field-set enforcement (required-presence + unknown-rejection)
    # 2026-09-27: the one condition became two named checks in `_claim_violation` (62e8bbab), so
    # the operator was stale; both are disabled together, as the one condition was.
    ("src/proofbundle/evalclaim.py",
     ("    missing = _REQUIRED - set(claim)\n    if missing:",
      "    extra = set(claim) - _REQUIRED - _OPTIONAL\n    if extra:"),
     ("    missing = _REQUIRED - set(claim)\n    if False:",
      "    extra = set(claim) - _REQUIRED - _OPTIONAL\n    if False:"),
     "evalclaim: verify-path required/unknown-field enforcement (F3) disabled", True),
    # v1.9.2 — F4: expected_aud/nonce with no verifiable KB-JWT must fail closed (downgrade trap)
    ("src/proofbundle/bundle.py",
     "if (expected_aud is not None or expected_nonce is not None) and not kb_binding_checked:", "if False:",
     "bundle: expected_aud/nonce downgrade-trap enforcement (F4) disabled", True),
    # in-toto eval-result export — the commitment-only salt-leak guard must refuse a claim that still
    # carries a plaintext identifier / raw salt (Paket 2 test 1/14).
    ("src/proofbundle/intoto.py",
     "    if leaked:", "    if False:",
     "intoto: eval-result export salt-leak guard disabled", True),
    # SVR export — passing-only: a receipt that did NOT pass its threshold must get no SVR (Paket 3 test 11/14).
    ("src/proofbundle/intoto.py",
     'if not claim.get("passed"):', "if False:",
     "intoto: SVR passing-only guard disabled", True),
    # anchors (experimental) — the canonicalRoot↔target binding must fail closed (cross-target safety).
    ("src/proofbundle/anchors.py",
     "if canonical_root != expected_root:", "if False:",
     "anchors: canonicalRoot/target binding disabled (cross-target)", True),
    # WP-C1 — the duplicate-key reject must fire on every verify path (parser differential).
    ("src/proofbundle/_strict_json.py",
     "if key in obj:", "if False:",
     "strict-json: duplicate-key reject disabled (last-wins differential)", True),
    # WP-I1 — predicateType-confusion defense: disabling the type check must go red.
    ("src/proofbundle/intoto.py",
     "    ok = bool(sig_ok) and binding_ok and (type_ok is not False)",
     "    ok = bool(sig_ok) and binding_ok",
     "intoto: predicateType-confusion enforcement disabled", True),
    # The neighbour of L5-03 (2026-10-17) — the one Statement oracle reads the subject; dropping that check
    # lets every structure_ok verifier accept a statement that names no artifact.
    ("src/proofbundle/_statement_payload.py",
     "    if subject_error is not None:",
     "    if False:",
     "statement oracle: subject rule dropped (a statement without a subject is a well-formed statement)", True),
    # The emitter side of that rule (second reading of 2026-10-18): dropping it signs a subject_sha256 override
    # the verifier then refuses.
    ("src/proofbundle/_statement_payload.py",
     "    if problem is not None:",
     "    if False:",
     "statement emitters: a subject_sha256 override the verifier refuses is signed", True),
    ("src/proofbundle/agent_review.py",
     "        if text and text != abgeleitet:",
     "        if False:",
     "agent-review emitter: a subject override the verifier refuses is signed", True),
    # L5-03 (2026-10-17) — the in-toto Statement v1 layer (`_type`, a subject whose every entry carries a
    # digest) is part of the verdict of the three in-toto verifiers; dropping it must go red.
    ("src/proofbundle/intoto.py",
     " and (type_ok is not False) and (statement_ok is not False)",
     " and (type_ok is not False)",
     "intoto: Statement v1 layer dropped from the verdict (subjectless statement verifies)", True),
    # L1-SEM-02 (carried 2026-10-18) — with every reference field None no check ran; the vacuous True came back.
    ("src/proofbundle/automation_verdict.py",
     '"referencesResolved": (False if refs_fremd else None if not geprueft else not unresolved),',
     '"referencesResolved": (False if refs_fremd else None if not reference_keys else not unresolved),',
     "automation: referencesResolved vacuously True when no reference check ran", True),
    # chia-datalayer/v1 (first-party extension) — the offline Merkle checks must fail closed.
    ("src/proofbundle/anchors_chia.py",
     "if root != published_root:", "if False:",
     "chia-datalayer: Merkle inclusion (root) check disabled", True),
    ("src/proofbundle/anchors_chia.py",
     "if key_bytes != canonical_root:", "if False:",
     "chia-datalayer: key/canonicalRoot binding disabled", True),
    ("src/proofbundle/anchors_chia.py",
     "if clvm_atom_hash(key_bytes) != key_clvm:", "if False:",
     "chia-datalayer: key_clvm_hash binding disabled (relabel forgery)", True),
    # v3.0.0 — the four NEW breaking security defenses (release-audit F13): each disabled defense must
    # go red. Without these the mutation gate covered every check EXCEPT the ones 3.0.0 was cut to add.
    # WP-C2 — an unsigned sd_jwt_vc (no issuer_public_key_b64) must FAIL, not pass secure-by-default.
    ("src/proofbundle/bundle.py",
     '"sd-jwt-issuer-signature", False,', '"sd-jwt-issuer-signature", True,',
     "bundle: WP-C2 unsigned SD-JWT now-fails defense disabled", True),
    # WP-C1 (2nd lens) — a self-signed SD-JWT whose verifying key is NOT the disclosed issuer is a forged
    # identity; the fingerprint(issuer_pub) == disclosed issuer bind must hold.
    ("src/proofbundle/bundle.py",
     '"sd-jwt-issuer-identity", _disc_issuer == _verifying_fp,',
     '"sd-jwt-issuer-identity", True,',
     "bundle: WP-C1 SD-JWT issuer-identity bind disabled (forged identity)", True),
    # WP-C1 — cross-receipt credential substitution: the SD-JWT's always-open claims + root must match
    # THIS bundle; disabling the field comparison lets a lifted receipt bind to a foreign bundle.
    # 2026-09-29: the target follows today's source (the claim is read once into `gelesen`); the verdict is unchanged.
    # 2026-10-27 (B151): since OQ-22 a member is present on both sides and binds by its RFC 8785 bytes; the
    # target is that comparison, which `if False:` turns off, as the old line did for the `!=` it held.
    ("src/proofbundle/sdjwt_issue.py",
     "if _rfc8785_bytes(p[field]) != _rfc8785_bytes(gelesen[field]):", "if False:",
     "sdjwt_issue: WP-C1 bundle-binding field comparison disabled (cross-receipt substitution)", True),
    # WP-A1 — external time-anchor trust comes from the relying party; a self-frozen anchor with no RP
    # trust material must stay ok=False (needs_rp_trust). Re-enabling own-frozen self-trust must go red.
    # (killed by tests.test_anchors_ots / .test_anchors_rfc3161 + the forged-anchor-own-frozen conformance
    #  vector — all require the [anchors] extra, which the mutation CI job installs.)
    ("src/proofbundle/anchors_ots.py",
     '"ok": False, "warn": False, "status": "needs_rp_trust"',
     '"ok": True, "warn": False, "status": "needs_rp_trust"',
     "anchors_ots: WP-A1 needs_rp_trust self-trust re-enabled (backdating)", True),
    # Deep gate Z195 (L2-Z195-OTS-WORK-AMPLIFICATION-01) and the gate on its fix (lens B, 229B-01):
    # the cap before the library runs, and the binding read by membership instead of by a list of
    # refusals, through dict.get rather than the object's own get (gate run 3, 229-3-02). Killed by tests/test_an_ots_proof_is_capped_before_it_is_deserialized.py (TheCap and
    # TheBindingIsReadByMembership; both need the [anchors] extra, which the mutation job installs).
    ("src/proofbundle/anchors_ots.py",
     "if laenge > _MAX_OTS_PROOF_BYTES:",
     "if False:",
     "anchors_ots: proof-size cap before deserializing removed (work amplification)", True),
    ("src/proofbundle/anchors_ots.py",
     "laenge = memoryview(proof).nbytes",
     "laenge = len(proof) if isinstance(proof, (bytes, bytearray)) else 0",
     "anchors_ots: the cap measures only bytes and bytearray again (a memoryview goes uncapped)", True),
    ("src/proofbundle/anchors_ots.py",
     '    return isinstance(result, dict) and is_member(dict.get(result, "status"), _BINDING_HELD)',
     '    return isinstance(result, dict) and not is_member(dict.get(result, "status"), _BINDING_NOT_HELD)',
     "anchors_ots: binding read by a list of refusals again (an unknown status reads as bound)", True),
    # Documented-equivalent mutant since the reading at the call (the fix of the gate at d388ed3d): the public
    # `ots_binding_held` reads its argument at its call, so a dict subclass reaches this line as a plain dict, and the
    # package's own callers pass the plain dicts of `verify_opentimestamps`; the object's own `get` is then `dict.get`.
    # It survived at fda55f98 against the "Killed by" above (deep gate run 6, L6b-620v6-T9-OP56-EQUIVALENT-01) and
    # must keep SURVIVING; the reading itself is held by tests/test_a_verifier_reads_a_callers_value_once.py.
    ("src/proofbundle/anchors_ots.py",
     'is_member(dict.get(result, "status"), _BINDING_HELD)',
     'is_member(result.get("status"), _BINDING_HELD)',
     "anchors_ots: binding read through the object's own get (a dict subclass names the status)", False),
    ("src/proofbundle/anchors_rfc3161.py",
     '"ok": False, "status": "needs_rp_trust"',
     '"ok": True, "status": "needs_rp_trust"',
     "anchors_rfc3161: WP-A1 needs_rp_trust self-trust re-enabled (backdating)", True),
    # 3.2.0 anchor-longevity (ADR 0006) — the new fail-closed defenses. Killed by the unittest property
    # tests in tests/test_anchor_longevity_property.py (which run under unittest discover).
    # B2 — a dual-hash leg that never actually compares the digest lets forged bytes verify.
    # 2026-09-10: die Zielzeile auf den heutigen Quelltext gezogen. Deep gate Lauf 9
    # (L1-600-HEXCASE-01) nahm das `.lower()` von der ERWARTETEN Seite weg, damit ein signiertes
    # Artefakt genau eine gueltige Drahtform hat; der Operator nannte weiter den alten Wortlaut
    # und war damit STALE (`GAP [...] pattern not found`, CI-Lauf 34383833738, Job mutation (6)).
    # Ersatz mitgezogen, Verdikt unveraendert: der Vergleich faellt ganz weg, jeder Digest gilt.
    # 2026-09-29: the target follows today's source (`type()` instead of `isinstance` since round 12); the verdict is unchanged.
    ("src/proofbundle/hashalg.py",
     "        match = type(expected) is str and actual == expected",
     "        match = True",
     "hashalg: B2 dual-hash digest comparison disabled (forged bytes verify)", True),
    # B2 — a deprecated hash must never resolve by default (algorithm-confusion / RFC 7696).
    ("src/proofbundle/hashalg.py",
     '    if spec.status == "deprecated" and not allow_deprecated:',
     "    if False:",
     "hashalg: B2 deprecated-algorithm reject disabled", True),
    # B3 — the renewal covering check binds each ATS to its prior objects + data; disabling it lets a
    # tampered data object or a broken sequence verify silently.
    ("src/proofbundle/renewal.py",
     "            if a.covered_digest != expect:",
     "            if False:",
     "renewal: B3 ArchiveTimeStamp covering check disabled (tamper/break survives)", True),
    # B3↔B5 — the ATS time-authority signature is the real anchor; forcing it True lets a forged/absent
    # signature pass as an authenticated anchor.
    ("src/proofbundle/renewal.py",
     "        return pub is not None and verify_mldsa(pub, _dec(\"mldsa65\"), content)",
     "        return True",
     "renewal: B3<->B5 ATS ML-DSA signature check disabled (forged anchor)", True),
    # 3.2.1 hardening (final-audit findings) — each new fail-closed guard must be killed by its test.
    # F1 — require_pq reverted to a LABEL check accepts a PQ label with an unverified anchor (No-Fake).
    # 2026-08-30: beide Zeilen auf den heutigen Quelltext gezogen. 38a672a normalisierte
    # `newest.sig_alg` in ein `_sig_label`; der Operator nannte weiter den alten Wortlaut und war
    # damit STALE — er meldete eine Luecke, die im PRUEFER lag und nicht im Code. Ersatz mitgezogen,
    # sonst mutierte er nebenbei die Normalisierung zurueck und aenderte zwei Dinge statt einem.
    ("src/proofbundle/renewal.py",
     'pq_verified = anchored and anchor_mode == "authority signature" and "mldsa" in _sig_label',
     'pq_verified = "mldsa" in _sig_label',
     "renewal: F1 require_pq reverted to label-only (unverified PQ label passes)", True),
    # F2 — dropping the future-time guard lets a future-dated newest ATS read as perpetually fresh.
    ("src/proofbundle/renewal.py",
     "    if _ints and newest.time > now:",
     "    if False and _ints and newest.time > now:",
     "renewal: F2 future-dated ATS guard disabled (never overdue)", True),
    # R1 — forcing the hash-strength check green ignores require_current_hash on a deprecated newest hash.
    ("src/proofbundle/renewal.py",
     "        hash_ok = newest_current if require_current_hash else True",
     "        hash_ok = True",
     "renewal: R1 require_current_hash floor disabled (deprecated/unknown newest passes)", True),
    # R2 — dropping the version>1 chain requirement re-opens the version-2-genesis rotation bypass.
    ("src/proofbundle/trust_pack.py",
     "    if _is_int(ver) and ver >= 2 and pv is None:",
     "    if False and _is_int(ver) and ver >= 2 and pv is None:",
     "trust_pack: R2 version>1 prevVersionDigest requirement disabled (v2-genesis bypass)", True),
    # F7 — not collecting nested digests from a committed disclosure's value breaks recursive disclosures
    # AND (the security direction) would let nothing further be rooted; the recursive test kills it.
    ("src/proofbundle/sdjwt.py",
     "                _collect_committed_digests(parsed[-1], newly)",
     "                pass",
     "sdjwt: F7 recursive-disclosure collection disabled (valid recursive vectors fail)", True),
    # Finding 20 / issue #27 (2026-07-15) — ES256 issuer-signature interop. Each new fail-closed /
    # alg-aware guard must be killed by its test, mirroring the v3.0.0 four-defenses convention above.
    # Removing the ES256 dispatch entry must fail the real (now cryptographically verified) vendored
    # ES256 vectors — tests/test_sdjwtvc_external_vectors.py's
    # TestSdjwtVcIssuerSignatureExternalVectors.test_all_examples_issuer_signature_verifies.
    # 2026-09-26: the target line follows today's source. The deep gate on Z195 (L1-Z195-01..03)
    # routed the SD-JWT issuer key through `verify_ed25519_pinned` (SPEC 4b); the operator still
    # named `verify_ed25519` and would have been STALE. Found before the push, by checking all 100
    # target literals against the branch, not in the CI job. The verdict is unchanged: the ES256
    # entry is removed.
    ("src/proofbundle/sdjwt.py",
     '_ISSUER_SIG_VERIFIERS = {"EdDSA": verify_ed25519_pinned, "ES256": verify_ecdsa_p256}',
     '_ISSUER_SIG_VERIFIERS = {"EdDSA": verify_ed25519_pinned}',
     "sdjwt: Finding 20 ES256 issuer-signature dispatch removed (real ES256 vectors stop verifying)", True),
    # signature.verify_ecdsa_p256 fail-open: dropping the real cryptographic verify call while still
    # returning True would let ANY wrong key/tampered message/tampered signature "verify" — killed by
    # tests/test_signature.py's TestVerifyEcdsaP256 (wrong key / tampered message / tampered signature).
    # 2026-09-29: the target follows today's source (each input is read once as plain bytes since round 12); the verdict is unchanged.
    ("src/proofbundle/signature.py",
     "        pub.verify(der_sig, message, ec.ECDSA(hashes.SHA256()))\n        return True",
     "        return True",
     "signature: ES256 verify_ecdsa_p256 crypto check bypassed (fail-open)", True),
    # SPIEGELBILD FUER Ed25519, und es fehlte — obwohl das der HAUPTPFAD ist. Ein Gate-Meta-Test hat
    # die Asymmetrie gemessen: derselbe Fail-open in `verify_ed25519` liess 70 Tests quer durch
    # dsse/checkpoint/decision/conformance rot werden, waehrend die Anti-Goodhart-Ebene fuer genau
    # diesen Pfad keinen Operator hatte. Die Testebene war also stark und der Waechter DARUEBER
    # blind: schruempfte das Korpus je, meldete das Tor still gruen statt SURVIVED.
    # 2026-09-29: the target follows today's source (each input is read once as plain bytes since round 12); the verdict is unchanged.
    # 2026-12-17: `verify_ed25519` applies the profile of SPEC 4a (small-order class); the library call now ends the
    # `try` and the order-L rule is the return, so the target follows that source: the library check is dropped
    # (`pass`), the profile still runs; the verdict of the operator is unchanged (the crypto check is bypassed).
    # 2026-12-18: the decision moved into `_ed25519_profile_verdict` and the library call into its closure
    # `equation_holds` inside `verify_ed25519` (one indentation level deeper); the target follows, the verdict is the same.
    ("src/proofbundle/signature.py",
     "            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)\n        except (InvalidSignature, ValueError, TypeError):\n            return False   # TypeError belt-and-suspenders: any residual raw crypto-lib type crash",
     "            pass\n        except (InvalidSignature, ValueError, TypeError):\n            return False   # TypeError belt-and-suspenders: any residual raw crypto-lib type crash",
     "signature: EdDSA verify_ed25519 crypto check bypassed (fail-open)", True),
    # THE PROFILE OF SPEC 4a (the small-order class, 2026-12-17): without the one key-and-R check (S below L, a canonical
    # key that is not of small order, a canonical R), S >= L and the non-canonical encodings rest on the library again, and
    # a small-order key is refused only by the order-L rule behind it. Killed by
    # tests/test_ed25519_small_order_profile.py (the permissive-library case: S >= L, non-canonical R, small-order keys).
    ("src/proofbundle/signature.py",
     "    if _ed25519_profile_refusal(public_key, signature) is not None:\n        return False   # no signature arithmetic for a signature the profile refuses\n",
     "",
     "signature: the key-and-R profile dropped from verify_ed25519 (S >= L and non-canonical R rest on the library)", True),
    # THE ORDER-L RULE OF THE KEY (draft -14, Section 3.2 step 3): without it a mixed-order key verifies the signature
    # its holder makes by grinding the nonce, in every carrier and in a witness quorum. Killed by
    # tests/test_ed25519_small_order_profile.py (the mixed-order cases) and the quorum test of
    # tests/test_trust_anchor_keys_refused_on_every_surface.py.
    ("src/proofbundle/signature.py",
     "    return _ed25519_key_has_order_l(public_key)\n",
     "    return True\n",
     "signature: the order-L rule of the key dropped from verify_ed25519 (mixed-order keys verify again)", True),
    # THE TRUST-ANCHOR RULE ITSELF (deep gate Z195, SPEC 4b). Without it in `verify_ed25519_pinned`,
    # a signature made with no private key verifies again under a key of small order, on every
    # 2026-12-18: the wrapper asks the CHEAP part of the rule only (malformed, non-canonical, low-order), so a signature that
    # does not verify does not pay the order-L multiplication; the target follows that source, still an equivalent mutant.
    # surface at once: R = identity, S = 0 for every message under the identity point, and about one
    # message in the key's order under the other points. Killed by
    # tests/test_trust_anchor_keys_refused_on_every_surface.py (TheRule and each surface class);
    # without this operator the gate would not see those tests shrink.
    # 2026-09-29: the target follows today's source (the key is read once and a key that is no bytes is refused first; only the rule is dropped); the verdict is unchanged.
    # 2026-12-17: NOW AN EQUIVALENT MUTANT, and listed as one (must keep SURVIVING). `verify_ed25519` applies the same
    # weak-key refusals itself (the profile of SPEC 4a, `_ed25519_profile_refusal`, before any signature arithmetic), so the
    # wrapper's call is defence in depth: with it dropped, low-order and non-canonical keys still verify nothing, in every
    # surface (measured: the seven test files that killed it before stay green). The rule it names is held by the operator
    # "the key-and-R profile dropped from verify_ed25519" below, which is killed.
    ("src/proofbundle/signature.py",
     "    if public_key is None or len(public_key) != 32 or _ed25519_y_class(public_key) is not None:\n        return False\n",
     "    if public_key is None:\n        return False\n",
     "signature: trust-anchor rule dropped from verify_ed25519_pinned (EQUIVALENT: verify_ed25519 refuses the same keys)", False),
    # THE PIN-TIME RULE FOR A MIXED-ORDER KEY (owner choice 2026-12-18, SPEC 4b): `ed25519_trust_anchor_weakness` names
    # a key that decodes and is not of order L, so every place that PINS a key (policy, trust pack, vkey, producers)
    # refuses it with the reason of the table. Without the branch a mixed-order pin loads again and verifies nothing one
    # step later. Killed by tests/test_ed25519_small_order_profile.py (the pin-time tests) and by
    # tests/test_trust_anchor_keys_refused_on_every_surface.py (DistinctPointsAreNotDistinctParties).
    # 2026-12-19: the target follows today's source, where the branch also names a key that is no point.
    ("src/proofbundle/signature.py",
     '        return "non-point" if _ed25519_decode_point(public_key) is None else "mixed-order"\n',
     '        return "non-point" if _ed25519_decode_point(public_key) is None else None\n',
     "signature: the mixed-order answer dropped from ed25519_trust_anchor_weakness (a mixed-order pin loads again)", True),
    # THE PIN-TIME RULE FOR A KEY THAT IS NO POINT (review of the 7.0.1 candidate, round 1, finding 1): 32 bytes that
    # decode to no point were pinned, loaded and then verified nothing. Killed by
    # tests/test_ed25519_small_order_profile.py (the non-point pin tests).
    ("src/proofbundle/signature.py",
     '        return "non-point" if _ed25519_decode_point(public_key) is None else "mixed-order"\n',
     '        return None if _ed25519_decode_point(public_key) is None else "mixed-order"\n',
     "signature: the non-point answer dropped from ed25519_trust_anchor_weakness (a pin that is no point loads again)", True),
    # THE CLASS BEHIND IT: a caller that judges the answer by a fixed list of classes misses the class added later.
    # Killed by tests/test_ed25519_small_order_profile.py::test_no_module_judges_a_weakness_by_a_fixed_list_of_classes
    # and by the bundle test that reads the refusal text of an in-band mixed-order key.
    ("src/proofbundle/bundle.py",
     '    if schwaeche not in (None, "malformed"):',
     '    if schwaeche in ("low-order", "non-canonical"):',
     "bundle: the in-band key refusal judged by a fixed list of classes (a mixed-order key reads as an invalid signature)", True),
    ("src/proofbundle/adapters/agt_receipt.py",
     '    return grund if grund not in (None, "malformed") else None',
     '    return grund if grund in ("low-order", "non-canonical") else None',
     "agt adapter: a trusted key judged by a fixed list of classes (a mixed-order key passes the pin rule)", True),
    ("src/proofbundle/policy.py",
     '    if weakness == "mixed-order":\n        raise PolicyError(',
     '    if False:\n        raise PolicyError(',
     "policy: a pinned mixed-order key named as a low-order point (the loader says what it did not measure)", True),
    ("src/proofbundle/policy.py",
     '    if weakness == "non-point":\n        raise PolicyError(',
     '    if False:\n        raise PolicyError(',
     "policy: a pinned key that is no point named as a low-order point (the loader says what it did not measure)", True),
    # THE REASON FROM THE ONE TABLE (run 2, iteration 3, R2I3B-01): every surface reads
    # `TRUST_ANCHOR_REFUSAL`, so every surface case would have carried a wrong text along. Killed by
    # TheRule.test_the_table_says_what_the_measurement_shows (the text against the measurement, no
    # binary needed) and by test_the_rust_mirror_carries_the_same_texts_without_the_binary.
    ("src/proofbundle/signature.py",
     '    "low-order": "a signature made with no private key verifies under a point of small order",',
     '    "low-order": "a key of small order is refused",',
     "signature: the low-order refusal reason no longer says what was measured (TRUST_ANCHOR_REFUSAL)", True),
    # bundle.py sd-jwt-issuer-identity fingerprint reverted to hardcoded "ed25519:" regardless of the
    # alg that actually verified — a false REJECT for a genuinely valid ES256-signed sd_jwt_vc that
    # discloses an "es256:"-prefixed issuer; killed by tests/test_bundle.py's
    # test_es256_sd_jwt_issuer_identity_uses_alg_aware_prefix.
    ("src/proofbundle/bundle.py",
     '_verified_alg = sd_res.get("alg")\n                _fp_prefix = {"EdDSA": "ed25519:", "ES256": "es256:"}.get(_verified_alg, "ed25519:") \\\n'
     '                    if isinstance(_verified_alg, str) else "ed25519:"',
     '_fp_prefix = "ed25519:"',
     "bundle: Finding 20 alg-aware sd-jwt-issuer-identity fingerprint reverted to hardcoded ed25519", True),
    # Crypto-review 2026-07-15 remediation — each new fail-closed guard must be killed by its own test.
    # C1: removing the DSSE signatures cap re-opens the O(n) verify-loop DoS (a million-entry signatures
    # list) — killed by tests/test_budget.py's TestDsseSignaturesCapDoS.
    ("src/proofbundle/dsse.py",
     '    DEFAULT_BUDGET.check("signatures", len(sigs))',
     "    pass",
     "dsse: C1 signatures-list DoS cap removed (oversized signatures list no longer refused)", True),
    # C2: forcing the require_external_token-absent branch off re-opens the fail-open where a MITM strips a
    # detached external_token from an authority-signed ATS — killed by test_renewal_external_token_glue.py's
    # test_require_external_token_fails_closed_when_absent.
    ("src/proofbundle/renewal.py",
     "    elif require_external_token:",
     "    elif False:",
     "renewal: C2 require_external_token absent-token fail-closed disabled (silent no-op require)", True),
    # C3: disabling the executor==receiver distinctness check lets an executor self-corroborate its own
    # outcome up to INDEPENDENTLY_ATTESTED — killed by test_outcome_receiver_corroboration.py's
    # test_receiver_ref_that_is_the_executor_is_not_independent.
    # 2026-09-29: the target follows today's source (`type()` instead of `isinstance`); the verdict is unchanged.
    ("src/proofbundle/assurance.py",
     "    if type(executor_key_id) is not str or type(receiver_key_id) is not str or receiver_key_id == executor_key_id:",
     "    if False:",
     "assurance: C3 receiver-independence distinctness check disabled (self-corroboration / omitted-keyId / non-str-keyId reaches INDEPENDENTLY_ATTESTED)", True),
    # L1-SEM-03 (2026-10-17): the outcomeRef level is read from the digest inside the ref; handing the classifier
    # the {uri, digest} wrapper again must go red — killed by tests/test_assurance.py's
    # test_the_outcome_ref_level_reads_the_digest_inside_the_ref.
    ("src/proofbundle/decision.py",
     '            _ao_ref.get("digest") if isinstance(_ao_ref, dict) else None,\n',
     "            _ao_ref,\n",
     "decision: outcomeRef level judged on the {uri, digest} wrapper (every executed outcome reads CLAIMED)", True),
    # Refuter round 2 — dsse payload pre-decode DoS cap: removing it lets an oversized base64 payload be
    # fully decoded before any cap — killed by tests/test_budget.py's
    # test_verify_envelope_rejects_oversized_base64_payload_before_decode.
    ("src/proofbundle/dsse.py",
     "    if len(p) > DEFAULT_BUDGET.input_bytes:",
     "    if False:",
     "dsse: pre-decode base64 payload DoS cap removed (oversized payload decoded unbounded)", True),
    # Crypto-review 2026-07-15 refuter residuals — each new fail-closed guard killed by its own test.
    # C1.1: removing the raw-size cap re-opens the pre-parse DoS (a 50 MB envelope parses fully before the
    # signatures loop cap runs) — killed by tests/test_budget.py's test_rejects_oversized_raw_input_before_parse.
    # 2026-09-10: die Zielzeile auf den heutigen Quelltext gezogen. Deep gate Lauf 8
    # (L3-600-BYTESUNIT-01) ersetzte das einzelne `if len(text) > b.input_bytes:` durch eine
    # Kaskade, die BYTES statt Codepoints misst; die alte Zeile heisst dort jetzt `elif` und die
    # Abweisung sitzt eine Ebene tiefer. Der Operator nannte weiter den alten Wortlaut und war
    # damit STALE — er meldete eine Luecke im PRUEFER, nicht im Code (`GAP [...] pattern not
    # found`, CI-Lauf 34383833738, Job mutation (4), 2026-09-09T21:44:29Z).
    #
    # ER ZIELT JETZT AUF DIE ABWEISUNG, NICHT AUF DIE ABKUERZUNG. Der naheliegende Nachzug waere
    # `elif len(text) > b.input_bytes:` -> `elif False:` gewesen; das ist ein AEQUIVALENTER Mutant
    # und haette die Luecke nur umbenannt: faellt dieser Zweig weg, traegt der else-Zweig
    # (`len(text.encode(...))`) dieselbe Byte-Zahl bei und `if _n_bytes > b.input_bytes` weist
    # unveraendert ab. Die Eigenschaft, die das Label beschreibt ("pre-parse cap removed"), haengt
    # an der Abweisung — dort greift der Operator, und dort toetet ihn
    # tests/test_budget.py::test_rejects_oversized_raw_input_before_parse.
    ("src/proofbundle/_strict_json.py",
     "    if _n_bytes > b.input_bytes:",
     "    if False:",
     "_strict_json: C1.1 raw input_bytes pre-parse cap removed (oversized envelope parsed unbounded)", True),
    # json_nodes: disabling the node walk lets a wide-but-small-bytes structure (many nodes under the byte
    # cap) through — killed by test_rejects_excessive_node_count / test_json_nodes_default_is_wired_not_dead.
    ("src/proofbundle/_strict_json.py",
     "    while stack:",
     "    while False:",
     "_strict_json: json_nodes parsed-structure node-count cap disabled (high-density DoS)", True),
    # C1.2: dropping the non-list signatures fail-closed lets a non-list (JSON true / a huge dict) skip the
    # cap and raise an uncaught TypeError instead — killed by test_trust_pack.py's
    # test_non_list_signatures_rejected_cleanly.
    ("src/proofbundle/trust_pack.py",
     "    if not isinstance(_sigs, list) or not _sigs:",
     "    if False:",
     "trust_pack: C1.2 non-list signatures fail-closed removed (cap bypass / uncaught TypeError)", True),
    # relation/v0.1 3.4.0 — the five new load-bearing guards (WP-A signer, WP-A2 target/subject).
    # (i) key comparison degraded to length-only (any 32-byte key would match — the keyId-alias class):
    #     killed by test_relation_signer_target_340.TestSignerDecisionPath.test_pinned_non_member_unauthorized.
    ("src/proofbundle/relation.py",
     "    return len(ra) == 32 and ra == rb",
     "    return len(ra) == 32",
     "relation_signer: key byte-equality degraded to length-only (keyId-alias class)", True),
    # (ii) pinned-set membership ignored (successor always authorized): killed by the same test +
    #      the Hypothesis membership property.
    ("src/proofbundle/relation.py",
     "            if not _signer_bound or not any(_keys_equal(successor_key_b64, k) for k in keys):",
     "            if False:",
     "relation_signer: pinned-set membership ignored (never unauthorized)", True),
    # (iii) same-key verified_under binding removed (cross-issuer sneaks past same-key): killed by
    #       test_same_key_cross_issuer_rejected / verified-under-not-claim vector.
    ("src/proofbundle/relation.py",
     "if not _signer_bound or vu is None or not _keys_equal(successor_key_b64, vu):",
     "if False:",
     "relation_signer: same-key verified_under binding removed", True),
    # (iv) require_relation_target equality check disabled (the DECOY parent slips through): killed by
    #      test_decoy_parent_fails_closed / decoy-parent conformance vectors.
    # 2026-09-29: the target follows today's source (`type()` instead of `isinstance` since round 12); the verdict is unchanged.
    ("src/proofbundle/relation.py",
     "        if not (type(_td) is str and _td in set(allowed)):",
     "        if False:",
     "require_relation_target: parent equality check disabled (decoy parent passes)", True),
    # (v) targetSubjectDigest gegenpruefung inverted (O2 no longer catches a lying subject): killed by
    #     TestTargetSubjectDigestO2.test_wrong_subject_digest_fails_lineage (and the correct-subject one).
    ("src/proofbundle/relation.py",
     "if declared != actual:",
     "if declared == actual:",
     "targetSubjectDigest: O2 gegenpruefung inverted (lying subject not caught)", True),
    # relation-statement/v0.1 3.5.0 — three new load-bearing guards on the standalone profile.
    # (vi) exactly-one-edge structure gate removed (a multi-edge / zero-edge statement no longer fails):
    #      killed by test_relation_statement.TestValidation.test_exactly_one_edge_required.
    ("src/proofbundle/relation_statement.py",
     "        if isinstance(rels, list) and len(rels) != 1:",
     "        if False and isinstance(rels, list) and len(rels) != 1:",
     "relation-statement: exactly-one-edge structure gate removed", True),
    # (vii) reject_retracted self-assertion gate disabled (a verified retracts statement no longer
    #       blocks continued automated use): killed by TestPolicyGates.test_reject_retracted_blocks.
    # 2026-08-30: beide Zeilen auf den heutigen Quelltext gezogen. fd84e1d ("27 Mitgliedstests
    # hashten Angreiferdaten — die Klasse, nicht die 27 Zeilen") routete den Mitgliedstest durch
    # is_member; der Operator nannte weiter `rel0 in ...` und war damit STALE. Ersatz mitgezogen,
    # sonst mutierte er nebenbei die Haertung zurueck und aenderte zwei Dinge statt einem.
    ("src/proofbundle/relation_statement.py",
     "        if resolved and relations.get(\"reject_retracted\") and is_member(rel0, _SELF_ASSERTED_RETRACTORS):",
     "        if False and relations.get(\"reject_retracted\") and is_member(rel0, _SELF_ASSERTED_RETRACTORS):",
     "relation-statement: reject_retracted gate disabled (retracts no longer blocks)", True),
    # (viii) lattice violation — cryptoValid dropped from the aggregate `ok` (a forged statement with a
    #        valid structure would read ok): killed by TestEmitVerify.test_forged_signature_fails_and_no_trust_fields.
    ("src/proofbundle/relation_statement.py",
     "        r[\"crypto_ok\"] and r[\"structure_ok\"] and r[\"predicate_type_ok\"]",
     "        r[\"structure_ok\"] and r[\"predicate_type_ok\"]",
     "relation-statement: cryptoValid dropped from aggregate ok (lattice violation)", True),
    # 3.6.3 never-raise residual (adversarial re-audit r7) — three new fail-closed guards on
    # direct-low-level-API sinks. Each disabled guard re-opens a raw type-confusion crash caught by
    # tests/test_never_raise_surface_family_property.py::test_round5_nested_config_subfield_regression
    # (R7-1/R7-2/R7-3 pins). Generator-hardening: a future rewrite that drops one goes red HERE.
    # R7-1 — verify_relationship_edges subject_hex non-str coercion (unhashable {subject_hex} seed).
    # 2026-09-29: the target follows today's source (a `str` subclass is read by its characters since round 12); the verdict is unchanged.
    ("src/proofbundle/relation.py",
     "    subject_hex = _zeichen_von(subject_hex)",
     "    subject_hex = subject_hex",
     "relation: R7-1 subject_hex non-str coercion disabled (unhashable cycle-seed crash)", True),
    # R7-2 — evaluate_relations_policy non-dict edges-element filter (three sinks: relation/signer/target).
    ("src/proofbundle/relation.py",
     "    edges = [e for e in edges if isinstance(e, dict)]",
     "    edges = list(edges)",
     "relation: R7-2 non-dict edges-element filter disabled (e.get crash on all three sinks)", True),
    # R7-3 — _authenticate_trusted_checkpoint non-dict entry guard (entry.get before its own try/except).
    # 2026-09-29: drawn onto the live guard. Since pull request 313, evaluate_policy applies the loader's
    # rule before it evaluates (policy.py, `_abgelehnt_vom_loader`), so a non-dict entry is refused in
    # `_validate_checkpoint_entry` and never reaches the guard in `_authenticate_trusted_checkpoint`; the
    # operator on that guard survived the whole suite. The label stays, since the shard weights are keyed
    # by it. Measured on d97de8e5: this mutant goes red on the test files that reach policy.py (a non-dict
    # entry reaches the key check and raises TypeError), and the old guard does not catch it.
    ("src/proofbundle/policy.py",
     "    entry = _require_dict(entry, where)\n    _reject_unknown(entry, _CHECKPOINT_KEYS, where)",
     "    _reject_unknown(entry, _CHECKPOINT_KEYS, where)",
     "policy: R7-3 non-dict trusted_checkpoint entry guard disabled (entry.get crash)", True),
    # R7-2b (adversarial re-audit siblings, iter 1 -> 2) — three more evaluate_relations_policy sinks.
    ("src/proofbundle/relation.py",
     "    lineage_result = lineage_result if isinstance(lineage_result, dict) else {}",
     "    lineage_result = lineage_result",
     "relation: R7-2b non-dict lineage_result coercion disabled (reject_superseded .get crash)", True),
    # 2026-09-29: the target follows today's source (`type()` instead of `isinstance` since round 12); the verdict is unchanged.
    ("src/proofbundle/relation.py",
     "        rule = signer.get(_rel) if type(_rel) is str else None",
     "        rule = signer.get(_rel)",
     "relation: R7-2b unhashable relation signer-lookup guard disabled (dict-key TypeError)", True),
    # 2026-09-29: the target follows today's source (`type()` instead of `isinstance` since round 12); the verdict is unchanged.
    ("src/proofbundle/relation.py",
     "        pinned = target_pin.get(_rel) if type(_rel) is str else None",
     "        pinned = target_pin.get(_rel)",
     "relation: R7-2b unhashable relation target-lookup guard disabled (dict-key TypeError)", True),

    # ------------------------------------------------------------------------------------------
    # DIE ZWOELF OPERATOREN DER STUFE 6 FUER 6.0.0 (Nachtrag 3, Teil D2, 2026-09-06).
    #
    # WARUM SIE HIER FEHLTEN, und das ist der eigentliche Befund: die 88 Operatoren darueber liegen
    # samtlich auf `src/proofbundle/*`. Auf `scripts/audit_candidate_matrix.py` — der Matrix, die
    # ueber die FREIGABE entscheidet und die vier der sieben D2-Auflagen adressieren — lag KEINER.
    # Ebenso keiner auf `budget.py`, `MANIFEST.in` und `sign_readiness_artifact.py`. Ein Mutationslauf
    # ueber 88 Operatoren sah damit vollstaendig aus und liess die gesamte Release-Entscheidungsflaeche
    # ungeprueft. Gemessen 2026-09-06 mit einem Inventar-Abgleich der sieben Pflichtflaechen gegen die
    # Liste: 0 von 7 hatten einen Operator, alle 7 Flaechen sind im Baum vorhanden, also baubar.
    #
    # JEDES ZIEL-LITERAL IST VOR DER AUFNAHME AUF EINDEUTIGKEIT GEPRUEFT (genau ein Vorkommen im Baum).
    # Bei D2-4 war das nicht akademisch: die naheliegende Zeile
    # `return None, f"git is not usable here ({type(exc).__name__})"` kommt ZWEIMAL vor, in
    # `_anchor_last_touched_at_head` und in `_evidenz_relation_erlaubt`. Ein Operator darauf haette
    # je nach Reihenfolge das falsche Ziel getroffen oder als stale gegolten.

    # D2-1 · der bytegenaue CLI-Eingang. Ohne `newline=""` normalisiert Python CRLF still, ohne
    # `surrogateescape` wirft ein ungueltiges Byte, statt bis zur typisierten Parserablehnung zu tragen.
    ("src/proofbundle/cli.py",
     '    return open(path, encoding="utf-8", errors="surrogateescape", newline="")',
     '    return open(path, encoding="utf-8", errors="surrogateescape")',
     "cli: newline='' am Eingang entfernt — CRLF wird still normalisiert", True),
    ("src/proofbundle/cli.py",
     '    return open(path, encoding="utf-8", errors="surrogateescape", newline="")',
     '    return open(path, encoding="utf-8", newline="")',
     "cli: surrogateescape am Eingang entfernt — ungueltige Bytes werfen statt zu tragen", True),

    # D2-2 · die drei Achsen der Erneuerungskette und der Zeitpunkt ihrer Pruefung.
    ("src/proofbundle/budget.py",
     "    data_digests: int = 2_000",
     "    data_digests: int = 2_000_000_000",
     "budget: data_digests-Schranke praktisch entfernt", True),
    ("src/proofbundle/budget.py",
     "    renewal_work: int = 40_000_000",
     "    renewal_work: int = 40_000_000_000_000",
     "budget: renewal_work-Riegel praktisch entfernt", True),
    ("src/proofbundle/renewal.py",
     "    _arbeit = len(flat) * max(1, len(data_digests)) * max(1, len(_start_algs))",
     "    _arbeit = len(flat) * max(1, len(data_digests))",
     "renewal: Faktor fuer Kettenanfangsalgorithmen aus dem Produkt entfernt", True),
    # 2026-09-29: both sites, as for the two cycle checks of relation.py. Pull request 312 put the same
    # budget check before the copy of data_digests, so the later one can no longer decide, and the
    # operator on the later site alone survived the whole suite. Disabling only the earlier site leaves the
    # later one deciding and survives too (measured on d97de8e5). With both disabled,
    # tests/test_budget.py::TestBudgetLimitsUntrustedCollections::test_data_digests_count_capped goes red.
    ("src/proofbundle/renewal.py",
     ('    if not _BUDGET.within("data_digests", _gespeichert):',
      '    if not DEFAULT_BUDGET.within("data_digests", len(data_digests)):'),
     ('    if False and not _BUDGET.within("data_digests", _gespeichert):',
      '    if False and not DEFAULT_BUDGET.within("data_digests", len(data_digests)):'),
     "renewal: data_digests-Pruefung VOR der Deckungsarbeit abgeschaltet", True),

    # D2-3 · die Evidenzcommit-Relation. Ohne die Pfadeinschraenkung genuegt ein beliebiger Nachfahr.
    ("scripts/audit_candidate_matrix.py",
     "    fremd = sorted(pfade - set(sra.MUTABLE_EVIDENCE_RELS))",
     "    fremd = []",
     "matrix: Evidenzrelation auf beliebige Pfade aufgeweicht", True),

    # D2-4 · DATA_BLOCKED gegen fail-open. Der dritte Zustand ist der ganze Sinn der Auflage.
    ("scripts/audit_candidate_matrix.py",
     '        return None, f"git log failed here (exit {r.returncode})"',
     '        return False, f"git log failed here (exit {r.returncode})"',
     "matrix: Anker-Historie bei Git-Fehler fail-open statt DATA_BLOCKED", True),

    # D2-5 · Distributionsidentitaet und die Freigabestaerke von C10.2.
    ("scripts/audit_candidate_matrix.py",
     "    if len(sdists) > 1 or len(wheels) > 1:",
     "    if False and (len(sdists) > 1 or len(wheels) > 1):",
     "matrix: Mehrdeutigkeit in dist/ wird nicht mehr abgewiesen", True),
    ("scripts/audit_candidate_matrix.py",
     '_INFORMATIVE_CHECKS = {"C1.2", "C1.3", "C6.3", "C9.2", "C10.2", "C10.3", "C10.4", "C10.5", "C11.3"}',
     '_INFORMATIVE_CHECKS = {"C1.2", "C1.3", "C6.3", "C9.2", "C10.3", "C10.4", "C10.5", "C11.3"}',
     "matrix: C10.2 wieder freigabeentscheidend hochgestuft", True),
    # Card OA-69770dad93 C: C6.3 is informative; moving it back among the deciding rows must turn red.
    ("scripts/audit_candidate_matrix.py",
     '_INFORMATIVE_CHECKS = {"C1.2", "C1.3", "C6.3", "C9.2", "C10.2", "C10.3", "C10.4", "C10.5", "C11.3"}',
     '_INFORMATIVE_CHECKS = {"C1.2", "C1.3", "C9.2", "C10.2", "C10.3", "C10.4", "C10.5", "C11.3"}',
     "matrix: C6.3 wieder freigabeentscheidend hochgestuft", True),

    # D2-6 · das ausgeschlossene Signierskript zurueck in den sdist.
    ("MANIFEST.in",
     "include scripts/pre_tag_receipt_lib.py",
     "include scripts/pre_tag_receipt_lib.py\ninclude scripts/pre_tag_receipt.py",
     "packaging: pre_tag_receipt.py wieder in den sdist aufgenommen", True),

    # D2-7 · Artefaktfluss gegen Koexistenz. `kette` statt `kette[i + 1:]` heisst: die Benutzung darf
    # wieder VOR dem Bau liegen — genau die Attrappe, die Review Runde 3 vorgefuehrt hat.
    ("scripts/audit_candidate_matrix.py",
     "            for art_j, ordner_j in kette[i + 1:]:",
     "            for art_j, ordner_j in kette:",
     "matrix: Reihenfolge im Artefaktfluss fallen gelassen — Koexistenz genuegt wieder", True),

    # Gate on 3562dc71 (228bcA-01/02, 228bcB-03): the predicate validators read the shapes of their schemas
    # as the schemas do. Killed by tests/test_every_validator_refuses_what_its_schema_refuses.py (the ECMA-
    # reading generator; it needs the jsonschema dev extra, which the mutation job installs).
    ("src/proofbundle/_schema_shapes.py",
     '    return (isinstance(obj, dict) and len(obj) == 1 and isinstance(obj.get("sha256"), str)',
     '    return (isinstance(obj, dict) and isinstance(obj.get("sha256"), str)',
     "schema shapes: a digest object with a second key accepted again", True),
    ("src/proofbundle/_schema_shapes.py",
     r'RFC3339_Z = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z\Z")',
     r'RFC3339_Z = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z\Z")',
     "schema shapes: RFC3339 reads Unicode digits again (Python \\d, not ECMA-262)", True),
    ("src/proofbundle/trust_pack.py",
     '                if "scheme" in kv and kv.get("scheme") != "ed25519":',
     '                if False:',
     "trust_pack: the scheme const is not read again", True),
    ("src/proofbundle/trust_pack.py",
     '                label = _KEY_ALG_LABEL.get(alg, "Ed25519") if alg in _KEY_ALGS else "Ed25519"',
     '                label = _KEY_ALG_LABEL.get(alg, "Ed25519")',
     "trust_pack: an unhashable alg reaches the label lookup again (raises before any signature)", True),
    ("src/proofbundle/outcome.py",
     '    errors.extend(nested_type_violations(predicate, _NESTED_TYPES))',
     '    pass',
     "outcome: nested value types (traceparent, audience, nonce) not read again", True),
    # 6.6.1 — a cnf the verifier cannot read still asks for proof of possession. Until 6.6.0 a cnf that was
    # not an OKP/Ed25519 cnf.jwk read as no binding (measured at 6.6.0 for EC P-256, RSA, Ed448, a 31-byte x
    # and a cnf with only a kid). Each operator takes one piece of the rule back; at the end of the list, so
    # the 118 operators before them keep their indices.
    ('src/proofbundle/kbjwt.py',
     '    if key is None and _cnf_present(issuer_payload, sd_part):',
     '    if False:',
     'kbjwt: a cnf the verifier cannot read falls back to the supplied holder key again', True),
    ('src/proofbundle/kbjwt.py',
     '    return "cnf" in issuer_payload or _cnf_disclosed(issuer_payload, sd_part)',
     '    return holder_key_from_cnf(issuer_payload) is not None',
     "kbjwt: only a readable Ed25519 cnf.jwk counts as the issuer's binding again", True),
    ('src/proofbundle/kbjwt.py',
     '        if isinstance(parsed, list) and len(parsed) == 3 and parsed[1] == "cnf":',
     '        if False:',
     'kbjwt: a presented cnf Disclosure is ignored again', True),
    ('src/proofbundle/bundle.py',
     '    return "cnf" if _cnf_present(payload, sd_part) else None',
     '    return None',
     'bundle: a cnf in the issuer payload never requires holder binding', True),
    # 6.6.1 - what cannot be read as a claims set never answers that no holder key is bound, and an issuer pin
    # is a rule of its own. One operator for each decision these two changes take; at the end of the list, so
    # the 122 operators before them keep their indices.
    ('src/proofbundle/kbjwt.py',
     '    if not issubclass(type(issuer_payload), dict):\n        return True\n',
     '    if not issubclass(type(issuer_payload), dict):\n        return False\n',
     'kbjwt: what is no JSON object says that no holder key is bound again', True),
    ('src/proofbundle/kbjwt.py',
     '    if type(sd_part) is not str:\n        return True\n',
     '    if type(sd_part) is not str:\n        return False\n',
     'kbjwt: a presentation that is no text says that no cnf Disclosure is presented again', True),
    ('src/proofbundle/kbjwt.py',
     '    if not is_member(sd_alg, _HASH_ALG):\n        return True\n',
     '    if not is_member(sd_alg, _HASH_ALG):\n        return False\n',
     'kbjwt: an _sd_alg no digest can be computed under says that no cnf Disclosure is presented again', True),
    ('src/proofbundle/bundle.py',
     '        # _strict_json.py warns of.\n        return "unreadable"\n',
     '        # _strict_json.py warns of.\n        return None\n',
     'bundle: an issuer payload whose reading stopped on an error asks for no holder binding again', True),
    ('src/proofbundle/bundle.py',
     '    if not isinstance(payload, dict):\n        return "unreadable"\n',
     '    if not isinstance(payload, dict):\n        return None\n',
     'bundle: an issuer payload that is no JSON object asks for no holder binding again', True),
    ('src/proofbundle/bundle.py',
     '            elif asked is not None:\n',
     '            elif False:\n',
     'bundle: an unreadable issuer payload adds no failing key-binding check again', True),
    ('src/proofbundle/policy.py',
     '            elif asked is None:\n                add("policy:key_binding_present", True, "no cnf holder key bound; KB not required")\n',
     '            elif True:\n                add("policy:key_binding_present", True, "no cnf holder key bound; KB not required")\n',
     'policy: the key binding rule passes without reading the payload again', True),
    ('src/proofbundle/policy.py',
     '    if sdj.get("issuer_key_pin") is not None and isinstance(sd, dict):\n',
     '    if False:\n',
     'policy: an issuer pin is no rule of its own again', True),
    ('src/proofbundle/kbjwt.py',
     '    if not isinstance(top, list):\n        return bool(disclosures)\n',
     '    if not isinstance(top, list):\n        return False\n',
     'kbjwt: a Disclosure presented over an _sd that is no list asks for no binding again', True),
    ('src/proofbundle/kbjwt.py',
     '        if not (isinstance(parsed, list) and len(parsed) == 3 and type(parsed[1]) is str):\n            return True\n',
     '        if not (isinstance(parsed, list) and len(parsed) == 3 and type(parsed[1]) is str):\n            continue\n',
     'kbjwt: a committed Disclosure whose form is no claim asks for no binding again', True),
    ('src/proofbundle/sdjwt.py',
     '    if len(placed) != len(by_digest):\n',
     '    if False:\n',
     'sdjwt: a disclosure that is committed and stands at no place passes the structure check again', True),
    ('src/proofbundle/sdjwt.py',
     '            if "..." in node and _placed_below(node["..."], by_digest):\n'
     '                return ("a disclosure is committed below a `...` key of an object, which is no place (RFC 9901 "\n'
     '                        "section 7.1, rejected)")\n'
     '            stack.extend(value for key, value in node.items() if key not in ("_sd", "..."))\n',
     '            stack.extend(value for key, value in node.items() if key != "_sd")\n',
     'sdjwt: what stands under an ellipsis key of an object counts as a place again', True),
    ('src/proofbundle/sdjwt.py',
     '            if "..." in node and _placed_below(node["..."], by_digest):\n',
     '            if False:\n',
     'sdjwt: a digest in the form of a place below an ellipsis key of an object is accepted again', True),
    ('src/proofbundle/sdjwt.py',
     '            stack.extend(value for key, value in cur.items() if key != "_sd")\n',
     '            stack.extend(cur.values())\n',
     'sdjwt: the check below an ellipsis key reads below an _sd key, where the walk of 6.6.0 did not read', True),
]


# Repositoriumsweite Pruefungen, die je Mutante NICHTS aussagen (Owner-GO 2026-09-02T12:21:21Z).
#
# WARUM ES DAS GIBT. Das Tor faehrt die Suite 88 Mal. Gemessen am 02.09. traegt EINE Datei
# 174,5 s der 223,9 s langen Tor-Suite, also 78 Prozent — und sie prueft das REPOSITORIUM
# (baut zwei sdists und vergleicht sie byteweise, sweept den Baum auf verbotene Muster), nicht
# den mutierten Quelltext. Achtundachtzig Mal dieselbe Antwort auf dieselbe Frage.
#
# WAS DER AUSSCHLUSS NICHT DARF — UND WAS DIESER KOMMENTAR BIS 2026-09-07 FALSCH BEHAUPTETE.
# Hier stand: "Er gilt AUSSCHLIESSLICH fuer die Laeufe je Mutante. Baseline und Schlusslauf fahren
# die volle Suite." GEMESSEN am eigenen Code stimmte das nicht: alle drei Aufrufstellen (Baseline,
# Mutant, Schlusslauf) uebergaben `ausschluss=True`. Der Parameter hatte nie einen zweiten Wert.
#
# DER CODE WAR DABEI RICHTIG UND DER KOMMENTAR FALSCH, nicht umgekehrt. Ein differentielles Urteil
# `red > baseline` ist nur dann eines, wenn beide Seiten DIESELBE Menge fahren; eine Baseline ueber
# eine groessere Menge als der Mutant verschoebe genau den Bezugspunkt, den der Satz zu schuetzen
# vorgab. Deshalb ist der Parameter jetzt weg statt korrigiert: eine Stellschraube, die nur einen
# Wert annehmen darf, ist keine Stellschraube, sondern eine Behauptung ueber Variabilitaet, die es
# nicht gibt — und sie hat hier vier Tage lang einen falschen Kommentar getragen.
#
# WIE ES BELEGT WIRD. Abnahme ist NICHT Zeit, sondern Verdikt: alle 88 Operatoren laufen einmal
# mit Ausschluss und werden Operator fuer Operator gegen den kanonischen Lauf vom 30.08.
# verglichen (87 KILLED, 1 erwarteter SURVIVED). Stirbt ein Operator NUR durch eine
# ausgeschlossene Datei, bleibt sie fuer ihn drin oder bekommt einen Unit-Test als Ersatz.
_AUSSCHLUSS_JE_MUTANTE: dict[str, str] = {
    "test_audit_candidate_360": (
        "Repositoriumsweite Kandidaten-Matrix: neun evaluate()-Aufrufe ueber 33 Pruefungen, die "
        "den Baum, die Registry und zwei frisch gebaute sdists befragen. 174,5 s von 223,9 s der "
        "Tor-Suite (78 Prozent), gemessen 2026-09-02. Kein Eintrag darin liest den mutierten "
        "Quelltext, deshalb sagt sie je Mutante nichts."),
    "test_c12_1_nicht_anwendbar_vor_dem_tag": (
        "The same kind of check: twelve of its fourteen cases run the whole candidate matrix "
        "(scripts/audit_candidate_matrix.py) in a subprocess, about 60 s each, and read its C12.1 "
        "verdict about the tree. 766 s of the 1534 s the gate's baseline took, measured 2026-09-26 in "
        "the gate's own setup (a copy of the tracked files); eleven of the fourteen were red there "
        "(the matrix cannot read the tree without git). In the git-backed work tree all fourteen "
        "pass and take 876 s under load (measured the same day), and a verdict about the whole tree "
        "says nothing about one mutated line."),
    "test_every_mutation_operator_names_one_site": (
        "A check about this list, not about a mutant: it counts each operator's text in today's source. "
        "Under a mutant the operator's text is gone from the mutated file, so it fails for every operator "
        "and would read as the killer of each (added 2026-09-29, pull request 311)."),
}

# Der Lauf je Mutante als Programm.
#
# WARUM HIER PYTEST STEHT UND NICHT MEHR `unittest discover`. GEMESSEN 2026-09-07 auf dem
# 6.0.0-Kandidaten: `unittest.TestLoader().discover("tests")` sammelt 2565 Tests aus 197 Dateien,
# `pytest --collect-only` sammelt 3728 aus 254. 57 Dateien (22 Prozent) liefern dem alten Sammler
# NICHTS, weil sie ausschliesslich pytest-Funktionen und -Klassen tragen — er sieht nur Methoden von
# `unittest.TestCase`.
#
# DIE VERTEILUNG IST DAS EIGENTLICHE PROBLEM, nicht die Zahl. Die blinde Menge ist nicht zufaellig
# gestreut: sie enthaelt VOLLSTAENDIG die Dateien, die die Release-Entscheidungsflaeche pruefen —
# test_freigabe_evidenz_provenienz_l5_g7_02, test_ausfuehrung_aus_quelltext_l5_g7_04,
# test_audit_candidate_ready_logic, test_audit_matrix_version_pin_binding, test_budget_kostenkurve,
# test_renewal* und weitere. Genau die zwoelf Operatoren, die am 2026-09-06 fuer diese Flaeche
# hinzukamen, wurden damit gegen einen Sammler gemessen, der ihre Tests nicht kennt: der Lauf
# meldete acht SURVIVED, darunter Mutanten, die ein Test GEZIELT angreift (Beispiel:
# test_freigabe_evidenz_provenienz_l5_g7_02.py::test_ein_commit_der_sonst_etwas_anfasst_ist_nicht_
# erlaubt prueft mit `assert erlaubt is False` genau die Mutation `fremd = []`).
#
# PYTEST IST EINE ECHTE OBERMENGE, nicht ein Tausch: es sammelt `unittest.TestCase`-Klassen
# ebenso (gemessen an tests/test_budget.py: 22 Tests, darunter TestInputBytesBudgetEnforced, eine
# unittest.TestCase-Klasse). Kein Test faellt weg, 1163 kommen hinzu.
#
# DER WAECHTER ERLAUBT ES AUSDRUECKLICH. tests/test_dokumentierte_laeufer_koennen_die_suite_fahren.py
# ::_startet_suite ueberspringt Laeufer, deren subprocess-Knoten "pytest" enthaelt ("ein Laeufer
# UEBER pytest traegt die Regel, der conftest-Haken laeuft mit"); er schlaegt nur bei einem Laeufer
# an, der die Suite OHNE pytest startet. Derselbe conftest-Haken behebt nebenbei eine zweite Klasse:
# Modul-Skips, die unter `unittest discover` zu ERRORS werden, sind unter pytest Skips.
def _ausschluss_args(work: Path) -> list[str]:
    """Die Ausschlussmenge als pytest-Argumente — mit GEPRUEFTEM Ziel, nicht mit geglaubtem.

    WARUM HIER EINE PRUEFUNG STEHT. Die Gegenlesung dieses Diffs hat gemessen, dass
    `pytest --ignore=tests/gibt_es_nicht.py` NICHT abbricht: kein Fehler, rc=0, und alle Tests
    laufen trotzdem. Ein Eintrag mit falschem Namen — Tippfehler, Umbenennung, ein Modul in einem
    Unterordner — schloesse also STILL nichts aus, waehrend der Kommentar oben eine Garantie
    behauptet ("--ignore ist exakt dieselbe Semantik"). Die Richtung waere hier zwar harmlos (es
    liefe MEHR statt weniger), aber das Tor mieße dann eine andere Menge als die dokumentierte,
    und genau diese Sorte stiller Mengendifferenz ist der Grund fuer diesen ganzen Diff.

    Eine unbelegte Zusage im Kommentar ist keine Zusage.

    WO DIE PRUEFUNG STEHT — UND WO SIE ZUERST FALSCH STAND. Der erste Versuch liess diese Funktion
    bei fehlendem Ziel den ganzen Lauf abbrechen. GEMESSEN: damit fielen sofort zwei Faelle in
    `tests/test_mutation_isolation.py`, die `main()` gegen ein winziges Fixture-Repo fahren — das
    hat eine eigene Suite und kennt die Datei natuerlich nicht. Der Riegel war richtig gemeint und
    am falschen Ort: `_AUSSCHLUSS_JE_MUTANTE` ist eine Aussage ueber DIESES Repo, nicht ueber jeden
    Baum, den der Laeufer je faehrt. Zur Laufzeit ist ein fehlendes Ziel schlicht nichts, was man
    ausschliessen koennte — kein Fehler.

    Die Zusage ("jeder Eintrag trifft wirklich eine Datei") ist deshalb eine ZUSICHERUNG geworden:
    `tests/test_mutationstor_sammler_sieht_die_freigabeflaeche.py::
    test_jeder_ausschlusseintrag_zeigt_auf_eine_existierende_datei`. Sie prueft gegen das Repo, wo
    die Frage hingehoert, und faellt deterministisch in CI — statt einen fremden Baum anzuhalten.
    """
    args = []
    for name in sorted(_AUSSCHLUSS_JE_MUTANTE):
        if not (work / "tests" / f"{name}.py").is_file():
            if name not in _AUSSCHLUSS_OHNE_ZIEL_GEMELDET:
                _AUSSCHLUSS_OHNE_ZIEL_GEMELDET.add(name)
                print(f"  ! Ausschlusseintrag {name!r} hat in diesem Baum kein Ziel — er wirkt "
                      f"hier NICHT (in einem fremden Baum normal, in diesem Repo ein Fehler; "
                      f"die Zusicherung dazu steht in tests/)")
            continue
        args.append(f"--ignore=tests/{name}.py")
    return args


#: Einmal je Prozess melden statt hundertmal — eine Notiz, die bei jedem Operator wiederkommt,
#: liest niemand mehr.
_AUSSCHLUSS_OHNE_ZIEL_GEMELDET: set[str] = set()


#: THE ADDRESS-SPACE CEILING OF THE CHILD (owner answer of 2026-09-27, patch A). An operator that
#: raises a resource bound also raises every test load built from that bound: under
#: `budget: data_digests-Schranke praktisch entfernt` the cost curve in
#: tests/test_budget_kostenkurve.py builds its load for two billion digests. Without a ceiling the
#: child took the hosted runner down with it: shard 26 of run 36285011022 ended twice with exit 143,
#: "The runner has received a shutdown signal", while that operator ran. The operator got no verdict,
#: and the shard wrote no verdict line at all. Under the ceiling the same load ends as a MemoryError
#: inside the child, a red test the verdict reads like any other. 6 GiB is measured, not guessed:
#: the unmutated suite of main 1e95b19 passed under it. The standard hosted runner of a public
#: repository has 16 GB by GitHub's documentation, not measured here.
CHILD_ADDRESS_SPACE_CAP = 6 * 1024 ** 3


def _cap_the_address_space_of_the_child() -> None:
    """Runs in the child between fork and exec: RLIMIT_AS at most `CHILD_ADDRESS_SPACE_CAP`.

    It lowers and never raises: a limit the caller already set below the ceiling stays as it is.
    """
    import resource  # noqa: PLC0415 - POSIX only, and only the child needs it
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    limit = min(x for x in (CHILD_ADDRESS_SPACE_CAP, soft, hard) if x != resource.RLIM_INFINITY)
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))


#: THE LIMIT OF ONE RUN OF THE SUITE FOLLOWS THE BASELINE OF ITS SELECTION (owner card OA-667bf9346e,
#: 2026-10-19). Z230 set one fixed limit of 3600 s for every run, when the whole suite took 2168 s in
#: CI. A selection that reaches almost every module grows with the suite. Measured on the head of pull
#: request 385 (877bc38f, run 39167414888, shard 17): the baseline over 500 test files took 3435 s,
#: three mutants were KILLED after 3348 to 3378 s, and `hashalg: B2 deprecated-algorithm reject
#: disabled` stopped at 3600.0 s in both attempts, NOT MEASURABLE. On main 2379659e the same mutant was
#: KILLED after 3267 s. A fixed limit turned the growth of the suite into gaps that say nothing about
#: a mutant.
#: The limit keeps its first reason (a mutant that removes a resource bound may hang the child), so it
#: is not dropped: a mutant run may take 1.5 times as long as the baseline over the same selection
#: took, and never less than 3600 s. The baseline has no measurement before it and runs under 10800 s.
#: A run past its limit stays NOT MEASURABLE, a gap, as before. The step limit of the CI job (345 min)
#: still bounds a whole shard, and a shard it cuts is red.
#: THE BASELINE LIMIT WAS 5400 S UNTIL 6.6.0 (owner card OA-26aee97e98, 2026-11-06). On the 6.5.0
#: candidate 65bd4b7a the second full mutation run stopped with all 8 baselines past 5400 s, NOT
#: MEASURABLE, because the suite had grown by about 60 % since 6.4.0. Run 5 of 6.5.0 set 10800 s at run
#: time. Six of its eight shards ended with a verdict; shards 5 and 6 ran again as six groups, and the
#: twelve logs together ended with 117 operators and no gap. The same limit now stands here, so a
#: candidate needs no overlay to set it.
GRENZE_JE_LAUF = 3600
GRENZE_BASISLINIE = 10800
FAKTOR_JE_MUTANT = 1.5


def _grenze_je_mutant(basisdauer: float) -> int:
    """The limit in seconds of one mutant run over a selection whose baseline took `basisdauer`."""
    return max(GRENZE_JE_LAUF, math.ceil(FAKTOR_JE_MUTANT * basisdauer))


def _red_count(work: Path, *, auswahl: tuple[str, ...] | None = None,
               aus: list | None = None, gruen: list | None = None,
               grenze: int = GRENZE_JE_LAUF) -> int | None:
    # Stale-bytecode defense (real incident during per-sample development): a same-size
    # mutation + coarse-mtime filesystem leaves a VALID-looking .pyc for the OLD code; -B only
    # stops WRITING caches — existing ones are still read; and cache dirs may be undeletable on
    # restricted mounts. The robust invalidation is touching every source mtime, forcing
    # recompilation regardless of what caches survive.
    import os  # noqa: PLC0415
    import shutil  # noqa: PLC0415
    for cache in work.rglob("__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)
    for src_file in work.glob("src/**/*.py"):
        os.utime(src_file)
    # DER AUSDRUCK STEHT IM AUFRUF, NICHT DAVOR — und das ist kein Stilfrage.
    # `tests/test_dokumentierte_laeufer_koennen_die_suite_fahren.py::_startet_suite` erkennt einen
    # Suite-Laeufer daran, dass die Zeichenketten "unittest" und "discover" INNERHALB des
    # subprocess-Knotens stehen. Eine Zwischenvariable macht diese Datei fuer den Waechter
    # unsichtbar, obwohl sie die Suite unveraendert startet — beim ersten Versuch am 02.09.2026
    # genau so gemessen: der Waechter meldete den Laeufer als VERSCHWUNDEN.
    # `auswahl` names the test files of one selection, or test ids (None: the whole suite). `aus`,
    # when given, receives the red tests of the run by identifier (see `_rote_kennungen`), or None
    # when the report cannot name them; `gruen` receives the tests that passed (see
    # `_bestandene_kennungen`), or None. The count stays the return value, as every caller before
    # expected. `grenze` is the limit of the run in seconds (see `GRENZE_JE_LAUF`).
    try:
        with tempfile.TemporaryDirectory(prefix="proofbundle-mutation-bilanz-") as _b:
            bericht = Path(_b) / "bilanz.xml"
            proc = _lauf_der_suite(work, bericht, auswahl, grenze)
            rot = _rote_aus_lauf(bericht, proc.stdout + "\n" + proc.stderr, proc.returncode)
            if aus is not None:
                aus.append(_rote_kennungen(bericht) if rot is not None else None)
            if gruen is not None:
                gruen.append(_bestandene_kennungen(bericht, proc.stdout) if rot is not None else None)
            return rot
    except (subprocess.SubprocessError, OSError) as fehler:
        # NICHT NUR DER TIMEOUT. Die erste Fassung fing ausschliesslich `TimeoutExpired`; jede
        # andere Stoerung (fehlender Interpreter im schmalen PATH, Ressourcenfehler beim fork)
        # riss den GESAMTEN Shard-Lauf mit rohem Traceback ab, statt diesen einen Operator als
        # NICHT MESSBAR zu fuehren und weiterzugehen. Das war zwar kein falsches Gruen, aber es
        # widersprach dem Muster, das dieser Diff sonst durchhaelt. Gefunden von der Gegenlesung.
        # `SubprocessError` covers `TimeoutExpired` and a child that could not set its address-space
        # ceiling (the exception subprocess raises when `preexec_fn` fails): not measurable either.
        print(f"  ! Lauf nicht zu Ende gekommen ({type(fehler).__name__}): NICHT MESSBAR")
        return None


def _lauf_der_suite(work: Path, bericht: Path | None = None,
                    auswahl: tuple[str, ...] | None = None,
                    grenze: int = GRENZE_JE_LAUF) -> subprocess.CompletedProcess:
    # DIE ARGUMENTLISTE STEHT INLINE UND NICHT IN EINER HILFSFUNKTION — und das ist keine Stilfrage.
    # `tests/test_dokumentierte_laeufer_koennen_die_suite_fahren.py::_startet_suite` klassifiziert
    # einen Suite-Laeufer an den Zeichenketten INNERHALB des subprocess-Knotens: steht dort
    # "pytest", gilt er als Laeufer, der die Repo-Kontext-Regel traegt. Eine Liste, die erst eine
    # Hilfsfunktion baut, macht diese Datei fuer den Waechter zu einem Knoten OHNE Laeufer — sie
    # faellt dann nicht auf, weder richtig noch falsch. Am 02.09.2026 wurde derselbe Effekt mit
    # einer Zwischenvariablen schon einmal gemessen: der Waechter meldete den Laeufer VERSCHWUNDEN.
    return subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider",
         # `-p no:randomly` IST NICHT KOSMETIK. Dieses Repo aktiviert pytest-randomly; zwei
         # aufeinander folgende Laeufe liefern verschiedene Reihenfolgen (gemessen 2026-09-07).
         # Das Tor vergleicht `red` zwischen Basislinie und Mutant — bei zufaelliger Reihenfolge
         # vergleicht es zwei verschieden gefahrene Suiten, und eine ordnungsabhaengige Roete
         # kippt das Urteil, ohne dass am Code etwas anders waere. Gegenlesung K6, nicht Autor.
         "-p", "no:randomly",
         # `-rfEX` adds the XPASS lines to the short summary (Z230 round 2): pytest writes a test that
         # passed against its xfail mark into the JUnit report exactly like a passing test, and a
         # test that was xpassed in a baseline must not count as passed there.
         "-rfEX",
         # `--continue-on-collection-errors` IST DER FIX GEGEN EIN FALSCHES GRUEN, nicht Bequem-
         # lichkeit. OHNE das Flag bricht pytest die GESAMTE Sitzung ab, sobald irgendwo ein
         # Sammelfehler auftritt ("Interrupted: 1 error during collection"), und schreibt dann
         # `1 error` — eine kleine, plausible, zaehlbare Zahl fuer einen Lauf, in dem von 3728
         # Tests KEINER lief. Die gemessene Basislinie dieses Baums ist 0; bei `killed = red >
         # baseline` haette `1 > 0` diese Mutante als GETOETET verbucht. Ein Mutant, der den
         # Import EINER Testdatei bricht, haette sich damit selbst als gefangen gemeldet.
         # Mit dem Flag laeuft die Suite zu Ende und der Sammelfehler zaehlt als das, was er ist.
         # `--junitxml` IST DER EIGENTLICHE FIX GEGEN DAS KILL-SIGNAL AUS FREIEM TEXT (deep gate
         # Lauf 5, Linse 5, REJECT mit ausgefuehrtem Gate-Meta-Test). Die Rote-Zahl entschied
         # ueber KILLED/SURVIVED und kam aus `re.search(r"(\d+) failed", blob)` — dem ERSTEN
         # Treffer im gesamten stdout+stderr. pytest kippt bei einem Fehlschlag den Testkoerper
         # samt Docstring in die FAILURES-Sektion VOR die Bilanz, und dieses Korpus traegt
         # summary-foermige Zahlen in Docstrings. Gemessen mit dem ECHTEN Skript: ein gepflanzter
         # Defekt hob die WAHRE Roete von 1 auf 2, der Parser meldete beide Male 0, Urteil
         # SURVIVED. Die Zahl kommt jetzt aus einer MASCHINENSCHNITTSTELLE statt aus Prosa;
         # der Textpfad bleibt als Rueckfall und ist eigens gehaertet (siehe `_rote_aus_text`).
         *([f"--junitxml={bericht}"] if bericht is not None else []),
         # A selection names its test files; without one the whole `tests` directory runs.
         "--continue-on-collection-errors", *(auswahl if auswahl else ("tests",)),
         *_ausschluss_args(work)],
        # `errors="replace"`: `text=True` dekodiert sonst strikt, und ein Kindprozess, der ein
        # einzelnes Nicht-UTF8-Byte ausgibt, wuerde den Lauf mit UnicodeDecodeError abreissen.
        cwd=work, capture_output=True, text=True, errors="replace",
        # TIMEOUT, und er hat einen Grund: `budget: data_digests-Schranke praktisch entfernt`
        # entfernt die Ressourcendecke, unter der dieser Lauf steht. Am 2026-09-07 beendete der
        # Kernel den Prozess nach 393 s; ohne Decke haette er haengen koennen. Ein Tor, dessen
        # Unterprozess haengt, meldet gar nichts — es haelt den ganzen Lauf an. Der Ausfall wird
        # zu einem fehlenden Bilanztext und damit zu NICHT MESSBAR, nicht zu einem stillen Halt.
        # Gefunden von der un-Gegenlesung dieses Diffs (K5), nicht vom Autor.
        # 3600 s SINCE Z230 (owner word C, 2026-09-26): the whole suite took 2168 s on main in CI
        # (PR 279, run 36253567619), seven baselines stopped at the former 1800 s, and a selection
        # that reaches almost every module is almost the whole suite. 3600 s stays the limit of a
        # call that names none; a baseline and a mutant run name theirs (see `GRENZE_JE_LAUF`).
        timeout=grenze,
        # The ceiling of the child's address space (see `CHILD_ADDRESS_SPACE_CAP`): a load past it
        # is a red test in the child, not a dead runner.
        preexec_fn=_cap_the_address_space_of_the_child,
        # PYTHONHASHSEED IS PINNED (Z230 round 2): the verdict compares test ids between the
        # baseline and the mutant run, and a parametrised id or an order built from a set changes
        # with the hash seed from one process to the next.
        env={"PYTHONPATH": "src", "PATH": "/usr/bin:/bin:/usr/local/bin",
             "HOME": str(Path.home()), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"})


def _rote_aus_bericht(bericht: Path) -> int | None:
    """Die rote Zahl aus dem JUnit-Bericht — `failures` + `errors` der Testsuite.

    KEIN TEXT, KEINE SUCHE, KEINE REIHENFOLGE. Der Bericht ist eine Schnittstelle mit Feldern;
    ein Docstring in einem Traceback kann darin nichts bewegen. `None` heisst hier ausschliesslich
    "diese Quelle traegt nichts" (Datei fehlt, unparsbar, kein testsuite-Element, null Tests) —
    der Aufrufer faellt dann sichtbar auf den Textpfad zurueck, statt still eine 0 zu erfinden.
    """
    import xml.etree.ElementTree as ET  # noqa: PLC0415
    if not bericht.is_file():
        return None
    try:
        wurzel = ET.parse(bericht).getroot()
    except Exception as exc:                                   # noqa: BLE001
        print(f"  ! JUnit-Bericht unlesbar ({type(exc).__name__}) — Rueckfall auf den Textpfad")
        return None
    # pytest schreibt <testsuites><testsuite .../></testsuites>; aeltere Fassungen auch nur
    # <testsuite>. Beide Formen werden gelesen, damit die Quelle nicht an einer Version haengt.
    # NUR DIREKTE KINDER, NICHT `iter()` (Gegenlesung 2026-09-07). `iter("testsuite")` steigt
    # rekursiv ab. Ein Plugin, das verschachtelte `<testsuite>`-Knoten schreibt, wuerde die inneren
    # Zahlen ZUSAETZLICH zu den aeusseren zaehlen, und die rote Zahl entscheidet hier ueber
    # KILLED/SURVIVED. Gemessen mit dem Laeufer dieses Tors (pytest + subtests): heute genau EIN
    # Knoten, `iter()` und direkte Kinder liefern dasselbe — der Fund ist also latent und nicht
    # wirkend. Er wird trotzdem geschlossen, weil die Absicherung nichts kostet und die Annahme
    # "es gibt nur eine Ebene" sonst unausgesprochen bliebe.
    knoten = [wurzel] if wurzel.tag == "testsuite" else [k for k in wurzel if k.tag == "testsuite"]
    if not knoten:
        print("  ! JUnit-Bericht ohne testsuite-Element — Rueckfall auf den Textpfad")
        return None
    try:
        tests = sum(int(k.get("tests", 0)) for k in knoten)
        rot = sum(int(k.get("failures", 0)) + int(k.get("errors", 0)) for k in knoten)
    except (TypeError, ValueError) as exc:
        print(f"  ! JUnit-Zahlen unbrauchbar ({exc}) — Rueckfall auf den Textpfad")
        return None
    if tests == 0:
        # NULL TESTS IST KEINE NULL ROTE. Ein Lauf, der nichts gefahren hat, ist nicht gruen —
        # er ist nicht gelaufen. Dieselbe Unterscheidung wie im Textpfad, an der zweiten Quelle.
        return None
    return rot


def _fehlerklasse(knoten) -> str:
    """The class of one failure or error record in a JUnit report: `<phase>:<exception>`.

    pytest writes no `type` attribute (measured 2026-09-26 with a probe tree: failure and error
    records carry only `message` and the traceback text). The phase comes from the message
    (`failed on setup|teardown with "..."`, `collection failure`).

    THE CLASS COMES FROM THE MESSAGE FIRST (Z230 round 2). pytest writes the message of the last
    exception of the chain there: `ExcType: text` for a raised exception, `assert ...` for an
    assertion that failed. The first form searched the whole traceback for `E   assert` before it
    read the message, so a RuntimeError whose message carried "assert digest == expected" read as
    AssertionError and matched an allowlist entry written for another failure. Only a message that
    names no class (`collection failure`) falls back to the traceback, and there the LAST
    `E   <Name>:` line counts: the last exception of the chain. Captured output is not part of the
    traceback text pytest writes (measured with pytest 9.1.1); a section header cuts it off in case
    a version does write it.
    """
    nachricht = (knoten.get("message") or "").strip()
    text = re.split(r"(?m)^-+ Captured .* -+$", knoten.text or "", maxsplit=1)[0]
    phase = "call"
    if knoten.tag == "error":
        m = re.match(r'failed on (setup|teardown) with "(.*)"$', nachricht, re.S)
        if m:
            phase, nachricht = m.group(1), m.group(2).strip()
        else:
            phase = "collection" if nachricht == "collection failure" else "error"

    # An exception name is a dotted identifier whose LAST part starts upper case: `PermissionError`,
    # `subprocess.TimeoutExpired`, `pre_tag_receipt_lib.BaumNichtLesbar` (the first form required the
    # first letter upper case and read the last one as `unknown`, and an allowlist entry `unknown`
    # would have accepted any exception pytest could not name).
    def ausnahme(name: str) -> bool:
        return name.rsplit(".", 1)[-1][:1].isupper()
    m = re.match(r"([A-Za-z_][\w.]*)(?::|$)", nachricht.split("\n", 1)[0])
    if m and ausnahme(m.group(1)):
        return f"{phase}:{m.group(1)}"
    if re.match(r"assert\b", nachricht):
        return f"{phase}:AssertionError"
    zeilen = [z for z in re.findall(r"(?m)^E\s+([A-Za-z_][\w.]*)(?::|$)", text) if ausnahme(z)]
    return f"{phase}:{zeilen[-1] if zeilen else 'unknown'}"


def _rote_kennungen(bericht: Path) -> dict[str, str] | None:
    """The red tests of a run, identifier -> class, from the JUnit report; None when the report
    cannot name them (missing, unparsable, no testsuite, zero tests), as `_rote_aus_bericht` does.

    WHY IDENTIFIERS AND NOT THE COUNT (owner decision C, Z231, 2026-09-26): a test that is already
    red in the baseline never counts as the killer of a mutant. `red > baseline` counts records,
    and pytest writes a failure AND an error for one test that also fails its teardown (measured
    with a probe tree): a baseline-red test that adds a teardown error under the mutant raised the
    count by one with no new red test, and the mutant read as KILLED although no test found it.
    One test that is red several ways appears here once, with its classes joined by `+`.
    """
    import xml.etree.ElementTree as ET  # noqa: PLC0415
    if _rote_aus_bericht(bericht) is None:
        return None
    try:
        wurzel = ET.parse(bericht).getroot()
    except Exception:                                          # noqa: BLE001
        return None
    knoten = [wurzel] if wurzel.tag == "testsuite" else [k for k in wurzel if k.tag == "testsuite"]
    rot: dict[str, set[str]] = {}
    for suite in knoten:
        for fall in suite.iter("testcase"):
            klasse, name = fall.get("classname") or "", fall.get("name") or ""
            kennung = f"{klasse}::{name}" if klasse else name
            for kind in fall:
                if kind.tag in ("failure", "error"):
                    rot.setdefault(kennung, set()).add(_fehlerklasse(kind))
    return {k: "+".join(sorted(v)) for k, v in rot.items()}


def _kennung_des_knotens(knoten: str) -> str:
    """The identifier of a test in the JUnit report (`classname::name`), from its pytest node id,
    mangled the way `_pytest.junitxml.mangle_test_address` does it."""
    pfad, klammer, parameter = knoten.partition("[")
    namen = pfad.split("::")
    namen[0] = re.sub(r"\.py$", "", namen[0].replace("/", "."))
    namen[-1] += klammer + parameter
    klasse = ".".join(namen[:-1])
    return f"{klasse}::{namen[-1]}" if klasse else namen[-1]


def _knoten_der_kennung(work: Path, kennung: str) -> str | None:
    """The pytest node id of a JUnit identifier in this tree, or None when no file of the tree
    carries it. A module-level record (a collection error, no `::`) is the module's file."""
    klasse, trenner, name = kennung.rpartition("::")
    teile = (klasse if trenner else name).split(".")
    for i in range(len(teile), 0, -1):
        datei = "/".join(teile[:i]) + ".py"
        if (work / datei).is_file():
            return "::".join([datei, *teile[i:], *([name] if trenner else [])])
    return None


def _bestandene_kennungen(bericht: Path, text: str = "") -> set[str] | None:
    """The tests that PASSED in a run: a testcase in the JUnit report with no failure, error or
    skipped record under any of its entries, minus the tests the short summary lists as XPASS
    (pytest writes those into the report like a passing test, measured with pytest 9.1.1). None when
    the report cannot name them, as `_rote_kennungen`.

    WHY PASSED AND NOT "NOT RED" (Z230 round 2). A test skipped in the baseline that runs and fails
    under a mutant is not red in the baseline, so the rule "red under the mutant and not red in the
    baseline" counted it as a killer: an operator documented as equivalent that only switches an
    optional path on read as KILLED by a test the baseline never ran. Only a test that ran and
    passed in the baseline says the mutant changed something."""
    import xml.etree.ElementTree as ET  # noqa: PLC0415
    if _rote_aus_bericht(bericht) is None:
        return None
    try:
        wurzel = ET.parse(bericht).getroot()
    except Exception:                                          # noqa: BLE001
        return None
    knoten = [wurzel] if wurzel.tag == "testsuite" else [k for k in wurzel if k.tag == "testsuite"]
    gesehen: set[str] = set()
    nicht_bestanden: set[str] = set()
    for suite in knoten:
        for fall in suite.iter("testcase"):
            klasse, name = fall.get("classname") or "", fall.get("name") or ""
            kennung = f"{klasse}::{name}" if klasse else name
            gesehen.add(kennung)
            if any(kind.tag in ("failure", "error", "skipped") for kind in fall):
                nicht_bestanden.add(kennung)
    xpass = {_kennung_des_knotens(m.group(1).strip())
             for m in re.finditer(r"(?m)^XPASS (\S+?)(?: - .*)?$", text)}
    return gesehen - nicht_bestanden - xpass


def _bilanzzeile(text: str) -> str | None:
    """Die LETZTE Bilanzzeile des Laufs — nicht der erste summary-foermige Treffer im Blob.

    HIER SASS DER FUND VON LINSE 5. `re.search` liest von vorn, und vor der Bilanz steht bei
    jedem Fehlschlag die FAILURES-Sektion mit dem Testkoerper — Docstrings eingeschlossen. Eine
    Zahl, die in einem Docstring steht, entschied damit ueber ein Freigabe-Urteil.

    Eine Bilanzzeile erkennt man an ZWEI Dingen zugleich: einer Zaehlung (`N failed`, `N passed`,
    …) UND der Laufzeitangabe (`in 12.34s`), die pytest nur an die Bilanz haengt. Der Rahmen aus
    `=` ist optional — unter `-q` fehlt er. Gelesen wird von HINTEN, weil die letzte Bilanz die
    des abgeschlossenen Laufs ist.
    """
    zaehlung = re.compile(
        r"\b\d+\s+(?:failed|errors?|passed|skipped|xfailed|xpassed|deselected|warnings?)\b")
    laufzeit = re.compile(r"\bin\s+\d+(?:\.\d+)?s\b")
    for zeile in reversed(text.splitlines()):
        z = zeile.strip().strip("=").strip()
        if not z or not laufzeit.search(z):
            continue
        if zaehlung.search(z) or "no tests ran" in z:
            return z
    return None


#: Die BANNERFORM eines pytest-Abbruchs: Ausrufezeichen, Text, wieder Ausrufezeichen. Die erste
#: Fassung verlangte je FUENF — und genau das war wieder die Klasse dieses Tages: die Fuellbreite
#: ist keine Eigenschaft des Abbruchs, sondern eine Funktion der Titel-LAENGE.
#: `TerminalWriter.sep` rechnet `N = max((breite - len(titel) - 2) // 2, 1)`; bei 80 Spalten faellt
#: N unter fuenf, sobald der Titel laenger als 68 Zeichen ist, und `session.shouldstop` traegt einen
#: BELIEBIGEN Text. AUSGEFUEHRT GEMESSEN 07.09.2026 mit echtem pytest im Laufpfad dieses Tors: ein
#: Abbruch mit langem Grund schrieb `! Interrupted: abgebrochen, weil der Mutant ... !` mit EINEM
#: Ausrufezeichen je Seite, das Muster griff nicht, die Bilanzzeile `1 failed, 1 passed` wurde
#: gelesen — und bei Basislinie 0 haette `1 > 0` die Mutante als GETOETET verbucht, obwohl der Lauf
#: abbrach. Die Grenze zu einem Traceback, der Ausrufezeichen ausgibt, traegt jetzt der
#: Rueckgabewert, nicht die Fuelllaenge.
_ABBRUCH_BANNER = re.compile(r"^!+ .* !+$", re.M)

#: Die Rueckgabewerte von pytest, die "der Lauf ist nicht zu Ende gekommen" heissen — eine
#: MASCHINENSCHNITTSTELLE statt einer Zeichenkette (dieselbe Lehre wie `--junitxml` gegen den
#: Textparser und wie der Tab-Anker in `pre_tag_receipt_lib`). 2 = Interrupted (Abbruch),
#: 3 = interner Fehler, 4 = Aufruffehler. 1 (Tests rot) und 0 (gruen) sind gemessene Laeufe;
#: 5 (nichts gesammelt) faengt der Bilanzpfad, weil dort eine Zahl stehen kann.
_RC_NICHT_MESSBAR = frozenset({2, 3, 4})


#: The head of a section in which pytest reproduces a test's OWN output.
#:
#: ONE DASH BEFORE THE END, NOT A RUN OF THEM (counter-reading of pull request 371, F9, P3). The
#: pattern was `^-+ Captured [^\n]*-+\s*$`: `[^\n]*` and `-+` both took dashes, so a line
#: `- Captured ` with a long run of dashes and one other character at its end failed in quadratic
#: time (8000 dashes 0.57 s, 16000 dashes 2.59 s, measured at 4b4e83a0). `.*-` asks the same and
#: leaves every dash to one part.
_AUFGEFANGEN_AUF = re.compile(r"^-+ Captured .*-\s*$")

#: A line that opens a new top-level section and so closes the captured block. pytest draws its
#: section separators from `=`, `_` and `-`, each with a title (`TerminalWriter.sep(fill, title)`).
#:
#: `!` IS DELIBERATELY NOT AMONG THEM, and the first version had it. With it, the captured
#: diagnostic line `! ordinary diagnostic !` closed the block ITSELF, stayed in the text and was
#: still read as a banner: the cut had no effect, and exactly the case it was built against got
#: through. Found by its own property node, not while writing it.
#:
#: A TITLE IS ASKED FOR (counter-reading of pull request 371, F3, P3). The block closed at any line
#: that began with three of `-`, `=` or `_` and had the run's width, so a test that printed 80 dashes
#: and then `! ordinary diagnostic !` put the second line back on the top level. pytest writes no
#: separator without a title after a captured block. A title does not begin with its fill
#: character, so a row like `_ _ _ _` stays the test's text as well.
_ABSCHNITT_ZU = re.compile(r"^(?:=+ [^\s=].* =+|_+ [^\s_].* _+|-+ [^\s-].* -+)\s*$")

#: A separator pytest draws WITH a title on the top level (`=== FAILURES ===`). Its width is the
#: run's full width, unless the title is longer than that.
_TRENNZEILE_MIT_TITEL = re.compile(r"^=+ \S.* =+\s*$")


def _ohne_aufgefangene_ausgabe(text: str) -> str:
    """The report text WITHOUT the sections pytest labels as the test's output.

    WHY THIS SURFACE AND NOT THE WHOLE TEXT. What a test writes to stdout is text of the TEST, not
    of the runner. pytest says so itself by framing it under `Captured stdout call`. A guard that
    looks for the form of a runner banner has no business there, and that is exactly where it
    misfired on 2026-09-13 (Codex r3999288387).

    HONEST LIMIT: the sections pytest labels are recognised. If a test prints its lines without
    capture, for example with `-s`, they stand on the top level and cannot be told apart from a
    banner. The mutation run of this gate captures.

    THE BLOCK CLOSES ONLY AT A SEPARATOR OF PYTEST'S WIDTH (Codex on pull request 371, round one,
    P2). The first version closed it at any line that began with three of `-`, `=` or `_`, so a test
    that printed `---` and then `! ordinary diagnostic !` put the second line back on the top level
    and the run counted as NOT MEASURABLE. pytest draws every separator whose title fits to the same
    full width of the run (`TerminalWriter.sep` fills the line to `fullwidth`), and the `Captured`
    line that opened the block has that width. Each of those separators carries a title, so a line
    without one stays inside, also in the run's width (counter-reading of pull request 371, F3). A
    line the test prints in the shape of a titled separator AND in the same width still closes the
    block; that is the limit of reading a text, and it is named here.

    A HEADER INSIDE A BLOCK DOES NOT SET ITS WIDTH, AND A WIDE HEADER STILL CLOSES (counter-reading
    of pull request 371, F1, P2). The width was taken from every `Captured` line, also from one the
    test printed itself: a narrow `-- Captured x --` in its output reset it, no separator of the run
    closed the block again, and a real abort banner after it was cut away with the test's output. A
    header whose title is longer than the run's width is wider than every separator after it and kept
    the block open the same way. Now a header opens a block only when none is open or when it has the
    block's width, and a block also closes at the run's full width, read from the first titled `=`
    separator on the top level (`=== FAILURES ===`).
    """
    raus, drin, breite, voll = [], False, 0, None
    for zeile in text.splitlines(keepends=True):
        roh = zeile.rstrip("\n")
        w = len(roh.rstrip())
        if drin and _ABSCHNITT_ZU.match(roh) and w in (breite, voll):
            drin = False
        if not drin and _AUFGEFANGEN_AUF.match(roh):
            drin, breite = True, w
            continue
        if not drin:
            if voll is None and _TRENNZEILE_MIT_TITEL.match(roh):
                voll = w
            raus.append(zeile)
    return "".join(raus)


def _rote_aus_lauf(bericht: Path, text: str, rc: int | None = None) -> int | None:
    """Das Urteil ueber einen Lauf: RUECKGABEWERT zuerst, dann die strukturierte Quelle, dann Text.

    `rc` ist der Rueckgabewert des pytest-Prozesses. Er ist die einzige Quelle hier, die nicht
    davon abhaengt, wie breit ein Terminal ist oder welchen Wortlaut eine Fremdbibliothek waehlt.
    `None` heisst ausschliesslich "nicht uebergeben" (alte Aufrufer, Tests) — dann bleibt es bei
    den zwei Textriegeln darunter, die dieselbe Sache schwaecher pruefen.
    """
    if rc is not None and rc in _RC_NICHT_MESSBAR:
        return None
    # DER ABBRUCH-RIEGEL KANNTE ZWEI WORTLAUTE UND NICHT DIE FORM (adversariale Gegenlesung
    # 2026-09-07, mit echtem pytest ausgefuehrt). Er prueft `^!+ Interrupted` und `^INTERNALERROR`.
    # `pytest.exit()` schreibt aber ein Banner mit ANDEREM Wortlaut:
    # `!!!!!! _pytest.outcomes.Exit: <grund> !!!!!!`. Gemessen mit drei Tests, von denen der zweite
    # `pytest.exit` ruft und der dritte gefallen waere: die Bilanz sagt `1 passed in 0.22s`, die
    # JUnit-XML sagt `tests=1 failures=0 errors=0`, BEIDE Quellen melden also einen sauberen,
    # vollstaendigen Lauf — waehrend der Test, der die Mutante haette toeten sollen, nie lief.
    # Beide Riegel-Muster trafen nicht (gemessen: False und False).
    #
    # Deshalb jetzt die FORM statt des Wortlauts. Eine Aufzaehlung von Abbruchgruenden waere beim
    # naechsten stillschweigend zu kurz — dieselbe Lehre wie beim Ersatzwert in
    # `pre_tag_receipt_lib.verify_receipt`, wo eine Blockliste durch eine Formpruefung ersetzt wurde.
    # A SENTENCE STOOD HERE THAT THE FORM DID NOT CARRY: it said five exclamation marks hold the
    # border to a test that prints the word in a traceback. Five do not occur in the pattern, which
    # asks for ONE on each side. The text told the hardening from wording to form and then described
    # a property the form does not have. The return code draws the border, see above; the pattern
    # is the fallback for when there is none.
    # DO NOT SEARCH THE TEST'S CAPTURED OUTPUT. Codex r3999288387, measured and confirmed:
    # `^!+ .* !+$` asks for ONE exclamation mark on each side, not five, and so it matches the
    # ordinary diagnostic line of a FAILED test (`! ordinary diagnostic !`). pytest copies such a
    # line from the captured stdout into its failure report. With rc=1 and a valid report the run
    # then counted as NOT MEASURABLE and the mandatory gate aborted, although pytest finished
    # normally. A measured red became an abort.
    #
    # THE FIRST REMEDY OF THE REPORT WOULD HAVE BEEN WRONG, and that is the actual finding here. It
    # reads "apply the heuristic only when there is no return code". Measured,
    # `tests/test_mutationstor_sammler_sieht_die_freigabeflaeche.py` holds a real counter-case:
    # `pytest.exit()` writes its banner AND returns rc=1, the summary says `1 failed, 1 passed`, and
    # the test that should have killed the mutant never ran. Switching the form check off whenever
    # a return code is present loses exactly this protection. A repair that trades one measured
    # case for another is none.
    #
    # The difference lies neither in the return code nor in the wording but in the PLACE: pytest
    # writes its banners on the top level of the report, and what a test prints itself stands in a
    # section that pytest EXPLICITLY labels as the test's output (`----- Captured stdout call
    # -----`). Those sections are taken out before the form check. The FORM is still what is asked,
    # only on the right surface, and there is no list of abort reasons that would silently be one
    # short next time.
    # INTERNALERROR IS READ ON THE SAME SURFACE (counter-reading of pull request 371, F2, P2). It was
    # still searched in the whole text, so a captured line of a test that began with the word made a
    # measured red run NOT MEASURABLE: the consequence of Codex r3999288387 with another pattern.
    oben = _ohne_aufgefangene_ausgabe(text)
    if _ABBRUCH_BANNER.search(oben) or re.search(r"^INTERNALERROR", oben, re.M):
        return None
    aus_bericht = _rote_aus_bericht(bericht)
    return aus_bericht if aus_bericht is not None else _rote_aus_text(text)


def _rote_aus_text(text: str) -> int | None:
    # PYTEST SCHREIBT SEINE BILANZ AUF STDOUT, unittest schrieb sie auf stderr. Beide werden
    # gelesen: ein Lauf, der vor der Bilanz abbricht (Sammelfehler, Speicher), hinterlaesst auf
    # stdout nichts Zaehlbares, und dann darf hier keine 0 herauskommen — das waere ein stiller
    # "nichts ist rot" fuer einen Lauf, der gar nicht stattfand.
    # ABGEBROCHEN IST NICHT GEMESSEN, auch wenn eine Zahl dasteht. Das ist der Fund, den die
    # Gegenlesung als staerksten Einwand gegen diesen Diff gefunden hat, und der Kommentar direkt
    # darueber behauptete das Gegenteil: er nennt "Sammelfehler" als abgedeckten Fall. Er war es
    # nicht. pytest bricht bei einem Sammelfehler die ganze Sitzung ab und schreibt `1 error` —
    # der None-Zweig unten greift aber nur bei `rot == 0`. Bei der gemessenen Basislinie 0 dieses
    # Baums haette `1 > 0` den Mutanten als GETOETET gelesen, obwohl kein einziger Test lief.
    #
    # `--continue-on-collection-errors` (siehe `_lauf_der_suite`) verhindert genau diesen Abbruch.
    # Diese Pruefung hier ist der zweite Riegel dahinter, fuer jeden ANDEREN Abbruch: `-x`, ein
    # Signal, ein interner Fehler. Sie ist an die BANNERFORM gebunden ("!!!! Interrupted: ... !!!!"
    # am Zeilenanfang), nicht an das blosse Wort — sonst faerbte ein Test, der "Interrupted" in
    # einem Traceback ausgibt, den Lauf faelschlich NICHT MESSBAR.
    # ON THE TOP LEVEL, as in `_rote_aus_lauf` (counter-reading of pull request 371, P3 under F2,
    # probe J). Without a JUnit file the verdict comes from here, and a failing test that printed
    # `! Interrupted by the test !` made its measured red NOT MEASURABLE.
    oben = _ohne_aufgefangene_ausgabe(text)
    if re.search(r"^!+ Interrupted", oben, re.M) or re.search(r"^INTERNALERROR", oben, re.M):
        return None
    # DER RUECKFALLPFAD, UND ER IST GEHAERTET STATT GEERBT (deep gate Lauf 5, Linse 5). Gesucht
    # wird in der BILANZZEILE, nicht im ganzen Blob: `re.search` auf stdout+stderr nahm den ersten
    # Treffer, und der stand bei jedem Fehlschlag in der FAILURES-Sektion — im Testkoerper, im
    # Docstring, im Traceback. Ein Fix nur an der strukturierten Quelle haette diese Stelle als
    # unbemerkten Zweitpfad stehen lassen, den jeder Bericht-Ausfall wieder scharf macht.
    zeile = _bilanzzeile(text)
    if zeile is None:
        return None
    f = re.search(r"(\d+) failed", zeile)
    e = re.search(r"(\d+) error", zeile)
    rot = (int(f.group(1)) if f else 0) + (int(e.group(1)) if e else 0)
    if rot == 0 and not re.search(r"\d+ passed", zeile):
        # KEIN "N passed" UND KEIN "N failed": die Bilanzzeile fehlt ganz. Der Lauf ist nicht
        # gruen — er ist nicht zu Ende gekommen (Sammelfehler, OOM-Kill, Timeout).
        #
        # WARUM HIER `None` STEHT UND NICHT 1. Die erste Fassung dieses Riegels gab 1 zurueck,
        # "fail-closed als ein Fehler". GEMESSEN am eigenen Code: das Urteil lautet
        # `killed = red > baseline`, und die Baseline dieses Repos ist 14. `1 > 14` ist falsch —
        # der abgestuerzte Lauf haette sich WEITERHIN als SURVIVED gelesen. Ein Riegel, dessen
        # Wert unter der Schwelle bleibt, gegen die er antritt, wirkt nicht; er beruhigt nur den,
        # der ihn geschrieben hat. Deshalb ein eigener Zustand statt einer Zahl.
        return None
    return rot


def _tracked_files(repo: Path) -> list[str]:
    """Tracked paths (current working-tree bytes are copied, so uncommitted edits ARE tested)."""
    # AS BYTES, decoded as Python decodes a file name (counter-reading of pull request 375, F11): a
    # strict text decoder raised on a name that is not UTF-8.
    proc = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], capture_output=True)
    if proc.returncode != 0:
        raise SystemExit("mutation_check: `git ls-files` failed; the isolated work tree needs "
                         "a git checkout (CI and dev clones both have one)")
    return [os.fsdecode(rel) for rel in proc.stdout.split(b"\0") if rel]


def _prepare_workdir(repo: Path, work: Path) -> None:
    """Copy every tracked file into the throwaway work tree (CI runs on exactly this file set).

    THE WORK TREE CARRIES THE REPOSITORY'S HISTORY (owner decision C, Z231, 2026-09-26). A copy of the
    files alone has no `.git`, and every test that asks git about the tree failed there: measured in
    the gate's own setup on main 727d161f, the fourteen cases of test_c12_1 stopped at
    `BaumNichtLesbar: cannot read the tree`, and the rest of the 38 baseline-red tests read commits,
    tags or anchors. A shared clone without a checkout gives the copy the same commits and tags; its
    objects are read from the repository and nothing is written there. The tracked files are then
    copied over it, so uncommitted edits are tested as before. Where the clone is not possible, the
    copy stays without history and the run says so.
    """
    work.parent.mkdir(parents=True, exist_ok=True)
    klon = subprocess.run(["git", "clone", "-q", "--shared", "--no-checkout", str(repo), str(work)],
                          capture_output=True, text=True)
    if klon.returncode == 0:
        subprocess.run(["git", "-C", str(work), "read-tree", "HEAD"], capture_output=True, text=True)
    else:
        print(f"  ! the work tree has no git history (git clone: {klon.stderr.strip()[:200]!r}); "
              f"tests that ask git about the tree run without it")
    for rel in _tracked_files(repo):
        src_p = repo / rel
        if not src_p.is_file():
            continue  # racy delete / submodule entry, the differential baseline absorbs it
        dst = work / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_p, dst)


def _worktree_status(repo: Path) -> str:
    proc = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"],
                          capture_output=True, text=True)
    return proc.stdout if proc.returncode == 0 else "<git status unavailable>"


def partition(gesamt: int, i: int, k: int) -> list[int]:
    """Die deterministische Partition der Operatorenliste — Indizes fuer Shard i von k.

    ROUND-ROBIN, nicht blockweise: die Operatoren sind nach Datei gruppiert, und ein Block wuerde
    einem Shard alle teuren Operatoren derselben Datei geben. Round-robin verteilt sie.

    Die Partition ist eine reine Funktion von (gesamt, i, k) — kein Zufall, keine Sortierung nach
    Laufzeit, keine Datei-Reihenfolge. Zwei Laeufe mit denselben Argumenten geben dieselbe Menge,
    und die Vereinigung ueber alle i ist LUECKENLOS die ganze Liste. Genau das prueft der
    Sammel-Job nach.
    """
    if not (1 <= i <= k):
        raise ValueError(f"shard {i}/{k}: i muss zwischen 1 und {k} liegen")
    return list(range(i - 1, gesamt, k))


#: Wo die Gewichte liegen. Fehlt die Datei oder ist sie unbrauchbar, faellt die Partition auf
#: Round-Robin zurueck — laut, nicht still.
GEWICHTE_DATEI = ROOT / "scripts" / "mutation_shard_weights.json"


def lade_gewichte(pfad: Path | None = None) -> tuple[dict[str, float], str]:
    """Die Gewichte je Operator lesen. Zweiter Rueckgabewert ist der GRUND, kein Statuscode.

    Drei Zustaende, nie zwei: Gewichte vorhanden · Datei fehlt · Datei unbrauchbar. Die letzten
    beiden fuehren zum selben Verhalten (Round-Robin), sind aber verschiedene Befunde — eine
    fehlende Datei ist ein Zustand, eine kaputte ist ein Defekt.
    """
    q = pfad or GEWICHTE_DATEI
    if not q.exists():
        return {}, f"keine Gewichtsdatei unter {q.name} — Round-Robin"
    try:
        d = json.loads(q.read_text(encoding="utf-8"))
        g = {str(k): float(v) for k, v in (d.get("sekunden") or {}).items()}
    except Exception as exc:                                   # noqa: BLE001
        return {}, f"Gewichtsdatei unbrauchbar ({type(exc).__name__}) — Round-Robin"
    if not g:
        return {}, "Gewichtsdatei enthaelt keine Sekunden — Round-Robin"
    return g, f"{len(g)} Gewichte aus {q.name} (Quelle {d.get('lauf_id', '?')}, {d.get('datum', '?')})"


def partition_gewichtet(labels: list[str], i: int, k: int,
                        gewichte: dict[str, float]) -> list[int]:
    """Longest-Processing-Time: der teuerste Operator zuerst, auf den bisher leichtesten Shard.

    WARUM NICHT ROUND-ROBIN. Die Wanduhr der Matrix haengt am LAENGSTEN Shard, nicht am Mittel.
    Gemessen am 02.09.2026 lagen die zehn Shards zwischen 931 s und 1232 s bei einem Mittel von
    1116 s — die Spanne von 301 s ist genau der Verlust, den eine gleichmaessigere Verteilung
    zurueckholt. Mehr Shards helfen dagegen wenig, solange ein einzelner teurer Operator einen
    Shard traegt.

    LPT ist deterministisch: absteigend nach Gewicht, bei Gleichstand nach Namen (nicht nach
    Eingabereihenfolge — die haengt an der Datei-Sortierung und aendert sich beim naechsten
    Operator). Bei gleichem Shard-Gewicht gewinnt der niedrigere Index.

    Fehlt ein Operator in den Gewichten, bekommt er das MEDIAN-Gewicht. Nicht 0 (er waere gratis
    und wuerde den letzten Shard ueberladen) und nicht das Maximum (er wuerde einen Shard fuer
    sich allein blockieren).
    """
    if not (1 <= i <= k):
        raise ValueError(f"shard {i}/{k}: i muss zwischen 1 und {k} liegen")
    bekannt = sorted(gewichte.get(lab) for lab in labels if lab in gewichte)
    median = bekannt[len(bekannt) // 2] if bekannt else 1.0
    paare = sorted(((gewichte.get(lab, median), lab, n) for n, lab in enumerate(labels)),
                   key=lambda x: (-x[0], x[1]))
    lasten = [0.0] * k
    koerbe: list[list[int]] = [[] for _ in range(k)]
    for gew, _label, idx in paare:
        ziel = min(range(k), key=lambda s: (lasten[s], s))
        lasten[ziel] += gew
        koerbe[ziel].append(idx)
    return sorted(koerbe[i - 1])


def _indizes_des_laufs(shard: tuple[int, int] | None,
                       _gewichte: dict[str, float] | None = None) -> list[int]:
    """Die Operatorenmenge dieses Laufs — EINE Quelle fuer den Lauf UND fuer seine Schlusszeile.

    WARUM DAS EINE FUNKTION IST. Die Schlusszeile nannte ihre Zahl aus `partition(...)`, also
    IMMER round-robin, waehrend der Lauf seit der gewichteten Partition `partition_gewichtet(...)`
    faehrt. Zwei Berechnungen derselben Groesse, und nur eine davon war die gemessene. Heute faellt
    es nicht auf: 100 Operatoren auf 10 Shards gehen in beiden Verfahren glatt auf, gemessen
    2026-09-07 ueber alle zehn Shards (10/10 in beiden). Sobald die Zahl der Operatoren nicht mehr
    durch die Shardzahl teilbar ist ODER die Gewichte ungleich verteilen, meldet die Schlusszeile
    eine Menge, die dieser Shard nie gefahren hat — und die Summenpruefung des Sammel-Jobs geht
    trotzdem auf, weil sie dieselbe falsche Zahl addiert. Der Kommentar an der Schlusszeile warnt
    woertlich vor genau diesem Fall ("ein Shard, der 88 operators meldet, obwohl er elf gefahren
    hat"); die Rechnung darunter konnte ihn nicht einhalten.

    Gefunden beim Volllesen fuer den Fix an `_rote_aus_text` — dieselbe Klasse, eine Stufe weiter:
    eine Groesse wird NEU BERECHNET statt GEMESSEN, und die zweite Rechnung driftet von der ersten.
    """
    if shard is None:
        return list(range(len(MUTATIONS)))
    i, k = shard
    # DIE GEWICHTE WERDEN UEBERGEBEN, WENN DER AUFRUFER SIE SCHON HAT (Gegenlesung 2026-09-07).
    # Sonst laedt diese Funktion die Datei ein zweites Mal — einmal fuer den Lauf, einmal fuer die
    # Schlusszeile. Aendert sie sich dazwischen, meldet die Schlusszeile eine andere Menge als der
    # Lauf gefahren hat, und die Summenpruefung addiert auf beiden Seiten dieselbe falsche Zahl.
    # Genau die Klasse, gegen die diese Funktion angetreten ist: zwei Berechnungen derselben Groesse.
    gewichte = _gewichte if _gewichte is not None else lade_gewichte()[0]
    # Gewichtet, wenn Gewichte da sind; sonst der bewaehrte Round-Robin.
    return (partition_gewichtet([m[3] for m in MUTATIONS], i, k, gewichte) if gewichte
            else partition(len(MUTATIONS), i, k))


# ── THE SELECTION PER MUTANT (owner decision C, Z230, 2026-09-26) ─────────────────────────────────
#
# WHY. Measured in run 36253567619 (a manual dispatch of CI on the branch of PR 279 at 57184964, not
# main): a baseline of 1226-1661 s over the whole suite (seven
# shards stopped at the 1800 s limit before it ended), 1174-1610 s per mutant, ten operators per
# shard, and a job limit of 60 minutes. The three shards that got a baseline judged one mutant each
# before they were cancelled (relation cycle detection KILLED, red=41, 1190.1 s; origin comparison
# case-insensitive KILLED, red=42, 1609.7 s; mldsa domain separation label KILLED, red=43, 1174.0 s);
# no other operator was judged.
#
# THE RULE, in the owner's words: every test file that imports the mutated module directly or
# transitively, plus the gate's own controls; in doubt one file more, never one less. The selection
# may let a mutant survive wrongly, never kill it wrongly. That second half is carried by the verdict
# rule, not by the selection: a mutant is KILLED only by a test that PASSED in the baseline over the
# SAME selection, is red under the mutant (`_getoetet`), and stays so when it runs again: red under
# the mutant a second time and green on the restored tree (`_bestaetigt`). Such a test is red in the
# full suite as well as long as tests do not depend on each other, so a selection can only lose kills.
#
# WHAT "REACHES" MEANS, statically and on purpose wider than an import. The graph holds every Python
# file of the tree (git's own list of it, not a list of directories: a hop through `conformance/` or
# `examples/` broke the chain until Z230 round 2) and every script that is not Python (a shebang,
# `.sh`, a Makefile). A file reaches: what it imports (absolute, relative, every prefix of a dotted
# name); a string that names a module or a file (`"proofbundle"`, `"scripts/x.py"`, `"x.py"`, where a
# bare file name that several files carry names all of them); `__main__` of what runs with `-m` or
# `runpy.run_module`, wherever the literal stands (in the call, or in a list bound before it); the
# imports of Python code held in a string (after `-c`, or any string with an import statement); and a
# script that it names, and through the script what the script runs. A file that can reach ANY module
# — a non-literal `import_module`/`__import__`/`run_path`/`run_module`, an unreadable value after
# `-m`/`-c` in a command that starts Python, `exec`/`eval`, a glob over `*.py`, pytest in a subprocess
# or in process — is selected for every mutant, and so is every test file under a `conftest.py` that
# reaches the mutant. A file that is neither Python nor a script (MANIFEST.in) is reached by every
# file that names it, and by every file that reaches one of those.
#
# ONE BOUNDARY, decided: the pytest11 entry point `proofbundle.pytest_plugin` loads in every run and
# reaches modules, but only inside `pytest_terminal_summary`, after the last test report; it cannot
# turn a test red, and a crash there is an INTERNALERROR, which this gate reads as not measurable.

#: The gate's own controls, in every selection: they run the gate's machinery on fixture trees.
_TOR_KONTROLLEN = ("tests/test_mutation_isolation.py", "tests/test_mutation_shard_partition.py",
                   "tests/test_mutation_selection.py")
_UEBERALL = "*"
_UNTERPROZESS_AUFRUFE = {"run", "call", "check_call", "check_output", "Popen", "system", "popen"}
_PYTEST = ("pytest", "py.test")
#: An import statement inside a string: at its start, or after a `;` or a line break.
_IMPORT_ANWEISUNG = re.compile(
    r"(?:^|[;\n])[ \t]*(?:from[ \t]+\.*[A-Za-z_][\w.]*[ \t]+)?import[ \t]+[A-Za-z_(]")
_PUNKTNAME = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")
_MODULNAME = re.compile(r"[A-Za-z_][\w.]*")


def _dateien_des_baums(work: Path) -> list[str]:
    """Every file of a tree, relative and sorted. Where the tree is itself the root of a git work
    tree (the gate's work tree is a clone): git's own list, tracked files plus untracked ones that
    are not ignored. Elsewhere (a planted tree, an unpacked sdist): every file under it, except in
    `.git`, `__pycache__` and hidden directories."""
    try:
        top = subprocess.run(["git", "-C", str(work), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, errors="replace", timeout=60)
        if top.returncode == 0 and Path(top.stdout.strip()).resolve() == work.resolve():
            # As bytes (counter-reading of pull request 375, F11): `errors="replace"` turned a name
            # that is not UTF-8 into one that opens no file, and it fell out of the list.
            ls = subprocess.run(["git", "-C", str(work), "ls-files", "-z", "--cached", "--others",
                                 "--exclude-standard"], capture_output=True, timeout=120)
            if ls.returncode == 0:
                namen = (os.fsdecode(n) for n in ls.stdout.split(b"\0") if n)
                return sorted({r for r in namen if (work / r).is_file()})
    except (OSError, subprocess.SubprocessError):
        pass
    gefunden: list[str] = []
    for wurzel, ordner, namen in os.walk(work):
        ordner[:] = sorted(o for o in ordner if o != "__pycache__" and not o.startswith("."))
        gefunden += [str((Path(wurzel) / n).relative_to(work)) for n in namen]
    return sorted(gefunden)


def _modulnamen(rel: str) -> set[str]:
    """Every dotted name under which a Python file of this tree can be imported: a file under `src/`
    by its package path, any other file by every tail of its path (a test that puts the file's
    directory, or one above it, on `sys.path` imports it under that tail)."""
    teile = list(Path(rel).with_suffix("").parts)
    if teile and teile[-1] == "__init__":
        teile = teile[:-1]
    if teile and teile[0] == "src":
        return {".".join(teile[1:])} if len(teile) > 1 else set()
    return {".".join(teile[i:]) for i in range(len(teile))}


def _relativ(paket: str, name: str) -> str:
    """`.x` / `..x` against a dotted package, as `from .x import` resolves it."""
    stufen = len(name) - len(name.lstrip("."))
    teile = paket.split(".")[:len(paket.split(".")) - stufen + 1]
    rest = name.lstrip(".")
    return ".".join([*teile, rest] if rest else teile)


def _lazy_tabellen(work: Path, dateien: list[str]) -> dict[str, dict[str, str]]:
    """package -> {attribute: module} for a package `__init__` that loads modules lazily from a
    literal table of relative names (`proofbundle._LAZY`: `"verify_bundle": ".bundle"`). An
    importer reaches the module behind the attribute it names, not every module of the table."""
    tabellen: dict[str, dict[str, str]] = {}
    for rel in dateien:
        teile = Path(rel).parts
        if not (teile[0] == "src" and teile[-1] == "__init__.py" and len(teile) > 2):
            continue
        paket = ".".join(teile[1:-1])
        try:
            baum = _parse((work / rel).read_text(encoding="utf-8", errors="replace"))
        except (SyntaxError, ValueError):
            continue
        for k in ast.walk(baum):
            if (isinstance(k, ast.Dict) and k.keys
                    and all(isinstance(x, ast.Constant) and isinstance(x.value, str) for x in k.keys)
                    and all(isinstance(v, ast.Constant) and isinstance(v.value, str)
                            and v.value.startswith(".") for v in k.values)):
                for key, v in zip(k.keys, k.values):
                    tabellen.setdefault(paket, {})[key.value] = _relativ(paket, v.value)
    return tabellen


def _nur_zur_typpruefung(baum: ast.AST) -> set[int]:
    """ids of the nodes under `if TYPE_CHECKING:`: imports a type checker reads and Python never runs."""
    ids: set[int] = set()
    for k in ast.walk(baum):
        if (isinstance(k, ast.If) and isinstance(k.test, (ast.Name, ast.Attribute))
                and (getattr(k.test, "id", None) or getattr(k.test, "attr", None)) == "TYPE_CHECKING"):
            for teil in k.body:
                ids.update(id(n) for n in ast.walk(teil))
    return ids


def _parse(text: str) -> ast.AST:
    """`ast.parse` without the warnings Python gives for an invalid escape in a string it reads (a
    regular expression in a code string a test holds): the graph reads code, it does not run it."""
    import warnings  # noqa: PLC0415
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(text)


def _worte_einer_befehlszeile(zeile: str) -> list[str]:
    """The words of a command line held in one string, split as a shell would, or at white space
    when the quoting does not close."""
    import shlex  # noqa: PLC0415
    try:
        return shlex.split(zeile)
    except ValueError:
        return zeile.split()


def _verweise(rel: str, text: str, tabellen: dict[str, dict[str, str]] | None = None,
              skripte: dict[str, str] | None = None, _tiefe: int = 0, *,
              skriptnamen: set[str] | frozenset[str] = frozenset()) -> set[str]:
    """The names and file names a file may import or run; `_UEBERALL` when it can reach any module.
    `skriptnamen` are the file names of the tree's scripts that are not Python: a literal that names
    one reaches it."""
    tabellen, skripte = tabellen or {}, skripte or {}
    try:
        baum = _parse(text)
    except (SyntaxError, ValueError):
        return {_UEBERALL}                    # unreadable: in doubt it reaches everything
    teile = list(Path(rel).with_suffix("").parts)
    paket = teile[1:-1] if teile and teile[0] == "src" else teile[:-1]
    eigenes_paket = ".".join(paket)
    namen: set[str] = set()
    gebunden: dict[str, str] = {}             # local name -> the package or module it stands for

    def mit_praefixen(name: str) -> None:
        stuecke = name.split(".")
        for i in range(1, len(stuecke) + 1):
            namen.add(".".join(stuecke[:i]))

    # What each local name is assigned anywhere in the file: a `-m`/`-c` value is often a name bound
    # before the call (`code = "..."`, `CMD = [sys.executable, "-m", "pkg"]`).
    zuweisungen: dict[str, list[ast.AST]] = {}
    for k in ast.walk(baum):
        if isinstance(k, ast.Assign):
            for z in k.targets:
                if isinstance(z, ast.Name):
                    zuweisungen.setdefault(z.id, []).append(k.value)
        elif (isinstance(k, (ast.AnnAssign, ast.AugAssign)) and isinstance(k.target, ast.Name)
              and k.value is not None):
            zuweisungen.setdefault(k.target.id, []).append(k.value)

    def literale(knoten: ast.AST) -> list[str]:
        return [a.value for a in ast.walk(knoten) if isinstance(a, ast.Constant) and isinstance(a.value, str)]

    def werte_von(knoten: ast.AST) -> list[str] | None:
        """The strings an argument can hold: its literals (the literal parts of a formatted string),
        through a local name the literals of everything assigned to it; None when there is nothing
        literal to read (a parameter, a call, an attribute)."""
        if isinstance(knoten, ast.Name):
            quellen = zuweisungen.get(knoten.id, [])
            if not quellen or not all(literale(q) for q in quellen):
                return None
            return [w for q in quellen for w in literale(q)]
        return literale(knoten) or None

    def startet_python(folge: list) -> bool:
        """Does this argument list start a Python interpreter (`sys.executable`, `python3`, ...)?"""
        for e in folge:
            if isinstance(e, ast.Attribute) and e.attr == "executable":
                return True
            if (isinstance(e, ast.Constant) and isinstance(e.value, str)
                    and re.search(r"(?:^|/)python[\d.]*$", e.value)):
                return True
        return False

    def code_lesen(code: str, sicher_code: bool) -> bool:
        """Read a string that holds Python code into `namen`; True when the code can reach any module.

        A string that parses is read like a file. One that does not parse: when it is known to be
        code (it follows `-c` in a command that starts Python), every dotted name in it counts,
        since in code a name is more likely a module than a word (`"...; from proofbundle.cli import
        main; ..." % path` does not parse, and it reaches `proofbundle.cli`); otherwise only the
        names in its import statements count, textually, because the rest of such a string is
        usually prose around a code line."""
        try:
            _parse(code)
            lesbar = _tiefe < 3
        except (SyntaxError, ValueError):
            lesbar = False
            if not sicher_code:
                for m in re.finditer(r"(?:^|[;\n])[ \t]*from[ \t]+\.*([\w.]*)[ \t]+import[ \t]+([^\n;]*)",
                                     code):
                    if m.group(1):
                        mit_praefixen(m.group(1))
                        namen.update(f"{m.group(1)}.{n}" for n in re.findall(r"[A-Za-z_]\w*", m.group(2)))
                for m in re.finditer(r"(?:^|[;\n])[ \t]*import[ \t]+([^\n;]*)", code):
                    for n in _PUNKTNAME.findall(m.group(1)):
                        mit_praefixen(n)
                return False
        if not lesbar:
            for n in _PUNKTNAME.findall(code):
                mit_praefixen(n)
            return False
        innen = _verweise(rel, code, tabellen, skripte, _tiefe + 1, skriptnamen=skriptnamen)
        if _UEBERALL in innen:
            return True
        namen.update(innen)
        return False

    def ganz_literal(knoten: ast.AST) -> bool:
        """A literal string, or a local name to which only literal strings are assigned."""
        if isinstance(knoten, ast.Name):
            quellen = zuweisungen.get(knoten.id, [])
            return bool(quellen) and all(isinstance(q, ast.Constant) for q in quellen)
        return isinstance(knoten, ast.Constant)

    def befehl_lesen(folge: list, python: bool) -> bool:
        """`-m <module>` and `-c <code>` in one argument list, wherever the list stands; True when the
        command can reach any module (pytest, or an unreadable value in a command that starts Python).
        A module name that is built at run time (`f"{pkg}.cli"`) is unreadable. Code after `-c` that
        is formatted is read by its literal parts; the values put into it are read as data."""
        for i, e in enumerate(folge[:-1]):
            if not (isinstance(e, ast.Constant) and e.value in ("-m", "-c")):
                continue
            werte = werte_von(folge[i + 1])
            if e.value == "-m" and not ganz_literal(folge[i + 1]):
                werte = None
            if werte is None:
                if python:
                    return True
                continue
            if e.value == "-m":
                for w in werte:
                    if w in _PYTEST:
                        return True
                    if _MODULNAME.fullmatch(w):
                        mit_praefixen(w)
                        namen.add(f"{w}.__main__")
            elif any(code_lesen(w, sicher_code=python) for w in werte):
                return True
        return False

    typ_nur = _nur_zur_typpruefung(baum)
    for k in ast.walk(baum):
        if id(k) in typ_nur:
            continue
        folge = (k.elts if isinstance(k, (ast.List, ast.Tuple))
                 else k.args if isinstance(k, ast.Call) else None)
        if folge and befehl_lesen(folge, startet_python(folge)):
            return {_UEBERALL}
        if (isinstance(k, (ast.List, ast.Tuple)) and folge and isinstance(folge[0], ast.Constant)
                and folge[0].value in _PYTEST):
            return {_UEBERALL}                # `["pytest", ...]`: a command line that collects tests
        if isinstance(k, ast.Import):
            for a in k.names:
                mit_praefixen(a.name)
                if a.asname:
                    gebunden[a.asname] = a.name
                else:
                    gebunden[a.name.split(".")[0]] = a.name.split(".")[0]
        elif isinstance(k, ast.ImportFrom):
            basis = paket[:len(paket) - k.level + 1] if k.level else []
            ziel = ".".join([*basis, *(k.module.split(".") if k.module else [])])
            if ziel:
                mit_praefixen(ziel)
                for a in k.names:
                    if a.name == "*":
                        namen.update(tabellen.get(ziel, {}).values())
                        continue
                    namen.add(f"{ziel}.{a.name}")
                    gebunden[a.asname or a.name] = f"{ziel}.{a.name}"
                    if a.name in tabellen.get(ziel, {}):
                        namen.add(tabellen[ziel][a.name])
        elif isinstance(k, ast.Constant) and isinstance(k.value, str):
            s = k.value.strip()
            if "*.py" in s:
                return {_UEBERALL}            # a glob over Python files reads or loads any of them
            if re.fullmatch(r"[A-Za-z_][\w.]*", s):
                mit_praefixen(s)
            for stueck in re.split(r"\s+", s):
                stueck = stueck.replace("\\", "/")
                if (stueck.endswith(".py") and len(stueck) > 3) or Path(stueck).name in skriptnamen:
                    namen.add("datei:" + stueck)
            # Python code held in a string (a fixture written to a file, a `-c` value bound to a
            # name): its import statements reach what they import.
            if _IMPORT_ANWEISUNG.search(k.value) and code_lesen(k.value, sicher_code=False):
                return {_UEBERALL}
        elif isinstance(k, ast.Call):
            f = k.func
            fname = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
            literal = bool(k.args) and isinstance(k.args[0], ast.Constant)
            if fname in ("exec", "eval"):
                return {_UEBERALL}
            if fname in ("import_module", "__import__", "run_path", "run_module") and not literal:
                if eigenes_paket in tabellen and rel.endswith("__init__.py"):
                    continue                  # the package's own lazy loader: its table is read above
                return {_UEBERALL}
            if fname in ("walk_packages", "iter_modules"):
                return {_UEBERALL}
            if (fname == "main" and isinstance(f, ast.Attribute) and getattr(f.value, "id", None) == "pytest"
                    and not all(isinstance(a, ast.Name) and a.id == "__file__"
                                or isinstance(a, ast.Constant) and str(a.value).startswith("-")
                                for arg in k.args for a in (arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg]))):
                return {_UEBERALL}            # `pytest.main([...])` collects test files in process;
                #                               `pytest.main([__file__, "-q"])` only this one
            if literal and isinstance(k.args[0].value, str):
                w = k.args[0].value
                if fname == "run_module" and _MODULNAME.fullmatch(w):
                    mit_praefixen(w)          # `runpy.run_module("pkg")` runs `pkg.__main__`
                    namen.add(f"{w}.__main__")
                elif fname == "run_path":     # a file, or a directory or zip file with `__main__.py`
                    namen.add("datei:" + (w if w.endswith(".py") else w.rstrip("/") + "/__main__.py"))
            woerter = literale(k)
            if fname in _UNTERPROZESS_AUFRUFE and any(w in _PYTEST for w in woerter):
                return {_UEBERALL}            # a pytest subprocess collects the test files it names
            if fname in _UNTERPROZESS_AUFRUFE:
                namen.update(skripte[w] for w in woerter if w in skripte)   # a console script
                if "make" in woerter:
                    namen.add("datei:Makefile")
                # A command line held in one string (`shell=True`, `os.system`): its words.
                for a in k.args:
                    if isinstance(a, ast.Constant) and isinstance(a.value, str) and " " in a.value.strip():
                        worte = [ast.Constant(value=w) for w in _worte_einer_befehlszeile(a.value)]
                        if (any(w.value in _PYTEST for w in worte)
                                or befehl_lesen(worte, startet_python(worte))):
                            return {_UEBERALL}
    # The lazy tables, read at the importer: `pkg.NAME` reaches the module behind NAME, and a
    # `getattr(pkg, <not a literal>)` reaches every module of the table.
    for k in ast.walk(baum):
        if isinstance(k, ast.Attribute) and isinstance(k.value, ast.Name):
            ziel = gebunden.get(k.value.id)
            if ziel in tabellen and k.attr in tabellen[ziel]:
                namen.add(tabellen[ziel][k.attr])
        elif (isinstance(k, ast.Call) and isinstance(k.func, ast.Name) and k.func.id == "getattr"
              and len(k.args) >= 2 and isinstance(k.args[0], ast.Name)):
            ziel = gebunden.get(k.args[0].id)
            if ziel in tabellen:
                if isinstance(k.args[1], ast.Constant) and k.args[1].value in tabellen[ziel]:
                    namen.add(tabellen[ziel][k.args[1].value])
                elif not isinstance(k.args[1], ast.Constant):
                    namen.update(tabellen[ziel].values())
    return namen


def _ist_skript(work: Path, rel: str) -> bool:
    """A file that is not Python and runs commands: `.sh`, `.bash`, `.mk`, a Makefile, or a shebang."""
    p = work / rel
    if p.suffix in (".sh", ".bash", ".mk") or p.name in ("Makefile", "GNUmakefile", "makefile"):
        return True
    try:
        with p.open("rb") as f:
            return f.read(2) == b"#!"
    except OSError:
        return False


def _skript_verweise(text: str) -> set[str]:
    """What a script that is not Python runs, read from the words of its lines (comments skipped): a
    `.py` file it names, a script it names, `-m <module>` with its `__main__`, the dotted names of
    `-c` code; `_UEBERALL` when it runs pytest."""
    namen: set[str] = set()

    def mit_praefixen(name: str) -> None:
        stuecke = name.split(".")
        namen.update(".".join(stuecke[:i]) for i in range(1, len(stuecke) + 1))

    for zeile in text.splitlines():
        if zeile.lstrip().startswith("#"):
            continue
        worte = _worte_einer_befehlszeile(zeile)
        for i, w in enumerate(worte):
            naechstes = worte[i + 1] if i + 1 < len(worte) else ""
            if w in _PYTEST or (w == "-m" and naechstes in _PYTEST):
                return {_UEBERALL}
            pfad = w.replace("\\", "/")
            if pfad.endswith((".py", ".sh", ".bash", ".mk")) and len(pfad) > 3:
                namen.add("datei:" + pfad)
            if w == "make":
                namen.add("datei:Makefile")
            if w == "-m" and _MODULNAME.fullmatch(naechstes):
                mit_praefixen(naechstes)
                namen.add(f"{naechstes}.__main__")
            if w == "-c":
                for n in _PUNKTNAME.findall(naechstes):
                    mit_praefixen(n)
    return namen


def _importgraph(work: Path) -> tuple[dict[str, set[str]], set[str], list[str], dict[str, str]]:
    """(file -> files it reaches, files that reach everything, test files, file -> its text) for a
    tree. The files are every Python file of the tree and every script that is not Python."""
    alle = _dateien_des_baums(work)
    dateien = [r for r in alle if r.endswith(".py")]
    skriptdateien = [r for r in alle if not r.endswith(".py") and _ist_skript(work, r)]
    texte = {r: (work / r).read_text(encoding="utf-8", errors="replace")
             for r in [*dateien, *skriptdateien]}
    tabellen = _lazy_tabellen(work, dateien)
    # Console scripts from pyproject.toml, `name = "module:function"`: a subprocess that runs the
    # name runs that module.
    pyproject = work / "pyproject.toml"
    skripte: dict[str, str] = {}
    if pyproject.is_file():
        abschnitt = re.search(r"(?ms)^\[project\.scripts\]\s*$(.*?)(?=^\[|\Z)",
                              pyproject.read_text(encoding="utf-8", errors="replace"))
        for name, modul in re.findall(r'(?m)^\s*([\w.-]+)\s*=\s*"([\w.]+):[\w.]+"', abschnitt.group(1) if abschnitt else ""):
            skripte[name] = modul
    nach_name: dict[str, set[str]] = {}
    for rel in dateien:
        for name in _modulnamen(rel):
            nach_name.setdefault(name, set()).add(rel)

    knoten = [*dateien, *skriptdateien]
    skriptnamen = {Path(r).name for r in skriptdateien}

    def dateien_zu(angabe: str) -> set[str]:
        """The files a string names that ends in a file name: a path matches every file whose path
        ends in it; a bare file name matches EVERY file that carries it. In doubt one more: until
        Z230 round 2 a bare name that two files carried named none of them."""
        ende = angabe.lstrip("./")
        if "/" in ende:
            return {r for r in knoten if r == ende or r.endswith("/" + ende)}
        return {r for r in knoten if Path(r).name == ende}

    kanten: dict[str, set[str]] = {}
    ueberall: set[str] = set()
    for rel in knoten:
        verweise = (_verweise(rel, texte[rel], tabellen, skripte, skriptnamen=skriptnamen)
                    if rel.endswith(".py") else _skript_verweise(texte[rel]))
        if _UEBERALL in verweise:
            ueberall.add(rel)
            kanten[rel] = set(knoten) - {rel}     # it can reach any file, so it reaches every file
        else:
            # A NAME IN THE LIBRARY NAMES THE LIBRARY. Nothing under src/ puts a directory of the
            # repository on sys.path (measured 2026-09-26: no `sys.path` and no `PYTHONPATH` there
            # but two docstring mentions), so a name in a library module cannot import a script, a
            # test or a conformance module. Without this, the string "model" in three adapters
            # reached formal/model.py and through it relation.py, and relation.py, checkpoint.py and
            # policy.py selected every test file through `tests/conftest.py` (measured). A file path
            # a library module names still counts.
            bibliothek = rel.startswith("src/")
            kanten[rel] = {z for name in verweise
                           for z in (dateien_zu(name[6:]) if name.startswith("datei:") else nach_name.get(name, ()))
                           if z != rel and (not bibliothek or name.startswith("datei:") or z.startswith("src/"))}
    tests = [rel for rel in dateien if rel.startswith("tests/")
             and (Path(rel).name.startswith("test_") or Path(rel).name.endswith("_test.py"))]
    return kanten, ueberall, tests, texte


_GRAPH_JE_BAUM: dict[str, tuple] = {}


def _auswahl(work: Path, rel: str) -> tuple[str, ...]:
    """The test files of one mutated file, sorted: every test file that reaches it directly or
    through other files, the files that reach everything, the gate's own controls, and every test
    file under a `conftest.py` that reaches it. A file that is neither Python nor a script
    (MANIFEST.in, say) is reached by every file that names it, and so by every file that reaches one
    of those. The per-mutant exclusions (`_AUSSCHLUSS_JE_MUTANTE`) stay out, as they do for the
    whole suite."""
    if str(work) not in _GRAPH_JE_BAUM:
        _GRAPH_JE_BAUM[str(work)] = _importgraph(work)
    kanten, ueberall, tests, texte = _GRAPH_JE_BAUM[str(work)]
    rueckwaerts: dict[str, set[str]] = {}
    for quelle, ziele in kanten.items():
        for z in ziele:
            rueckwaerts.setdefault(z, set()).add(quelle)
    if rel in kanten or rel.endswith(".py"):
        erreicht = {rel}
    else:
        # Named, not imported: every file whose text carries the name may read it. Until Z230
        # round 2 the chain ended there, and a test that reads MANIFEST.in through a helper was lost.
        name = Path(rel).name
        erreicht = {r for r, text in texte.items() if name in text}
    offen = list(erreicht)
    while offen:
        for q in rueckwaerts.get(offen.pop(), ()):
            if q not in erreicht:
                erreicht.add(q)
                offen.append(q)
    erreicht |= ueberall
    for c in [r for r in erreicht if Path(r).name == "conftest.py"]:
        ordner = Path(c).parent.as_posix()
        erreicht |= {t for t in tests if ordner == "." or t.startswith(ordner + "/")}
    erreicht |= {k for k in _TOR_KONTROLLEN if (work / k).is_file()}
    ausgeschlossen = {f"tests/{name}.py" for name in _AUSSCHLUSS_JE_MUTANTE}
    return tuple(sorted(t for t in erreicht if t in set(tests) and t not in ausgeschlossen))


# ── THE BASELINE ALLOWLIST (owner decision C, Z231, 2026-09-26) ───────────────────────────────────
#
# "baseline red (environment-only failures allowed): 38" is no longer waved through. Every test that
# is red in a baseline must stand on the list in scripts/mutation_baseline_allowlist.json with the
# class it failed with; a red test that is not listed exactly so stops the baseline. A real defect
# among them gets a register line and does not go on the list. The list is meant to shrink.
#
# FAIL-CLOSED, AND THAT INCLUDES LOAD (measured 2026-09-26 in a local counter-check of shard 1): the
# selection baseline of tlogproof.py (166 files) had one red test, the cost-curve timing test
# `test_budget_kostenkurve.TestKostenkurve::test_die_kurve_ist_nicht_ueberlinear[renewal_ats_chain]`
# red under machine load, while the whole-suite baseline (995 s) had none. Such a test stops the
# baseline, since it is not on the list; that costs a shard, it never costs a verdict.
#
# The sdist ships the list next to scripts/mutation_check.py, which reads it (MANIFEST.in).
ERLAUBNIS_DATEI = "scripts/mutation_baseline_allowlist.json"


def lade_erlaubnisliste(work: Path) -> dict[str, str]:
    """identifier -> expected class. A tree without the file allows nothing (a foreign tree too)."""
    q = work / ERLAUBNIS_DATEI
    if not q.is_file():
        return {}
    d = json.loads(q.read_text(encoding="utf-8"))
    return {e["test"]: e["fehlerklasse"] for e in d.get("eintraege", [])}


def _getoetet(bestanden, mutant: dict[str, str]) -> list[str]:
    """The tests that kill a mutant: red under it and PASSED in the baseline over the same selection
    (`bestanden`, see `_bestandene_kennungen`). A test that was red there never counts, however else
    it fails (Z231); nor does one that was skipped, xfailed or xpassed there, or did not run there
    (Z230 round 2). A module that fails to collect under the mutant (a record without `::`) kills
    when a test of it passed in the baseline."""
    bestanden = set(bestanden)

    def unter(modul: str) -> bool:
        return any(b.startswith((modul + "::", modul + ".")) for b in bestanden)
    return sorted(k for k in mutant if k in bestanden or ("::" not in k and unter(k)))


def _bestaetigt(toeter: list[str], unter_mutant: dict[str, str] | None,
                rein_rot: dict[str, str] | None, rein_bestanden: set[str] | None
                ) -> tuple[list[str], list[str]]:
    """(the killers that hold, the unstable ones) after each killer ran again by itself: once more
    under the mutant (`unter_mutant`, its red tests) and once on the restored tree (`rein_rot`,
    `rein_bestanden`). A killer holds when it is red again under the mutant AND passes on the
    restored tree; one that does not (a timing test red under load, a test that depends on another
    test) is unstable and does not count, and neither does one whose run left no verdict.

    WHY (owner addendum to Z230 round 2, 2026-09-26): a timing test that passed in the baseline and
    went red under a mutant only because the machine was loaded read as a kill. The rule is that a
    selection may let a mutant survive wrongly, never kill it wrongly."""
    ok: list[str] = []
    wackelt: list[str] = []
    for k in toeter:
        rot_wieder = unter_mutant is not None and k in unter_mutant
        if "::" in k:
            gruen_rein = rein_bestanden is not None and k in rein_bestanden
        else:                                 # a module that failed to collect: it collects now
            gruen_rein = (rein_bestanden is not None and rein_rot is not None
                          and not any(r == k or r.startswith((k + "::", k + ".")) for r in rein_rot)
                          and any(b.startswith((k + "::", k + ".")) for b in rein_bestanden))
        (ok if rot_wieder and gruen_rein else wackelt).append(k)
    return ok, wackelt


def _kennungen(rot: int | None, aus: list) -> dict[str, str] | None:
    """The red tests of a finished run, or None when the run cannot name them. A run with zero red
    needs no report to name them: the empty set is exact."""
    if rot is None:
        return None
    if aus and aus[0] is not None:
        return aus[0]
    return {} if rot == 0 else None


class Basislinie(NamedTuple):
    """One baseline: its red tests (identifier -> class), the tests that passed, and how long it took
    in seconds (the limit of each mutant run over the same selection follows it)."""
    rot: dict[str, str]
    bestanden: frozenset[str]
    dauer: float = 0.0


def _basislinie(work: Path, auswahl: tuple[str, ...], erlaubt: dict[str, str]) -> Basislinie:
    """The baseline over one selection, stopped when a red test is not on the allowlist as it
    failed, or when the run cannot name the tests that passed (the verdict needs them)."""
    aus: list = []
    gruen: list = []
    _t0 = time.monotonic()
    kennungen = _kennungen(_red_count(work, auswahl=auswahl, aus=aus, gruen=gruen,
                                      grenze=GRENZE_BASISLINIE), aus)
    dauer = time.monotonic() - _t0
    if kennungen is None:
        raise SystemExit("mutation_check: the baseline over a selection left no verdict — without a "
                         "baseline no operator on it can be judged, and a run without a verdict must "
                         "not look like a run without a finding")
    fremd = {k: v for k, v in kennungen.items() if erlaubt.get(k) != v}
    for k, v in sorted(kennungen.items()):
        print(f"  baseline red: {k} [{v}]{'' if k not in fremd else ' *** NOT ON THE ALLOWLIST AS SO ***'}")
    if fremd:
        raise SystemExit(f"mutation_check: {len(fremd)} baseline-red test(s) are not on "
                         f"{ERLAUBNIS_DATEI} with the class they failed with; the baseline stops "
                         f"(owner decision C, Z231)")
    bestanden = gruen[0] if gruen else None
    if bestanden is None:
        raise SystemExit("mutation_check: the baseline over a selection cannot name the tests that "
                         "passed; a killer must be one of them, so no operator on it can be judged")
    print(f"  baseline passed: {len(bestanden)} tests")
    print(f"  limit per mutant run: {_grenze_je_mutant(dauer)} s (the baseline took {dauer:.1f} s)")
    return Basislinie(kennungen, frozenset(bestanden), dauer)


def _baum_abdruck(work: Path, dateien: list[str]) -> dict[str, bytes]:
    return {rel: (work / rel).read_bytes() for rel in dateien if (work / rel).is_file()}


def _run_operators(work: Path, *, shard: tuple[int, int] | None = None) -> int:
    dauern: dict[str, float] = {}
    # SYMMETRIE DER MESSUNG (Stufe 2 Teil A, Befund
    # MUTATIONSTOR-BASELINE-UND-MUTANT-MESSEN-VERSCHIEDENE-SUITEN-01).
    #
    # `killed = red > baseline` vergleicht zwei Zahlen. Bis 2026-09-02 kamen sie aus
    # VERSCHIEDENEN Testmengen: die Baseline lief OHNE die Ausschlussmenge, der Mutantenlauf MIT.
    # (Der Schalter, ueber den das damals lief, ist seit dem 2026-09-07 entfernt — er hatte nach
    # dem Fix nur noch einen einzigen zulaessigen Wert und trug vier Tage lang einen Kommentar,
    # der das Gegenteil des Codes behauptete. Siehe `_ausschluss_args`.) Traegt
    # das ausgeschlossene Modul rot bei, steigt nur die eine Seite — und ein echter Kill wird
    # still zu SURVIVED, also zu einem uebersehenen Defekt.
    #
    # GEMESSEN, nicht argumentiert: mit EINEM gepflanzten roten Test in
    # `tests/test_audit_candidate_360.py` kippten in Shard 1/10 drei von neun Operatoren
    # (`bundle: expected_aud/nonce downgrade-trap`, `renewal: R1 require_current_hash floor`,
    # `dsse: pre-decode base64 payload DoS cap`) von KILLED auf SURVIVED. Ein Test, den das Tor
    # gar nicht mehr misst, entschied ueber drei Verdikte.
    #
    # Die Gesundheit des ausgeschlossenen Moduls wird NICHT aufgegeben: sie haengt an den
    # bindenden `test`-Jobs derselben CI, die die volle Suite fahren, und am kanonischen
    # Volllauf vor jedem Tag. Siehe docs/PRE_TAG_AUDIT.md.
    # SINCE Z230 THE SYMMETRY HOLDS PER SELECTION: the baseline of a mutant runs over exactly the
    # test files its mutant run uses (cached per selection), with the same exclusions.
    gaps = 0
    erlaubt = lade_erlaubnisliste(work)
    basislinien: dict[tuple[str, ...], Basislinie] = {}
    _gewichte, gewicht_grund = lade_gewichte()
    print(f"partition: {gewicht_grund}")
    # Gewichtet, wenn Gewichte da sind; sonst der bewaehrte Round-Robin. Der Rueckfall ist
    # LAUT (die `partition:`-Zeile oben nennt den Grund) — ein stiller Rueckfall saehe wie
    # eine gewichtete Partition aus und waere keine.
    indizes = _indizes_des_laufs(shard, _gewichte)
    if shard is not None:
        i, k = shard
        # Die Partition wird AUSGEGEBEN (Index und Label), damit der Sammel-Job und ein Mensch
        # nachrechnen koennen, welche Operatoren dieser Shard getragen hat. Ein Shard, der seine
        # Menge nicht nennt, laesst sich nicht gegen die Gesamtzahl aufaddieren.
        print(f"shard {i}/{k}: {len(indizes)} von {len(MUTATIONS)} Operatoren")
        for idx in indizes:
            print(f"  shard-item {idx} [{MUTATIONS[idx][3]}]")
    urspruenglich: dict[str, bytes] = {}
    for idx in indizes:
        rel, old, new, label, expect_killed = MUTATIONS[idx]
        path = work / rel
        roh = path.read_bytes()
        urspruenglich.setdefault(rel, roh)
        src = path.read_text(encoding="utf-8")
        # AN OPERATOR MAY NAME SEVERAL SITES, and since 2026-08-17 two of them must.
        #
        # The L4-01 fix (#139) gave the ancestor walker the same gates the direct-edge arm
        # already had — deliberately, because the gate had been distance-scoped and the
        # distance is attacker-chosen. The side effect: two operators that disable ONE line
        # no longer disable the PROPERTY. The other guard still catches the defect, the mutant
        # survives, and the gate reports a gap that is not one.
        #
        # Measured on 518d1ee7: `verified` laxened at the direct arm alone -> suite green;
        # laxened at BOTH -> tests/test_relation_profile.py::…test_verified_flag_must_be_exactly_true
        # goes red. Same shape for the two cycle checks. An operator whose label says
        # "disabled" must actually disable, or the gate measures the wrong thing in the safe
        # direction: it cries gap where the defence holds, and that is how a gate gets ignored.
        pairs = list(zip(old, new)) if isinstance(old, tuple) else [(old, new)]
        missing = [o for o, _ in pairs if o not in src]
        if missing:
            print(f"  GAP  [{label}] pattern not found — operator is stale")
            gaps += 1
            continue
        auswahl = _auswahl(work, rel)
        if not auswahl:
            # No test file reaches the mutated file: no test can kill it, so it survives, and
            # nothing needs to run to say so.
            ok = expect_killed is False
            print(f"  {'ok  ' if ok else 'GAP '} [{label}] SURVIVED (no test file reaches {rel}) "
                  f"{'expected' if ok else '*** UNEXPECTED ***'}")
            gaps += 0 if ok else 1
            continue
        if auswahl not in basislinien:
            print(f"  selection for {rel}: {len(auswahl)} test files")
            basislinien[auswahl] = _basislinie(work, auswahl, erlaubt)
        mutated = src
        for o, n in pairs:
            mutated = mutated.replace(o, n, 1)
        toeter: list[str] = []
        laufbar: tuple[str, ...] = ()
        unter_mutant: dict[str, str] | None = None
        _bestaetigung = 0.0
        grenze = _grenze_je_mutant(basislinien[auswahl].dauer)
        try:
            path.write_text(mutated, encoding="utf-8")
            _t0 = time.monotonic()
            aus: list = []
            red = _red_count(work, auswahl=auswahl, aus=aus, grenze=grenze)
            _dauer = time.monotonic() - _t0
            rote = _kennungen(red, aus)
            if rote is not None:
                toeter = _getoetet(basislinien[auswahl].bestanden, rote)
            if toeter:
                # THE KILLERS RUN AGAIN, by themselves, first under the mutant (the file is still
                # mutated here) and then on the restored tree below (`_bestaetigt`).
                _t1 = time.monotonic()
                laufbar = tuple(sorted({kn for kn in (_knoten_der_kennung(work, t) for t in toeter) if kn}))
                if laufbar:
                    # The same limit as the mutant run: a killer that is a module which failed to
                    # collect runs as its whole file, and a confirmation under a fixed 3600 s could
                    # cost a verdict the mutant run had (second reading of 06ed1dd9).
                    aus2: list = []
                    unter_mutant = _kennungen(_red_count(work, auswahl=laufbar, aus=aus2, grenze=grenze),
                                              aus2)
                _bestaetigung += time.monotonic() - _t1
        finally:
            path.write_bytes(roh)  # restore the pristine bytes held in memory
        if rote is None:
            # THE THIRD STATE, and N20 in RESTRISIKO_600.md already names it: "Not measurable is
            # its own state — not a kill, not a survivor." This is where the operator
            # `budget: data_digests-Schranke praktisch entfernt` belongs: the mutation removes the
            # resource ceiling the run stands under, and the kernel ends the process (measured
            # 2026-09-07: 393.4 s against about 65 s, then Killed). Until then it read as
            # "SURVIVED (red=0)", a survivor nobody had measured.
            #
            # IT COUNTS AS A GAP, but it is not called one. "Could not be measured" is not
            # "measured and fine"; whoever does not count it turns an unknown into a pass. The
            # name beside it keeps a reader from taking it for a real surviving defect. Since
            # Z231 a run whose red tests cannot be named is this state too: the verdict needs
            # the names. (This comment moved out of the `try` block in Z230 round 2 and was
            # translated on the way; the German original is in the history.)
            dauern[label] = round(_dauer, 1)
            print(f"  GAP  [{label}] NICHT MESSBAR — der Lauf hinterliess keine Bilanzzeile "
                  f"({_dauer:.1f}s, limit {grenze} s; Sammelfehler, OOM-Kill oder Timeout) *** UNEXPECTED ***")
            gaps += 1
            continue
        bestaetigt: list[str] = []
        wackelt: list[str] = []
        if toeter:
            _t2 = time.monotonic()
            rein_rot: dict[str, str] | None = None
            rein_bestanden: set[str] | None = None
            if laufbar:
                aus3: list = []
                gruen3: list = []
                rein_rot = _kennungen(_red_count(work, auswahl=laufbar, aus=aus3, gruen=gruen3,
                                                 grenze=grenze), aus3)
                rein_bestanden = gruen3[0] if gruen3 else None
            _bestaetigung += time.monotonic() - _t2
            bestaetigt, wackelt = _bestaetigt(toeter, unter_mutant, rein_rot, rein_bestanden)
        dauern[label] = round(_dauer + _bestaetigung, 1)
        killed = bool(bestaetigt)
        ok = killed == expect_killed
        verdict = "KILLED" if killed else "SURVIVED"
        expected = "expected" if ok else "*** UNEXPECTED ***"
        # The duration stands IN the verdict line, not beside it. The reason, measured 2026-09-02:
        # the timestamps of the CI log do not carry it — GitHub Actions buffers stdout and writes
        # every operator line with THE SAME stamp (16:34:04.494…). Whoever wants the weights for
        # the partition from the log finds nothing there without this number. (Moved in Z230
        # round 2 and translated; the German original is in the history.)
        print(f"  {'ok  ' if ok else 'GAP '} [{label}] {verdict} "
              f"(red={red}, new red={len(toeter)}, confirmed={len(bestaetigt)}, {len(auswahl)} files, "
              f"{_dauer:.1f}s + {_bestaetigung:.1f}s confirming) {expected}")
        if killed:
            print(f"      killed by {bestaetigt[0]}"
                  + (f" and {len(bestaetigt) - 1} more" if len(bestaetigt) > 1 else ""))
        if wackelt:
            print(f"      unstable, not counted ({len(wackelt)}): {', '.join(wackelt[:5])}"
                  + (f" and {len(wackelt) - 5} more" if len(wackelt) > 5 else ""))
        if not ok:
            gaps += 1
    # Die Gewichtszeile fuer die naechste Partition. Sie steht als EINE Zeile mit JSON, damit ein
    # Leser sie ohne Parser-Heuristik aus dem Log holen kann.
    if dauern:
        print("MUTATION_DURATIONS " + json.dumps(dauern, sort_keys=True))
    # THE RESTORATION IS CHECKED BYTE BY BYTE (Z230). Until 2026-09-26 a last full run compared its
    # red count with the baseline's; on main that run alone took longer than the job's time limit,
    # and a count cannot tell a restored file from a different file with the same verdict. Every
    # file an operator touched must hold exactly the bytes it held before the first mutant.
    for rel, roh in sorted(urspruenglich.items()):
        if (work / rel).read_bytes() != roh:
            print(f"GAP: {rel} is not restored to its bytes before the first mutant")
            gaps += 1
    return gaps


def main(argv: list[str] | None = None) -> int:
    import argparse  # noqa: PLC0415
    ap = argparse.ArgumentParser(description="mutation gate")
    ap.add_argument("--shard", default=None, metavar="i/K",
                    help="nur Shard i von K fahren (deterministische Round-robin-Partition)")
    # `parse_args(None)` liest sys.argv — unter pytest also DESSEN Argumente, und argparse
    # beendet den Prozess mit SystemExit(2). Genau das hat die CI gefangen:
    # tests/test_mutation_isolation.py ruft `main()` ohne Argumente auf, und der Lauf starb an
    # den pytest-Flags. `None` heisst hier deshalb KEINE Argumente, nicht "nimm sys.argv" —
    # den Prozess-Aufruf traegt der `__main__`-Block, der sys.argv[1:] ausdruecklich uebergibt.
    a = ap.parse_args([] if argv is None else argv)
    shard = None
    if a.shard:
        try:
            i_s, k_s = a.shard.split("/")
            shard = (int(i_s), int(k_s))
        except (ValueError, TypeError):
            raise SystemExit(f"--shard erwartet die Form i/K, bekam {a.shard!r}") from None
        if not (1 <= shard[0] <= shard[1]):
            raise SystemExit(f"--shard {a.shard}: i muss zwischen 1 und K liegen")
    status_before = _worktree_status(ROOT)
    with tempfile.TemporaryDirectory(prefix="proofbundle-mutation-") as tmp:
        work = Path(tmp) / "tree"
        _prepare_workdir(ROOT, work)
        print(f"isolated work tree: {work} (the real working tree is never mutated)")
        # DEN BESTEHENDEN AUFRUF UNVERAENDERT LASSEN, wenn nicht geshardet wird. Die CI hat
        # gefangen, warum das noetig ist: tests/test_mutation_isolation.py ersetzt
        # `_run_operators` durch eine Attrappe OHNE `shard`-Parameter, und ein bedingungslos
        # uebergebenes Schluesselwort bricht sie. Ein neuer Parameter darf den Vertrag des alten
        # Pfades nicht aendern - sonst passt man die Tests an den Code an statt umgekehrt.
        gaps = _run_operators(work) if shard is None else _run_operators(work, shard=shard)
    # Fail-closed leftover check: the probe run must not have changed the REAL working tree at
    # all (v1.4 isolation makes this structurally true; this assert catches any regression).
    status_after = _worktree_status(ROOT)
    if status_after != status_before:
        print("GAP: left-over working tree change after probe run:")
        before, after = set(status_before.splitlines()), set(status_after.splitlines())
        for line in sorted(after - before):
            print(f"  + {line}")
        for line in sorted(before - after):
            print(f"  - {line}")
        gaps += 1
    # DIESELBE QUELLE WIE DER LAUF, nicht eine zweite Rechnung ueber dieselbe Frage.
    n_gefahren = len(_indizes_des_laufs(shard))
    # Die Schlusszeile nennt die GEFAHRENE Zahl, nicht die Gesamtzahl. Ein Shard, der "88
    # operators" meldet, obwohl er elf gefahren hat, macht die Summenpruefung des Sammel-Jobs
    # wertlos — sie wuerde jedes Mal aufgehen.
    _shard_txt = "" if shard is None else f" shard={shard[0]}/{shard[1]}"
    # `total=` STEHT HIER, DAMIT ES NIRGENDWO SONST GETIPPT WERDEN MUSS (2026-09-07). Der
    # Sammel-Job der CI prueft, ob die Shards zusammen die ganze Liste gefahren haben, und hielt
    # seine Erwartung als Konstante `ERWARTET=88`. Am 2026-09-06 kamen zwoelf Operatoren dazu
    # (`15d05ab`), die Liste steht seither auf 100 — die Konstante nicht. Der Riegel, der eine
    # Luecke in der Partition finden soll, haette bei JEDEM vollstaendigen Lauf eine gemeldet, die
    # es nicht gibt. Die Zahl kommt jetzt aus dem Lauf selbst; eine Erwartung, die man tippt, ist
    # eine zweite Wahrheit ueber dieselbe Groesse.
    print(f"=> {'OK' if gaps == 0 else 'FAILED'} ({n_gefahren} operators, {gaps} gap(s))"
          f"{_shard_txt} total={len(MUTATIONS)}")
    return 0 if gaps == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
