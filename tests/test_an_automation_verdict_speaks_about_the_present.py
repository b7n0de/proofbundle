"""``safeForAutomation`` speaks about the present in every verdict that takes an evaluation time (SPEC.md, trust policy).

With ``now`` in the past, ``verify_decision_receipt`` named ``RECEIPT_EXPIRED`` for a receipt that has expired since, while
``verify_outcome_receipt`` over the same decision and ``verify_trust_pack`` over an expired pack answered
``safeForAutomation: True`` with no blocker. The decision verifier itself answered the same over an approval, or a received
copy of it, that has expired since or was not given yet. ``ok`` stays the answer at the instant asked.
"""
import base64
import hashlib
import importlib
import inspect
import json
import pkgutil
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import proofbundle
from proofbundle.decision import emit_decision_receipt, verify_decision_receipt
from proofbundle.outcome import emit_outcome_receipt, verify_outcome_receipt
from proofbundle.trust_pack import sign_trust_pack, verify_trust_pack

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "decision_receipt_allow.json"
AT = 1784192460                       # 2026-07-16T09:01:00Z, before every "past" expiry below and in the past itself
PAST, FUTURE = "2026-07-16T09:05:00Z", "2099-01-01T00:00:00Z"


def _raw(key):
    return key.public_key().public_bytes_raw()


def _b64(data):
    return base64.b64encode(data).decode()


def _sha(data):
    return hashlib.sha256(data).hexdigest()


# Throwaway seeds written out: tests/test_sdist_ohne_signierwerkzeug.py admits no other form in the sdist.
MAKER = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
EXECUTOR = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
ROOT = Ed25519PrivateKey.from_private_bytes(b"\x03" * 32)


def _pack(expires):
    return {"schemaVersion": "0.1.0", "trustPackId": "t", "version": 1, "expires": expires, "prevVersionDigest": None,
            "roles": {"root": {"keyIds": ["r"], "threshold": 1}, "outcomeExecutors": {"keyIds": ["e"], "threshold": 1}},
            "keys": {"r": {"publicKey": _b64(_raw(ROOT)), "scheme": "ed25519"},
                     "e": {"publicKey": _b64(_raw(EXECUTOR)), "scheme": "ed25519", "executorIds": ["ex"]}},
            "nonClaims": ["none"]}


def _pin(pack):
    return _sha(json.dumps(pack, sort_keys=True, separators=(",", ":")).encode())


def _decision(expires):
    p = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    p["proposedAction"]["parametersDigest"] = {"sha256": _sha(b"a")}
    p["decidedAt"] = "2026-07-16T09:00:00Z"
    p["validity"] = {"audience": ["rp"], "nonce": "n"}
    if expires is not None:
        p["validity"]["expiresAt"] = expires
    p.pop("actionOutcome", None)
    return emit_decision_receipt(p, MAKER), p["decisionMaker"]["id"]


def _outcome(decision_expires, pack_expires, now, *, bound_to=None):
    decision, maker = _decision(decision_expires)
    receipt = emit_outcome_receipt({
        "schemaVersion": "0.1.0", "outcomeId": "o", "executor": {"id": "ex", "keyId": "e"}, "status": "executed",
        "decisionRef": {"sha256": bound_to or _sha(base64.b64decode(decision["payload"]))},
        "requestedActionDigest": {"sha256": _sha(b"a")}, "performedAt": "2026-07-16T09:00:30Z",
        "effectDigest": {"sha256": "0" * 64}}, EXECUTOR)
    pack = _pack(pack_expires)
    if pack_expires is None:
        del pack["expires"]
    return verify_outcome_receipt(receipt, _raw(EXECUTOR), strict=True, decision_envelope=decision,
                                  decision_public_key=_raw(MAKER), decision_maker_id=maker, now=now, trust_pack=pack,
                                  trust_pack_expected_genesis_digest=_pin(pack))


class TheOutcome(unittest.TestCase):
    def test_a_decision_that_has_expired_since_is_not_safe_today(self):
        r = _outcome(PAST, FUTURE, AT)
        self.assertEqual((r["ok"], r["bound_decision_ok"]), (True, True), r["errors"])   # the answer at the instant asked
        self.assertEqual((r["automation"]["safeForAutomation"], r["automation"]["automationBlockers"]),
                         (False, ["BOUND_DECISION_EXPIRED"]))

    def test_a_pack_that_has_expired_is_not_safe_today(self):
        for now in (AT, None):
            with self.subTest(now=now):
                r = _outcome(FUTURE, PAST, now)
                self.assertIs(r["ok"], True, r["errors"])
                self.assertEqual((r["automation"]["safeForAutomation"], r["automation"]["automationBlockers"]),
                                 (False, ["TRUST_PACK_EXPIRED"]))

    def test_both_expired_are_both_named(self):
        r = _outcome(PAST, PAST, AT)
        self.assertIs(r["ok"], True, r["errors"])
        self.assertEqual((r["automation"]["safeForAutomation"], r["automation"]["automationBlockers"]),
                         (False, ["BOUND_DECISION_EXPIRED", "TRUST_PACK_EXPIRED"]))

    def test_a_pack_without_a_readable_expiry_is_named_as_that(self):
        r = _outcome(FUTURE, None, AT)
        self.assertIs(r["automation"]["safeForAutomation"], False)
        self.assertIn("TRUST_PACK_EXPIRY_UNREADABLE", r["automation"]["automationBlockers"])
        self.assertNotIn("TRUST_PACK_EXPIRED", r["automation"]["automationBlockers"])

    def test_a_decision_that_does_not_bind_is_not_named_as_the_bound_one(self):
        r = _outcome(PAST, FUTURE, AT, bound_to=_sha(b"another decision"))
        self.assertEqual((r["ok"], r["bound_decision_ok"], r["automation"]["safeForAutomation"]), (False, False, False))
        self.assertNotIn("BOUND_DECISION_EXPIRED", r["automation"]["automationBlockers"])

    def test_what_still_holds_today_stays_safe(self):
        for now in (AT, None):   # a bound decision without expiresAt is refused before this verdict (step 7)
            with self.subTest(now=now):
                r = _outcome(FUTURE, FUTURE, now)
                self.assertEqual((r["ok"], r["automation"]["safeForAutomation"], r["automation"]["automationBlockers"]),
                                 (True, True, []), r["errors"])


class TheTrustPack(unittest.TestCase):
    def _verdict(self, expires, now):
        pack = _pack(expires)
        return verify_trust_pack(sign_trust_pack(pack, {"r": ROOT}), now=now, expected_genesis_digest=_pin(pack))

    def test_a_pack_that_has_expired_since_is_not_safe_today(self):
        r = self._verdict(PAST, datetime.fromtimestamp(AT, timezone.utc))
        self.assertEqual((r["ok"], r["not_expired"]), (True, True), r["errors"])
        self.assertEqual((r["automation"]["safeForAutomation"], r["automation"]["automationBlockers"]),
                         (False, ["TRUST_PACK_EXPIRED"]))

    def test_a_pack_that_still_holds_stays_safe(self):
        for now in (datetime.fromtimestamp(AT, timezone.utc), None):
            with self.subTest(now=now):
                r = self._verdict(FUTURE, now)
                self.assertEqual((r["ok"], r["automation"]["safeForAutomation"], r["automation"]["automationBlockers"]),
                                 (True, True, []), r["errors"])


class TheDecision(unittest.TestCase):
    def test_the_shared_reading_keeps_the_verdict_of_the_decision(self):
        policy = {"schema": "proofbundle/trust-policy/v0.2", "policy_id": "d", "policyPurpose": "decision",
                  "decision_receipt": {"trusted_decision_makers": [{"public_key_b64": _b64(_raw(MAKER))}]}}
        for expires, blockers in ((PAST, ["RECEIPT_EXPIRED"]), (FUTURE, []), (None, [])):
            with self.subTest(expires=expires):
                r = verify_decision_receipt(_decision(expires)[0], _raw(MAKER), strict=True, policy=policy, now=AT)
                self.assertIs(r["ok"], True, r["errors"])
                self.assertEqual((r["automation"]["safeForAutomation"], r["automation"]["automationBlockers"]),
                                 (not blockers, blockers))


class TheApproval(unittest.TestCase):
    """Case 1 (approval) and Section 4 (received copies): judged at the instant asked for `ok`, today for automation."""

    POLICY = {"schema": "proofbundle/trust-policy/v0.2", "policy_id": "d", "policyPurpose": "decision",
              "decision_receipt": {"trusted_decision_makers": [{"public_key_b64": _b64(_raw(MAKER))}]}}

    def _verdict(self, *, approved="2026-07-16T08:59:00Z", decided="2026-07-16T09:00:00Z", expires=FUTURE, until=FUTURE,
                 copy_until=None, now=AT, state=b"[]"):
        p = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        p["proposedAction"]["parametersDigest"] = {"sha256": _sha(b"a")}
        p["decidedAt"] = decided
        p["validity"] = {"audience": ["rp"], "nonce": "n", "expiresAt": expires}
        p.pop("actionOutcome", None)
        p["decision"] = {**p["decision"], "verdict": "ALLOW", "reasonCodes": ["user_approval"]}
        record = {"approvalId": "A", "approver": p["principal"]["id"], "session": "s", "actionDigest": {"sha256": _sha(b"a")},
                  "approvedAt": approved, "validUntil": until}
        raw = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        p["inputSnapshot"] = [{"name": "approval record", "digest": {"sha256": _sha(raw)}}]
        copies = None if copy_until is None else json.dumps([dict(record, validUntil=copy_until)]).encode()
        return verify_decision_receipt(emit_decision_receipt(p, MAKER), _raw(MAKER), strict=True, policy=self.POLICY, now=now,
                                       case="approval", approval_record=raw, consumed_state=state, received_copies=copies)

    def _answers(self, r, safe, blockers):
        self.assertEqual((r["ok"], r["case_ok"]), (True, True), r["errors"])
        self.assertIsNot(r["consumption_ok"], False)
        self.assertEqual((r["automation"]["safeForAutomation"], r["automation"]["automationBlockers"]), (safe, blockers))

    def test_an_approval_that_holds_then_and_today_stays_safe(self):
        for now in (AT, None):
            for copy_until in (None, FUTURE):
                with self.subTest(now=now, copy=copy_until):
                    self._answers(self._verdict(now=now, copy_until=copy_until), True, [])

    def test_an_approval_whose_received_copy_has_expired_since_is_not_safe_today(self):
        self._answers(self._verdict(copy_until=PAST), False, ["APPROVAL_NOT_CURRENT"])

    def test_an_approval_that_has_expired_since_is_not_safe_today(self):
        # Case 1 asks validity.expiresAt <= validUntil, so the receipt has expired with it and is named, too.
        self._answers(self._verdict(expires=PAST, until=PAST), False, ["RECEIPT_EXPIRED", "APPROVAL_NOT_CURRENT"])
        self._answers(self._verdict(expires=PAST, until=PAST, state=None), False, ["RECEIPT_EXPIRED", "APPROVAL_NOT_CURRENT"])

    def test_an_expired_receipt_does_not_make_a_current_approval_expired(self):
        for state in (b"[]", None):
            with self.subTest(state=state):
                self._answers(self._verdict(expires=PAST, until=FUTURE, state=state), False, ["RECEIPT_EXPIRED"])

    def test_an_approval_that_is_not_given_yet_is_not_safe_today(self):
        later = int(datetime(2098, 1, 1, 12, tzinfo=timezone.utc).timestamp())
        r = self._verdict(approved="2098-01-01T00:00:00Z", decided="2098-01-01T06:00:00Z", now=later)
        self._answers(r, False, ["APPROVAL_NOT_CURRENT"])


class EveryVerdictThatTakesATime(unittest.TestCase):
    """A new verify function with an evaluation time and an automation verdict has to say here where its test is."""

    TESTED = {"decision.verify_decision_receipt", "decision.verify_decision_receipt_or_raise",
              "outcome.verify_outcome_receipt", "outcome.verify_outcome_receipt_or_raise", "trust_pack.verify_trust_pack"}
    #: never safe: no revocation list and no platform evidence is read (`trace_record._finish`)
    NEVER_SAFE = {"adapters.trace_record.verify_trace_record"}

    def test_the_list_is_complete(self):
        found = set()
        for info in pkgutil.walk_packages(proofbundle.__path__, "proofbundle."):
            source = Path(info.module_finder.path, info.name.rpartition(".")[2] + ".py")
            if not source.is_file() or "automation_summary(" not in source.read_text(encoding="utf-8"):
                continue
            module = importlib.import_module(info.name)
            for name, function in inspect.getmembers(module, inspect.isfunction):
                if (function.__module__ == info.name and name.startswith("verify_")
                        and "now" in inspect.signature(function).parameters):
                    found.add(f"{info.name.removeprefix('proofbundle.')}.{name}")
        self.assertEqual(found, self.TESTED | self.NEVER_SAFE)


if __name__ == "__main__":
    unittest.main()
