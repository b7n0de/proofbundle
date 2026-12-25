"""RT-10 / PB-2026-0718-14: the SIGNED structured findings register is fail-closed and anti-tautological.

The old audit_candidate_matrix C12.2 granted a FALSE PASS from a lexical "0 open P0/P1" substring in a
possibly-stale .md. The replacement counts from a signed, structured register. This guard proves BOTH
directions: the real committed register verifies (control), and every tampering vector (absent, byte-flip,
foreign key, empty, contradiction) is caught fail-closed — so a "0 open" claim can never be forged.

CI note: the register PRIVATE key is gitignored and absent here, so a test cannot mint a validly-signed
register with arbitrary content. The signature-path tests therefore use the committed register + tampering
(any byte change breaks the pinned-key signature), and the supersession/contradiction logic is exercised
directly on the pure ``_resolve_current`` helper (no signature needed).
"""
from __future__ import annotations

import base64
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
for _sub in ("src", "scripts"):
    _p = str(REPO / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestFindingsRegisterVerify(unittest.TestCase):
    def setUp(self):
        self.fr = _load("fr_rt10", "scripts/findings_register.py")
        self.real = REPO / "audit_artifacts" / "findings_register_361.json"

    def _autorisiert(self) -> set:
        """Die Schluessel, die der ANKER fuer die Registerzeile erteilt — eine Quelle, nicht zwei.

        Seit Teil F (2026-09-06) fuehrt `findings_register` keinen eigenen Pin mehr; wer prueft,
        reicht die autorisierten Schluessel an. Die Tests holen sie ueber denselben Weg wie das
        Tor, damit hier keine dritte Wahrheit entsteht.
        """
        import audit_candidate_matrix as m  # noqa: PLC0415
        # MESSZEITPUNKT IST PFLICHT (fail-closed seit der Gegenlesung vom 2026-09-06).
        # Uebergeben wird derselbe Wert, den der produktive Aufrufer benutzt: das
        # `generated_at` des Registerkoerpers. Ohne ihn autorisiert der Anker niemanden,
        # und dieser Test haette dann eine Sperre gemessen statt der Sache, um die es
        # ihm geht.
        _reg = json.loads((REPO / "audit_artifacts" / "findings_register_361.json")
                          .read_text(encoding="utf-8"))
        erlaubt, _ = m._autorisierte_schluessel(REPO, "C12.2",
                                               gemessen_am=_reg.get("generated_at"))
        return erlaubt or set()

    def _run_with(self, register_obj, authorised=None):
        with tempfile.TemporaryDirectory() as td:
            art = Path(td) / "audit_artifacts"
            art.mkdir(parents=True)
            (art / "findings_register_361.json").write_text(json.dumps(register_obj))
            return self.fr.verify_and_count(
                Path(td), authorised_pubkeys=self._autorisiert() if authorised is None else authorised)

    def test_control_real_register_verifies(self):
        """Das COMMITTETE Register traegt eine Signatur, die der Anker autorisiert.

        DIESER TEST IST DIE NAHTSTELLE DER ZEREMONIE, und er sagt vor der Signatur ehrlich Nein:
        bis der Owner den 6.0.0-Registerkoerper am Mac unterschrieben hat, liegt hier noch das
        alte, vom Bauhost-Schluessel signierte 3.6.1-Register, und der Anker autorisiert diesen
        Schluessel nicht. Rot heisst hier also 'die Zeremonie ist noch nicht gelaufen' — nicht
        'der Riegel ist kaputt'. Gruen wird er mit dem assemblierten Register, keinen Schritt
        frueher.
        """
        r = self.fr.verify_and_count(REPO, authorised_pubkeys=self._autorisiert())
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(r["open_ids"], [])
        self.assertGreater(r["evaluated_count"], 0)
        self.assertTrue(str(r["source_digest"]).startswith("sha256:"))

    def test_absent_register_fails(self):
        with tempfile.TemporaryDirectory() as td:
            r = self.fr.verify_and_count(Path(td))
        self.assertIs(r["ok"], False)
        self.assertEqual(r["evaluated_count"], 0)

    def test_tampered_status_fails(self):
        reg = json.loads(self.real.read_text(encoding="utf-8"))
        reg["findings"][0]["status"] = "open"  # break a closed P0 without re-signing
        r = self._run_with(reg)
        self.assertIs(r["ok"], False)
        self.assertIn("signature", r["reason"].lower())

    def test_emptied_findings_fails(self):
        reg = json.loads(self.real.read_text(encoding="utf-8"))
        reg["findings"] = []  # a stale-zero analogue: no findings at all
        r = self._run_with(reg)
        self.assertIs(r["ok"], False)

    def test_verify_and_count_fails_closed_on_hidden_open_p0(self):
        # RT10-REG-01 wiring: a (simulated validly-signed) register that hides an open P0 behind a dangling
        # supersession must return ok=False. The private key is gitignored (absent in CI), so bypass only the
        # signature step to exercise the anomaly-FAIL path that the live key-signed reproducer confirmed.
        reg = {
            "schema": "proofbundle.findings_register.v1", "version": "3.6.1",
            "generated_at": "2026-07-18T00:00:00Z",
            "findings": [
                {"id": "X", "severity": "P0", "status": "open", "superseded_by": "DOES_NOT_EXIST"},
                {"id": "Y", "severity": "P2", "status": "closed"},
            ],
        }
        orig = self.fr._signature_ok
        self.fr._signature_ok = lambda register, authorised=None: (True, "bypassed for wiring test")
        try:
            r = self._run_with(reg)
        finally:
            self.fr._signature_ok = orig
        self.assertIs(r["ok"], False, "a hidden open P0 must fail closed, never PASS")

    def test_foreign_key_fails(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from proofbundle import canonical
        body = {k: v for k, v in json.loads(self.real.read_text(encoding="utf-8")).items()
                if k != "signature"}
        k = Ed25519PrivateKey.generate()
        pub = k.public_key().public_bytes(encoding=serialization.Encoding.Raw,
                                          format=serialization.PublicFormat.Raw)
        forged = dict(body)
        forged["signature"] = {
            "alg": "ed25519",
            "public_key_b64": base64.b64encode(pub).decode(),
            "sig_b64": base64.b64encode(k.sign(canonical.canonicalize_statement(body))).decode(),
        }
        r = self._run_with(forged)
        self.assertIs(r["ok"], False)
        # Der Grund heisst seit Teil F (2026-09-06) nicht mehr "pinned": es gibt keinen zweiten Pin
        # in diesem Modul mehr, sondern die Autorisierung aus dem Vertrauensanker. Die AUSSAGE ist
        # dieselbe geblieben — ein fremder Schluessel traegt das Register nicht —, nur ihre Quelle
        # ist jetzt eine statt zwei.
        self.assertIn(self.fr.CODE_REGISTER_UNAUTHORISED_KEY, r["reason"])


class TestResolveCurrent(unittest.TestCase):
    """Pure supersession + contradiction logic (no signature needed)."""

    def setUp(self):
        self.fr = _load("fr_rt10_b", "scripts/findings_register.py")

    def test_supersession_current_wins(self):
        findings = [
            {"id": "A", "severity": "P1", "status": "open", "superseded_by": "A2"},
            {"id": "A2", "severity": "P1", "status": "closed"},
        ]
        effective, contradictions, anomalies, superseded = self.fr._resolve_current(findings)
        self.assertNotIn("A", effective)       # superseded entry drops out (legit: A2 present)
        self.assertEqual(effective["A2"]["status"], "closed")
        self.assertEqual(contradictions, [])
        self.assertEqual(anomalies, [])
        self.assertIn("A", superseded)

    def test_contradiction_detected(self):
        findings = [
            {"id": "B", "severity": "P0", "status": "closed"},
            {"id": "B", "severity": "P0", "status": "open"},  # same id, conflicting, no supersession
        ]
        _effective, contradictions, _anomalies, _superseded = self.fr._resolve_current(findings)
        self.assertIn("B", contradictions)

    def test_a_contradiction_in_a_signed_register_is_reported_with_its_reason_and_its_id(self):
        """The whole function, not the helper (audit before 7.0.1, L5-I1-01): the population count used to answer
        first, so a register that holds one id closed and open failed as "silently excluded" and named no id."""
        from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
        from datetime import datetime, timezone  # noqa: PLC0415
        from proofbundle import canonical  # noqa: PLC0415
        sk = Ed25519PrivateKey.generate()
        pub = base64.b64encode(sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()

        def answer(statuses):
            body = {"schema": "proofbundle.findings_register.v1", "version": "7.0.1",
                    "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "findings": [{"id": i, "severity": "P0", "status": s} for i, s in statuses]}
            sig = base64.b64encode(sk.sign(canonical.canonicalize_statement(body))).decode()
            with tempfile.TemporaryDirectory() as td:
                (Path(td) / "audit_artifacts").mkdir()
                (Path(td) / "audit_artifacts" / "findings_register_361.json").write_text(
                    json.dumps(dict(body, signature={"alg": "ed25519", "public_key_b64": pub, "sig_b64": sig})))
                return self.fr.verify_and_count(Path(td), expected_version="7.0.1", authorised_pubkeys={pub})

        r = answer([("B", "closed"), ("B", "open"), ("C", "closed")])
        self.assertFalse(r["ok"])
        self.assertTrue(r["reason"].startswith("contradictory status"), r["reason"])
        self.assertEqual(r["open_ids"], ["B"])
        control = answer([("B", "closed"), ("C", "closed")])
        self.assertTrue(control["ok"], control["reason"])

    def test_dangling_supersession_is_anomaly_not_dropped(self):
        # RT10-REG-01: a dangling superseded_by (target absent) must NOT silently drop the finding.
        findings = [
            {"id": "X", "severity": "P0", "status": "open", "superseded_by": "NOPE"},
            {"id": "Y", "severity": "P2", "status": "closed"},
        ]
        effective, _c, anomalies, superseded = self.fr._resolve_current(findings)
        self.assertNotIn("X", superseded)      # not legitimately superseded
        self.assertTrue(any("X" in a for a in anomalies))

    def test_self_supersession_is_anomaly(self):
        findings = [{"id": "X", "severity": "P0", "status": "open", "superseded_by": "X"}]
        _e, _c, anomalies, superseded = self.fr._resolve_current(findings)
        self.assertNotIn("X", superseded)
        self.assertTrue(any("X" in a for a in anomalies))

    def _answer(self, findings, **extra):
        """The whole function over a register signed by an authorised key of this test."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: PLC0415
        from datetime import datetime, timezone  # noqa: PLC0415
        from proofbundle import canonical  # noqa: PLC0415
        sk = Ed25519PrivateKey.generate()
        pub = base64.b64encode(sk.public_key().public_bytes_raw()).decode()
        body = {"schema": "proofbundle.findings_register.v1", "version": "7.0.1", "findings": findings,
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **extra}
        sig = base64.b64encode(sk.sign(canonical.canonicalize_statement(body))).decode()
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "audit_artifacts").mkdir()
            (Path(td) / "audit_artifacts" / "findings_register_361.json").write_text(
                json.dumps(dict(body, signature={"alg": "ed25519", "public_key_b64": pub, "sig_b64": sig})))
            return self.fr.verify_and_count(Path(td), expected_version="7.0.1", authorised_pubkeys={pub})

    def test_an_id_that_only_looks_like_another_hides_no_open_p0(self):
        """An open P0 `X` superseded by an entry whose id reads `X` as well. ``_norm`` strips Cc and Cf; the characters
        below are of other categories (Mn, Lo, Zs inside, Ll of another script), and each made a second id of one word."""
        def pair(other):
            return [{"id": "X", "severity": "P0", "status": "open", "superseded_by": other},
                    {"id": other, "severity": "P0", "status": "closed"}]
        self.assertTrue(self._answer(pair("X-2"))["ok"], "control: an honest supersession")
        for ch in ("\ufe0f", "\u180b", "\u034f", "\u17b4", "\u115f", "\u3164", "\U000e0100", "\u0301", "\u00ad", "\u200b"):
            with self.subTest(f"U+{ord(ch):04X}"):
                self.assertIs(self._answer(pair("X" + ch))["ok"], False)
        with self.subTest("a letter of another script"):
            self.assertIs(self._answer(pair("\u0425"))["ok"], False)

    def test_an_id_is_judged_as_it_is_written_and_two_lookalikes_are_refused(self):
        """The id is read before NFKC folds it, and two ids that differ only in letter case or in what the confusables
        table of Unicode lists for visible ASCII are no two names a reviewer can tell apart."""
        def pair(one, other):
            return [{"id": one, "severity": "P0", "status": "open", "superseded_by": other},
                    {"id": other, "severity": "P0", "status": "closed"}]
        self.assertTrue(self._answer(pair("FIND-10", "FIND-20"))["ok"], "control: an honest supersession")
        for one, other in (("FIND-10", "FIND-1\u00ba"), ("FIND-10", "FIND-1O"), ("FIND-10", "FIND-l0"), ("A-l", "A-I"),
                           ("find-10", "FIND-10"), ("FORM-10", "FORM-|0"), ("form-10", "forrn-10"), ("A'-1", "A`-1"),
                           ("A''-1", 'A"-1')):
            with self.subTest(one=one, other=ascii(other)):
                self.assertIs(self._answer(pair(one, other))["ok"], False)
        with self.subTest("an id that only its folded form makes ASCII"):
            alone = [{"id": "\uff26\uff29\uff2e\uff24-10", "severity": "P3", "status": "closed"}]
            self.assertIs(self._answer(alone)["ok"], False)
        with self.subTest("a link that only its folded form makes an id of the register"):
            linked = pair("FIND-10", "FIND-20")
            linked[0]["superseded_by"] = "FIND-\uff12\uff10"
            self.assertIs(self._answer(linked)["ok"], False)

    def test_a_member_the_format_does_not_define_is_refused(self):
        closed = {"id": "Y", "severity": "P3", "status": "closed"}
        hidden = {"id": "X", "severity": "P0", "status": "open"}
        self.assertTrue(self._answer([dict(closed, note="n", title="t")])["ok"], "control: the defined members")
        for name, findings, extra in (
                ("a second findings", [closed], {"findings\u200b": [hidden]}),
                ("another list", [closed], {"open_findings": [hidden]}),
                ("a second severity", [dict(closed, **{"severity\u200b": "P0", "status\u200b": "open"})], {}),
                ("another spelling", [dict(closed, Severity="P0")], {})):
            with self.subTest(name):
                self.assertIs(self._answer(findings, **extra)["ok"], False)

    def test_non_string_id_is_anomaly(self):
        _e, _c, anomalies, _s = self.fr._resolve_current([{"id": 123, "severity": "P0", "status": "open"}])
        self.assertTrue(anomalies)

    def test_invisible_or_confusable_severity_cannot_hide_open_p0(self):
        # 6-lens gate L5-01: severity was ALLOW-by-default (anything not exactly {P0,P1} after .strip().upper()
        # was silently non-gating), and str.strip() removes neither zero-width/format chars nor confusables, so
        # an open P0 could hide behind a U+200B / fullwidth / unknown severity that renders as "P0" to a human.
        # Two defences close it: (a) NFKC + Cc/Cf folding maps an invisible/confusable severity back to its real
        # token so a hidden P0 is correctly GATED; (b) a normalized severity NOT in the known allowlist is an
        # ANOMALY (deny-by-default). Either way an open P0 can never report as 0-open.
        import json
        import tempfile
        real = Path(REPO) / "audit_artifacts" / "findings_register_361.json"
        body = {k: v for k, v in json.loads(real.read_text(encoding="utf-8")).items() if k != "signature"}
        orig = self.fr._signature_ok
        self.fr._signature_ok = lambda register, authorised=None: (True, "bypassed for wiring test")
        try:
            for hidden in ("P0​", "​P0", "​", "P0 ", "XYZ", "", "critical"):
                reg = dict(body)
                reg["findings"] = [{"id": "X", "severity": hidden, "status": "open"},
                                   {"id": "Y", "severity": "P2", "status": "closed"}]
                d = Path(tempfile.mkdtemp())
                (d / "audit_artifacts").mkdir()
                (d / "audit_artifacts/findings_register_361.json").write_text(json.dumps(reg))
                r = self.fr.verify_and_count(d)
                self.assertIs(r["ok"], False, "an open P0 hidden behind severity %r must not report 0-open" % hidden)
        finally:
            self.fr._signature_ok = orig

    def test_unknown_severity_is_anomaly_known_is_accepted(self):
        # deny-by-default at the resolve level: a truly-unknown string severity is an anomaly; every known
        # token (incl. a value that NFKC-normalizes to a known token) is accepted.
        for unknown in ("XYZ", "", "critical", "P9"):
            _e, _c, anomalies, _s = self.fr._resolve_current(
                [{"id": "X", "severity": unknown, "status": "closed"}])
            self.assertTrue(anomalies, "severity %r must be an anomaly" % unknown)
        for known in ("P0", "P1", "P2", "P3", "INFO", "Ｐ０"):  # fullwidth -> P0
            _e, _c, anomalies, _s = self.fr._resolve_current(
                [{"id": "X", "severity": known, "status": "closed"}])
            self.assertEqual(anomalies, [], "severity %r must be accepted" % known)

    def test_supersession_cycle_is_anomaly(self):
        # 6-lens gate L5-01 (P0): a supersession RING (A->B->A, or a longer loop) makes every member point to
        # a present+different id, so without cycle detection all members drop as "legit superseded" and open
        # P0s hidden in the ring vanish (ok=True, 0 open). A cycle must be an anomaly -> fail-closed.
        ring2 = [{"id": "A", "severity": "P0", "status": "open", "superseded_by": "B"},
                 {"id": "B", "severity": "P0", "status": "open", "superseded_by": "A"}]
        _e, _c, anomalies, superseded = self.fr._resolve_current(ring2)
        self.assertTrue(any("cycle" in a for a in anomalies))
        self.assertNotIn("A", superseded)
        self.assertNotIn("B", superseded)
        ring3 = [{"id": "A", "severity": "P0", "status": "open", "superseded_by": "B"},
                 {"id": "B", "severity": "P1", "status": "open", "superseded_by": "C"},
                 {"id": "C", "severity": "P0", "status": "open", "superseded_by": "A"}]
        _e, _c, anomalies3, _s = self.fr._resolve_current(ring3)
        self.assertTrue(any("cycle" in a for a in anomalies3))
        # a LINEAR terminating chain is NOT a cycle (stays legit)
        chain = [{"id": "A", "severity": "P1", "status": "open", "superseded_by": "A2"},
                 {"id": "A2", "severity": "P1", "status": "closed"}]
        _e, _c, anomalies_ok, superseded_ok = self.fr._resolve_current(chain)
        self.assertEqual(anomalies_ok, [])
        self.assertIn("A", superseded_ok)

    def test_non_string_severity_or_status_is_anomaly(self):
        # 6-lens gate: a non-string severity (e.g. the LIST ["P0"]) would slip past the {P0,P1} test and hide
        # an open P0 (str(["P0"]).upper() != "P0"); non-string severity/status must be an anomaly -> FAIL.
        for bad in ([{"id": "X", "severity": ["P0"], "status": "open"}],
                    [{"id": "X", "severity": "P0", "status": ["open"]}],
                    [{"id": "X", "severity": 0, "status": "open"}]):
            _e, _c, anomalies, _s = self.fr._resolve_current(bad)
            self.assertTrue(anomalies, bad)


if __name__ == "__main__":
    unittest.main()
