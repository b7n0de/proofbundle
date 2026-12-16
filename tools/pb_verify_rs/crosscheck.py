#!/usr/bin/env python3
"""Cross-implementation conformance harness (3.2.0 O8).

Drives the independent Rust verifier (`pb_verify_rs`, built with cargo) against fixtures that the
Python implementation produces, and asserts AGREEMENT on the core verifier properties — with NO
shared canonicalization or parser code between the two implementations:

  1. jcs-sha256-v1 content root of a signed statement (RFC 8785)  -> Rust == Python
  2. DSSE / Ed25519 signature verify over the exact PAE bytes      -> Rust OK on a Python-signed env
  3. a flipped payload byte                                         -> Rust FAIL (negative vector)
  4. a duplicate JSON key                                           -> Rust REJECT (parser-differential)
  5. RFC 6962 Merkle tree head                                      -> Rust == Python
  6. trust-pack/v0.1 root-of-trust THRESHOLD (Ed25519 leg, Finding 11) -> Rust == Python
     root_threshold_met, on both a threshold-met and a threshold-NOT-met envelope

Exit 0 iff every property agrees; non-zero (and a printed diff) on the first mismatch. Read-only:
writes only to a temp dir, no network.
"""
from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
#: WELCHE BINAERDATEI GEMESSEN WIRD, ist eine Eigenschaft des Laufs und gehoert in seine Ausgabe.
#:
#: GEMESSEN AN MIR SELBST, 10.09.2026: ich habe die RELEASE-Binaerdatei gegen eine mit korrigierter
#: JCS-Crate getauscht und zweimal dasselbe Urteil bekommen. Daraus wurde ein Befund
#: ("das Differential unterscheidet die Implementierungen nicht"), und er war falsch. In diesem
#: Baum lag eine `target/debug`-Datei vom 18.07.2026, zwei Monate alt — und die Auswahl unten
#: nimmt debug MIT VORRANG. Beide Laeufe gingen gegen dieselbe alte Datei; ich habe die falsche
#: Flaeche ersetzt und das Ergebnis als Eigenschaft des Pruefstands gelesen.
#:
#: Die Reihenfolge bleibt (debug zuerst ist beim Entwickeln richtig, weil `cargo build` ohne
#: --release dorthin schreibt). Was sich aendert: der Lauf SAGT, welche Datei er nimmt, mit
#: Aenderungszeit — und er sagt es auch, wenn beide existieren. Wer filtert, nennt die
#: Ausschussmenge; das gilt auch, wenn der Filter nur zwei Kandidaten hat.
_KANDIDATEN = [ROOT / "tools" / "pb_verify_rs" / "target" / t / "pb_verify_rs"
               for t in ("debug", "release")]
#: The binary tests/_pb_verify_rs.py pins, when set: a test that asked the seam passes it here, so the run
#: measures the bytes the seam validated and not a stale target/debug file beside them (Codex thread
#: 4217981884 on pull request 309). Without the pin, the lookup above stands.
PIN = __import__("os").environ.get("PROOFBUNDLE_PB_VERIFY_RS", "").strip()
BIN = pathlib.Path(PIN) if PIN else next((b for b in _KANDIDATEN if b.exists()), _KANDIDATEN[0])


def _binaer_herkunft() -> str:
    """Eine Zeile, die sagt WOMIT gemessen wurde — und was daneben lag, aber nicht genommen wurde."""
    import datetime  # noqa: PLC0415
    def _zeit(b: pathlib.Path) -> str:
        try:
            return datetime.datetime.fromtimestamp(
                b.stat().st_mtime, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except OSError:
            return "?"
    andere = [b for b in _KANDIDATEN if b != BIN and b.exists()]
    zeile = f"BINARY UNDER TEST: {BIN} (mtime {_zeit(BIN)}{', pinned by PROOFBUNDLE_PB_VERIFY_RS' if PIN else ''})"
    if andere:
        zeile += ("; NOT used, though present: "
                  + ", ".join(f"{b} (mtime {_zeit(b)})" for b in andere))
    return zeile

sys.path.insert(0, str(SRC))
# F1: the differential reproduces the SAME corpus in the SAME common vocabulary as the
# conformance runner and cross-format comparator — no third ad-hoc labelling here.
sys.path.insert(0, str(ROOT / "conformance"))
from common_vocabulary import compare, exit_class, expected_label, label_from_verify  # noqa: E402

# 3.5.0 WP-B: relation vectors are driven differentially through these three kinds. The Rust
# subcommand is verify-relation for the in-receipt (decision/outcome) path and verify-relation-statement
# for the standalone relation-statement/v0.1 path; the Python CLI verb is the matching one.
_RELATION_KINDS = {
    "decision_relation": ("verify-relation", "decision"),
    "outcome_relation": ("verify-relation", "outcome"),
    "relation_statement": ("verify-relation-statement", "relation-statement"),
}

#: Korpus-`kind`s, die dieses Differential BEWUSST nicht faehrt — je mit Grund, nicht stillschweigend.
#:
#: WARUM DIESE LISTE UEBERHAUPT EXISTIERT (gemessen 10.09.2026, deep gate Lauf 10, Fund
#: L1-JCS-IMPL-SPLIT-01). Die Korpus-Schleife unten war ein `if/elif/elif` OHNE `else`. Ein Fall mit
#: einer unbekannten `kind` fiel lautlos heraus: kein Vergleich, keine Meldung, `reproduced` blieb
#: stehen. Die Zahl ging exakt auf — 94 Faelle im Manifest, 57 gemeldet, und die Differenz von 37
#: verteilte sich auf genau drei ungedeckte `kind`s (agent_review_predicate 17,
#: envelope_profile_rule 10, provenance_version_status 10).
#:
#: WAS DAS GEKOSTET HAT: unter den zehn stummen `envelope_profile_rule`-Faellen lag
#: `r1-positive-control-canonical-root`, der die kanonische Wurzel NORMATIV pinnt. Der
#: ausgelieferte Rust-Verifizierer verfehlt sie (2131bd93… statt cbb19685…), weil serde_jcs 0.1.0
#: nach UTF-8-Bytes statt nach UTF-16-Code-Units sortiert. Dieses Differential hat das nicht
#: gemeldet — gemessen gab es fuer eine KONFORME und eine NICHT-konforme Binaerdatei zeichengleich
#: `CROSS-IMPL OK … 57/94`. Ein Differential, das zwei messbar verschiedene Implementierungen nicht
#: unterscheidet, misst die Implementierung nicht.
#:
#: DIE REGEL AB HIER: eine Luecke ist entweder GEFAHREN oder NAMENTLICH GENANNT. Ein `kind`, der in
#: keiner der beiden Mengen steht, BLOCKT — derselbe Schluss-Arm wie bei der Strukturschranke
#: (S78): vier Zweige ohne Sonst sind vier Zweige und ein Loch.
_NICHT_DIFFERENTIELL = {
    "agent_review_predicate": ("das agent-review-Praedikat hat im Rust-Verifizierer keine "
                               "Entsprechung; es wird vom Python-Konformanzlauf gefahren"),
    "provenance_version_status": ("der Provenance-/Versionsstatus ist eine Python-seitige "
                                  "Ableitung ohne Rust-Unterbefehl"),
    "cap1_document": ("DIESES Differential faehrt pb_verify_rs, und pb_verify_rs hat keinen "
                      "cap/1-Unterbefehl — gemessen 15.09.2026 an seiner eigenen Auskunft "
                      "(coverage-report nennt verify-dsse, verify-bundle, "
                      "verify-trust-pack-threshold, verify-relation, verify-relation-statement) "
                      "und an null Treffern fuer 'cap1' unter tools/pb_verify_rs/. "
                      "WAS DIESER EINTRAG NICHT SAGT, und eine erste Fassung sagte es faelschlich: "
                      "'kein cap/1-Leser in Rust'. Den gibt es sehr wohl, im selben Repo und seit "
                      "870a4c2 (31.08.2026): tools/cap1_unabhaengige_umsetzung/rs/, Binaer "
                      "cap1_verify_rs, dieselben neun Regeln desselben Entwurfs. Er ist der "
                      "unabhaengige Gegenleser, den 6.1.0 ueberhaupt erst mitbringt. Die Luecke "
                      "ist also NICHT 'es fehlt eine Rust-Seite', sondern 'die vorhandene Rust-"
                      "Seite ist an dieses Differential nicht angeschlossen'. Der echte Abschluss "
                      "ist der Anschluss von cap1_verify_rs, nicht ein zweiter Zweig in "
                      "pb_verify_rs; bis dahin fahren die fuenfzehn Faelle im Python-"
                      "Konformanzlauf (122/122). Nicht gedeckt heisst hier: nicht differentiell "
                      "gefahren"),
    "outcome_binding": ("the relying party's own inputs to `outcome verify` (expected audience and nonce, the "
                        "bound decision receipt under its key and expected maker, the expected executor, the "
                        "effect bytes, the evaluation time): pb_verify_rs's verify-relation takes none of them, "
                        "so there is no Rust verdict to compare; the relation-statement half of the same joint "
                        "vectors runs through verify-relation-statement above"),
    "content_root_vector": ("only the two binding vectors: they pin a verdict of the Python "
                            "content-root binding (bindingOk and the declared algorithm), not a root, "
                            "and pb_verify_rs has no subcommand for that verdict; the eight vectors "
                            "that pin a root run through its content-root subcommand above"),
}


def _run(*args: str) -> tuple[int, str]:
    p = subprocess.run([str(BIN), *args], capture_output=True, text=True)
    return p.returncode, (p.stdout or "").strip()


def _run_mit_grund(*args: str) -> tuple[int, str]:
    """Exit-Code und die GANZE Ausgabe, stdout UND stderr.

    LAUF12-L4 (P2, aus dem Verdikt): `_run` gibt nur stdout zurueck, und `fatal()` schreibt den Grund
    einer Ablehnung nach stderr. Der Budget-Vektor unten sah damit nur `code == 0` und konnte "beide
    lehnen ab" nicht von "beide lehnen aus demselben Grund ab" unterscheiden — eine Ablehnung wegen
    eines Parse-Fehlers haette denselben Vergleich bestanden."""
    p = subprocess.run([str(BIN), *args], capture_output=True, text=True)
    return p.returncode, ((p.stdout or "") + "\n" + (p.stderr or "")).strip()


def _relation_argv_common(case: dict, cdir: pathlib.Path) -> list[str]:
    argv: list[str] = []
    for rel in case.get("related", []) or []:
        argv += ["--with-related", str(cdir / rel)]
    for rp in case.get("relatedPubs", []) or []:
        argv += ["--related-pub", str(rp)]
    if case.get("policy"):
        argv += ["--policy", str(cdir / case["policy"])]
    return argv


def _decision_verification_time(receipt_path: str) -> "str | None":
    """Nachtrag 50c: a decision receipt's own ``recordedAt`` (else ``decidedAt``) as a historical
    ``--verification-time`` — the same rule as ``conformance/run_conformance.py`` since Nachtrag 49b.

    The decision corpus fixtures carry a fixed-date ``validity.expiresAt`` (2026-07-09). Since CX-02
    (Nachtrag 49b) Python folds an expired ``expiresAt`` into exit 2 against the drifting wall clock,
    while the Rust verifier does not evaluate ``expiresAt`` at all and stays VERIFIED — so the
    differential diverged on every decision case for a reason unrelated to the lineage/policy verdict it
    tests. Evaluating the Python side AS OF the receipt's own recorded instant restores the intended
    comparison (deterministic, from the signed predicate, not the clock). Only ``decision verify``
    accepts ``--verification-time``; a receipt with no usable PAST instant returns None and the wall
    clock is used, exactly as before. The gap this papers over — the Rust verifier never judging
    ``expiresAt`` — is a named open Rust item recorded only in the bundle report (see the BLOCKED vector),
    not the public RESTRISIKO; Rust freshness is post-tag."""
    from datetime import datetime, timezone  # noqa: PLC0415

    from proofbundle._wire_b64 import decode_b64  # noqa: PLC0415
    try:
        env = json.loads(pathlib.Path(receipt_path).read_text(encoding="utf-8"))
        payload = env.get("payload") if isinstance(env, dict) else None
        if not isinstance(payload, str):
            return None
        predicate = json.loads(decode_b64(payload)).get("predicate")
        if not isinstance(predicate, dict):
            return None
        stamp = predicate.get("recordedAt") or predicate.get("decidedAt")
        if not isinstance(stamp, str):
            return None
        parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed >= datetime.now(timezone.utc):
            return None
        return stamp
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _python_relation(verb: str, inp: str, pub_b64: str, common: list[str]) -> tuple[int, dict, str]:
    """Run the REAL Python CLI verify (in-process): exit code, common label, and the whole output
    (report plus stderr), which is where a case's `errorContains` marker is looked for."""
    import contextlib  # noqa: PLC0415
    import io  # noqa: PLC0415
    from proofbundle.cli import main as _cli_main  # noqa: PLC0415
    # Nachtrag 50c: pin a decision verify to the receipt's recordedAt (the Rust side, which does not
    # evaluate expiresAt, needs no such flag), so the differential is not masked by a fixed-date
    # expiresAt expiring against the wall clock since CX-02. Applied only to the Python call.
    py_common = list(common)
    if verb == "decision":
        _vt = _decision_verification_time(inp)
        if _vt is not None:
            py_common += ["--verification-time", _vt]
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = _cli_main([verb, "verify", inp, "--pub", pub_b64, "--json", *py_common])
    try:
        report = json.loads(out.getvalue())
    except ValueError:
        report = None
    return rc, label_from_verify(rc, report), out.getvalue() + err.getvalue()


def marker_befunde(marker: str, py_blob: str, rust_blob: str) -> list[str]:
    """What is wrong with a declared `errorContains` marker, per side; empty when both carry it.

    Its own function so the rule is testable without a Rust build: the check that closes S32 is a
    check on the checker, and a check nobody can make fail is not one."""
    befunde = []
    if marker not in py_blob:
        befunde.append(f"errorContains {marker!r} is not in the Python output")
    if marker not in rust_blob:
        befunde.append(f"errorContains {marker!r} is not in the Rust output — exit class and "
                       f"lineage may agree, the reason does not: {rust_blob.strip()[:200]!r}")
    return befunde


def _python_relation_label(verb: str, inp: str, pub_b64: str, common: list[str]) -> tuple[int, dict]:
    """Run the REAL Python CLI verify (in-process) and project its --json output onto the common
    label. This makes the relation differential a genuine Python<->Rust comparison, not merely
    Rust-vs-declared-expectation."""
    rc, label, _ = _python_relation(verb, inp, pub_b64, common)
    return rc, label


def _crit_bundle_differential(tmp: pathlib.Path) -> list[str]:
    """Nachtrag 50b: Python and Rust verify-bundle must AGREE on an un-understood JWS `crit` header.

    Builds a genuine eval bundle carrying an sd_jwt_vc, then a variant whose issuer protected header
    adds `crit:["future"]` (re-signed with the same test key, so only the header differs). After
    Nachtrag 50/50b both verifiers reject the crit variant (exit class != VERIFIED) and both VERIFY the
    control. A disagreement — e.g. Rust VERIFIED while Python rejects — is a hard failure. Returns the
    list of failures (empty when both sides agree on both vectors)."""
    import base64  # noqa: PLC0415
    import contextlib  # noqa: PLC0415
    import io  # noqa: PLC0415
    import json as _json  # noqa: PLC0415

    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: PLC0415

    from proofbundle import generate_signer  # noqa: PLC0415
    from proofbundle._wire_b64 import decode_b64, decode_b64url  # noqa: PLC0415
    from proofbundle.cli import main as _cli_main  # noqa: PLC0415
    from proofbundle.evalclaim import build_eval_claim, emit_eval_receipt  # noqa: PLC0415
    from proofbundle.sdjwt_issue import issue_sd_jwt  # noqa: PLC0415

    def _raw(k):
        return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def _b64u(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

    def _b64u_dec(s):
        return decode_b64url(s)

    def _resign_issuer_crit(compact, signer):
        issuer_jws, sep, rest = compact.partition("~")
        h_b64, p_b64, _ = issuer_jws.split(".")
        header = _json.loads(_b64u_dec(h_b64))
        header["crit"] = ["future"]
        header["future"] = True
        new_h = _b64u(_json.dumps(header).encode())
        si = (new_h + "." + p_b64).encode("ascii")
        return new_h + "." + p_b64 + "." + _b64u(signer.sign(si)) + sep + rest

    def _py_exit(path):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            return _cli_main(["verify", "--json", str(path)])

    signer = generate_signer()
    ev_claim, _ = build_eval_claim(
        suite="safety", suite_version="1", metric="acc", comparator=">=", threshold="0.8",
        score="0.9", n=100, model_id="m", dataset_id="d", issuer="placeholder",
        timestamp="2026-07-09T10:00:00Z", assurance_level="reproduced")
    plain = emit_eval_receipt(ev_claim, signer)
    root = (plain.get("merkle") or {}).get("root_b64")
    sd_claim = _json.loads(decode_b64(plain["payload_b64"]))
    # No holder key, so no `cnf`: the Rust sd_jwt slice fail-closes on ANY cnf-bound credential (its
    # KB-JWT proof-of-possession check is a pending slice), which would reject a cnf credential for a
    # reason OTHER than crit and spoil the control. A plain issuer SD-JWT isolates the crit decision on
    # both sides: the control then VERIFIES on both, so the crit variant's rejection is attributable to
    # crit alone.
    compact = issue_sd_jwt(sd_claim, signer, root_b64=root, exact_score="0.9")
    pub_b64 = base64.b64encode(_raw(signer)).decode("ascii")

    cdir = tmp / "crit_differential"
    cdir.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []
    # control (no crit) — both VERIFY
    ctrl = emit_eval_receipt(ev_claim, signer, sd_jwt={"compact": compact, "issuer_public_key_b64": pub_b64})
    ctrl_path = cdir / "control.json"
    ctrl_path.write_text(_json.dumps(ctrl), encoding="utf-8")
    py_c, rust_c = _py_exit(ctrl_path), _run("verify-bundle", str(ctrl_path))[0]
    if exit_class(py_c) != "VERIFIED" or exit_class(rust_c) != "VERIFIED":
        failures.append(f"crit differential control-no-crit: python {exit_class(py_c)} (exit {py_c}), "
                        f"rust {exit_class(rust_c)} (exit {rust_c}) — both must VERIFY")
    # crit variant — both REJECT and agree
    bad_compact = _resign_issuer_crit(compact, signer)
    bad = emit_eval_receipt(ev_claim, signer, sd_jwt={"compact": bad_compact, "issuer_public_key_b64": pub_b64})
    bad_path = cdir / "crit_unknown.json"
    bad_path.write_text(_json.dumps(bad), encoding="utf-8")
    py_b, rust_b = _py_exit(bad_path), _run("verify-bundle", str(bad_path))[0]
    if exit_class(py_b) == "VERIFIED" or exit_class(rust_b) == "VERIFIED":
        failures.append(f"crit differential crit-unknown: python {exit_class(py_b)} (exit {py_b}), "
                        f"rust {exit_class(rust_b)} (exit {rust_b}) — an un-understood crit must be "
                        f"rejected by BOTH (RFC 7515 §4.1.11)")
    if exit_class(py_b) != exit_class(rust_b):
        failures.append(f"crit differential crit-unknown: Python!=Rust exit class "
                        f"({exit_class(py_b)} vs {exit_class(rust_b)})")
    return failures


def main() -> int:
    if not BIN.exists():
        print(f"FAIL: rust binary not built ({BIN}) — run `cargo build` in tools/pb_verify_rs first")
        return 2
    # VOR der Messung, nicht erst im Erfolgsfall: ein Lauf, der scheitert, muss genauso sagen,
    # womit er gescheitert ist.
    print(_binaer_herkunft())

    from datetime import datetime, timedelta, timezone

    from proofbundle import canonical
    from proofbundle.emit import generate_signer
    from proofbundle.outcome import build_outcome_statement, emit_outcome_receipt
    from proofbundle.trust_pack import sign_trust_pack, verify_trust_pack

    #: Der in-toto-Statement-Payloadtyp, unter dem dieses Projekt signiert.
    INTOTO_PT = "application/vnd.in-toto+json"
    failures: list[str] = []
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="pb_crosscheck_"))

    pred = {
        "schemaVersion": "0.1.0", "outcomeId": "o-crosscheck",
        "decisionRef": {"sha256": "a" * 64}, "executor": {"id": "exec:1", "keyId": "k"},
        "requestedActionDigest": {"sha256": "c" * 64}, "status": "executed",
        "performedAt": "2026-07-14T10:00:00Z", "effectDigest": {"sha256": "c" * 64},
    }
    sk = generate_signer()
    pub = base64.b64encode(sk.public_key().public_bytes_raw()).decode()

    # (1) content root
    stmt = build_outcome_statement(pred)
    stmt_bytes = canonical.canonicalize_statement(stmt)
    (tmp / "stmt.json").write_bytes(stmt_bytes)
    py_root = hashlib.sha256(stmt_bytes).hexdigest()
    _, rust_root = _run("content-root", str(tmp / "stmt.json"))
    if rust_root != py_root:
        failures.append(f"content-root mismatch: py={py_root} rust={rust_root}")

    # (2) real DSSE verify
    env = emit_outcome_receipt(pred, sk)
    (tmp / "env.json").write_text(json.dumps(env))
    code, out = _run("verify-dsse", str(tmp / "env.json"), pub)
    if not (code == 0 and out == "OK"):
        failures.append(f"real DSSE verify should be OK/exit0, got {out}/exit{code}")

    # (3) tampered payload -> FAIL
    from proofbundle._wire_b64 import decode_b64_either  # noqa: PLC0415
    # LAUF11-L2: DSSE-Feld -> der DSSE-Decoder (beide Alphabete, gepolstert, kanonisch).
    body = json.loads(decode_b64_either(env["payload"]))
    body["predicate"]["outcomeId"] = "EVIL"
    env_t = dict(env)
    env_t["payload"] = base64.b64encode(json.dumps(body).encode()).decode()
    (tmp / "env_t.json").write_text(json.dumps(env_t))
    code, out = _run("verify-dsse", str(tmp / "env_t.json"), pub)
    if not (code == 1 and out == "FAIL"):
        failures.append(f"tampered payload should FAIL/exit1, got {out}/exit{code}")

    # (4) duplicate JSON key -> REJECT
    (tmp / "dup.json").write_text('{"a":1,"a":2}')
    code, out = _run("strict-parse", str(tmp / "dup.json"))
    if not (code == 1 and out.startswith("REJECT")):
        failures.append(f"duplicate key should REJECT/exit1, got {out}/exit{code}")

    # (4b) LAUF11-L4: DIE BUDGET-ACHSE, der negative Vektor, der in Lauf 11 fehlte.
    #
    # WARUM ER FEHLTE UND WAS ES KOSTETE: dieser Kreuzvergleich prueft, worueber er Vektoren hat.
    # Fuer die Ressourcenschranken hatte er keine — und genau dort liefen die beiden
    # Implementierungen auseinander, ohne dass hier etwas aufgefallen waere. Gemessen in Lauf 11:
    # ein echtes, kanonisches, GUELTIG SIGNIERTES DSSE-Ziel mit einem Feld ueber 1 MB liess Python
    # mit exit 2 abbrechen ("verification budget exceeded: string_len = 1333724 > limit 1000000"),
    # waehrend der Rust-Verifizierer exit 0 und {"lineage":"VERIFIED"} meldete. Der Kreuzvergleich
    # meldete in derselben Runde CROSS-IMPL OK.
    #
    # DIE KLASSE, dritte Auspraegung an dieser Flaeche: ein Kreuzvergleich ohne Vektor fuer eine
    # Flaeche SCHWEIGT ueber sie — und sein Schweigen liest sich wie Uebereinstimmung. Der Vektor
    # unten ist der Unterschied zwischen "die Flaechen stimmen ueberein" und "die Flaechen, die ich
    # kenne, stimmen ueberein".
    #
    # Zwei Haelften, weil zwei Dinge auseinanderlaufen koennen: die WIRKUNG (weist derselbe Fall
    # beide ab?) und die ZAHL (haben beide dieselbe Schranke?). Die erste ohne die zweite ginge
    # gruen, solange irgendeine Schranke greift, auch eine andere.
    from proofbundle.budget import DEFAULT_BUDGET  # noqa: PLC0415
    from proofbundle._wire_b64 import decode_b64  # noqa: PLC0415
    from proofbundle.dsse import verify_envelope as _verify_env  # noqa: PLC0415

    # Das DSSE-Primitiv direkt, nicht ueber ein Predicate: `emit_outcome_receipt` weist ein
    # unbekanntes Feld schon am Schema ab (additionalProperties:false), und dann traegt der Vektor
    # gar kein Feld ueber der Schranke mehr — er pruefte die Schema-Schicht statt der Budget-Achse.
    # Genau dieselbe Verwechslung wie beim `canonicalize_refuses`-Zweig weiter unten: eine
    # Erwartung auf den falschen Pruefpfad gelegt.
    gross = {"a": 1, "ueberDerSchranke": "x" * (DEFAULT_BUDGET.string_len + 1)}
    # BUILT WITHOUT THE PRODUCER (deep gate 6.6.0, Z7): since 6.6.0 `sign_envelope` reads the envelope as its verifier
    # does before it signs, and refuses exactly this vector. Both verifiers must still receive it; an attacker does not
    # build it with our producer. The same PAE, the same base64 and the same keyid as `sign_envelope`.
    from proofbundle.dsse import _default_keyid as _keyid_von, pae as _pae  # noqa: PLC0415
    _roh = json.dumps(gross).encode()
    _sig = base64.b64encode(sk.sign(_pae(INTOTO_PT, _roh))).decode("ascii")
    _eintrag = {"keyid": _keyid_von(sk), "sig": _sig} if _keyid_von(sk) else {"sig": _sig}
    env_b = {"payload": base64.b64encode(_roh).decode("ascii"), "payloadType": INTOTO_PT,
             "signatures": [_eintrag]}
    (tmp / "env_budget.json").write_text(json.dumps(env_b))
    try:
        # LAUF11-L2, MEIN EIGENER RUECKFALL: diese Zeile entstand BEIM Bau des L4-Vektors und
        # rief wieder den stdlib-Dekoder — genau die Klasse, die derselbe Commit schliesst.
        # Der Riegel hat sie gefangen, nicht ich.
        py_budget_ok = bool(_verify_env(env_b, decode_b64(pub)))
    except Exception as exc:  # noqa: BLE001 — eine typisierte Abweisung IST das Urteil
        py_budget_ok, py_budget_grund = False, f"{type(exc).__name__}: {exc}"
    else:
        py_budget_grund = "accepted"
    code, out = _run_mit_grund("verify-dsse", str(tmp / "env_budget.json"), pub)
    rust_budget_ok = code == 0
    if py_budget_ok != rust_budget_ok:
        failures.append(
            f"budget axis: python_ok={py_budget_ok} ({py_budget_grund}) but rust exit={code} "
            f"({out}) — one verifier accepts a target the other refuses to even parse; the "
            f"independent instance is then not a second opinion but a second door")
    elif "budget" not in out.lower():
        # LAUF12-L4: gleiches Urteil, anderer Grund, ist keine Uebereinstimmung.
        failures.append(f"budget axis (string_len): rust refuses, but not for the budget: {out!r}")
    if py_budget_ok:
        failures.append(f"budget fixture bug: python should refuse a field over string_len, "
                        f"got {py_budget_grund}")
    # EHRLICH BENANNT (LAUF12-L4, Verdikt): der Vektor oben reisst `string_len` ueber das AEUSSERE
    # Base64-Feld — 1.333.380 ist die Laenge von `payload`, nicht des inneren Strings. Das ist fuer
    # DSSE richtig so (SPEC.md: der Payload ist opak, er wird nie geparst), aber es heisst: der Vektor
    # prueft die Huelle, und die Erfolgszeile unten sagt genau das.

    # (4c) LAUF12-L1 F1 (P0, ausgefuehrt): die `signatures`-Achse. Lauf 12 fuhr ein gueltig
    # signiertes Ziel plus 600 Muell-Eintraege: Python fail-closed ("signatures = 601 > limit 512"),
    # Rust OK/exit 0 — dasselbe Muster wie Lauf 11 auf string_len, eine Achse weiter. Eine
    # Nachbildung, die nur die beim ersten Fund gemessenen Achsen kennt, ist selbst eine Stichprobe.
    env_s = dict(env)
    env_s["signatures"] = list(env["signatures"]) + [{"sig": "AA=="}] * DEFAULT_BUDGET.signatures
    (tmp / "env_signatures.json").write_text(json.dumps(env_s))
    try:
        py_sig_ok = bool(_verify_env(env_s, decode_b64(pub)))
        py_sig_grund = "accepted"
    except Exception as exc:  # noqa: BLE001
        py_sig_ok, py_sig_grund = False, f"{type(exc).__name__}: {exc}"
    code, out = _run_mit_grund("verify-dsse", str(tmp / "env_signatures.json"), pub)
    if py_sig_ok:
        failures.append(f"budget fixture bug (signatures): python accepted "
                        f"{len(env_s['signatures'])} signatures: {py_sig_grund}")
    if code == 0:
        failures.append(f"budget axis (signatures): python refuses ({py_sig_grund}) but rust "
                        f"verifies exit 0 — the P0 of Lauf 12, still open")
    elif "signatures" not in out.lower():
        failures.append(f"budget axis (signatures): rust refuses, but not on the signatures axis: {out!r}")

    # (4d) LAUF12-L1 F2 (P0, ausgefuehrt): die `witnesses`-Achse auf dem Trust-Pack-Pfad. 300
    # root-keyIds (Limit 256): Python structure_ok=false, Rust root_threshold_met=true.
    from proofbundle.dsse import pae as _pae  # noqa: PLC0415
    from proofbundle.trust_pack import INTOTO_STATEMENT_PAYLOAD_TYPE as _ITT  # noqa: PLC0415
    from proofbundle.trust_pack import _rfc8785_bytes as _jcs  # noqa: PLC0415
    from proofbundle.trust_pack import STATEMENT_TYPE as _STT  # noqa: PLC0415
    from proofbundle.trust_pack import TRUST_PACK_PREDICATE_TYPE as _TPT  # noqa: PLC0415
    from proofbundle.trust_pack import verify_trust_pack as _verify_tp  # noqa: PLC0415
    _w = DEFAULT_BUDGET.witnesses + 1
    # 257 VERSCHIEDENE Schluessel, von Hand signiert: `sign_trust_pack` weist das Pack selbst ab
    # (Budget + Sybil), die Referenz kann den Vektor also nicht erzeugen — nur pruefen.
    _signer_w = [generate_signer() for _ in range(_w)]
    _pub_w = {f"w{i}": base64.b64encode(s.public_key().public_bytes_raw()).decode()
              for i, s in enumerate(_signer_w)}
    _exp = (datetime.now(timezone.utc) + timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _pred_w = {
        "schemaVersion": "0.1.0", "trustPackId": "tp-witnesses", "version": 1,
        "expires": _exp, "prevVersionDigest": None,
        "roles": {"root": {"keyIds": list(_pub_w), "threshold": 2}},
        "keys": {kid: {"publicKey": pk} for kid, pk in _pub_w.items()},
        "nonClaims": ["budget vector: more root keyIds than the witnesses budget admits"],
    }
    _stmt_w = {"_type": _STT,
               "subject": [{"name": "trust-pack:tp-witnesses:v1",
                            "digest": {"sha256": hashlib.sha256(_jcs(_pred_w)).hexdigest()}}],
               "predicateType": _TPT, "predicate": _pred_w}   # build_trust_pack_statement validiert und wirft
    _body_w = _jcs(_stmt_w)
    _msg_w = _pae(_ITT, _body_w)
    _env_w = {"payload": base64.b64encode(_body_w).decode("ascii"), "payloadType": _ITT,
              "signatures": [{"keyid": f"w{i}", "sig": base64.b64encode(_signer_w[i].sign(_msg_w)).decode("ascii")}
                             for i in (0, 1)]}
    (tmp / "tp_witnesses.json").write_text(json.dumps(_env_w))
    try:
        _py_w = _verify_tp(_env_w)
        py_w_ok = bool(_py_w.get("root_threshold_met")) and bool(_py_w.get("structure_ok", True))
        py_w_grund = "; ".join(map(str, (_py_w.get("detail") or [])[:2])) or str(_py_w)[:160]
    except Exception as exc:  # noqa: BLE001
        py_w_ok, py_w_grund = False, f"{type(exc).__name__}: {exc}"
    code, out = _run_mit_grund("verify-trust-pack-threshold", str(tmp / "tp_witnesses.json"))
    if py_w_ok:
        failures.append(f"budget fixture bug (witnesses): python accepted {_w} root keyIds: {py_w_grund}")
    if code == 0:
        failures.append(f"budget axis (witnesses): python refuses ({py_w_grund}) but rust reports "
                        f"root_threshold_met=true — the second P0 of Lauf 12, still open")
    elif "witnesses" not in out.lower():
        failures.append(f"budget axis (witnesses): rust refuses, but not on the witnesses axis: {out!r}")

    # (4e) Lauf 13, Gegenlesung un_turbov1 Stelle 6 (P1, ausgefuehrt): ein EINSAMES Surrogat. Python
    # `json` nahm `"\\ud800"` als ein Zeichen und verify_envelope verifizierte den Umschlag, Rust
    # (serde_json) wies ihn beim Parsen ab — dieselbe Datei, zwei Urteile, die Akzeptanz-Achse.
    from proofbundle._strict_json import loads_strict as _loads_strict  # noqa: PLC0415
    _sur = b'{"a":"\\ud800"}'
    (tmp / "surrogat.json").write_bytes(_sur)
    try:
        _loads_strict(_sur)
        failures.append("lone surrogate: python accepts a lone surrogate code point — Rust refuses it at parse time")
    except Exception:  # noqa: BLE001 — die typisierte Abweisung ist das erwartete Urteil
        pass
    code, out = _run_mit_grund("strict-parse", str(tmp / "surrogat.json"))
    if code == 0:
        failures.append("lone surrogate: rust accepts a lone surrogate code point — Python refuses it")
    _paar = b'{"a":"\\ud83d\\ude00"}'
    (tmp / "paar.json").write_bytes(_paar)
    try:
        _loads_strict(_paar)
    except Exception as exc:  # noqa: BLE001
        failures.append(f"surrogate pair: python refuses a VALID pair: {exc}")
    code, out = _run_mit_grund("strict-parse", str(tmp / "paar.json"))
    if code != 0:
        failures.append(f"surrogate pair: rust refuses a VALID pair: {out!r}")

    # (4f) Lauf 13, Linse L4 F1 (P0 unter der alten Regel; Owner 11.09.: kommt in denselben Kopf vor Lauf 14):
    # eine Policy mit Tippfehler im Top-Level-Schluessel ("relatoins") — Python load_policy exit 2
    # fail-closed, Rust ignorierte die ganze Policy und verifizierte mit exit 0. Beide muessen sie
    # VERWEIGERN, mit dem Grund "unknown field".
    _fall = ROOT / "conformance" / "relation" / "statement-supersedes-verified-blocked"
    if (_fall / "case.json").is_file():
        _case = json.loads((_fall / "case.json").read_text(encoding="utf-8"))
        _pub = (_fall / "pub.b64").read_text(encoding="utf-8").strip()
        _pol = json.loads((_fall / "policy.json").read_text(encoding="utf-8"))
        _pol["relatoins"] = _pol.pop("relations")
        (tmp / "policy_typo.json").write_text(json.dumps(_pol))
        _common = _relation_argv_common(_case, _fall)
        _common[_common.index("--policy") + 1] = str(tmp / "policy_typo.json")
        _py_rc, _ = _python_relation_label("relation-statement", str(_fall / "receipt.json"), _pub, _common)
        _rs_rc, _rs_out = _run_mit_grund("verify-relation-statement", str(_fall / "receipt.json"), _pub, *_common)
        if _py_rc != 2:
            failures.append(f"policy typo: python exit {_py_rc}, expected 2 (fail-closed unknown field)")
        if _rs_rc == 0:
            failures.append("policy typo: rust verifies with exit 0 — the policy was silently ignored (Lauf 13 L4 F1)")
        elif "unknown field" not in _rs_out.lower():
            failures.append(f"policy typo: rust refuses, but not for the unknown field: {_rs_out!r}")
        # Pflichtfeld fehlt (policy_id) — ebenfalls beide exit 2
        _pol2 = json.loads((_fall / "policy.json").read_text(encoding="utf-8"))
        _pol2.pop("policy_id")
        (tmp / "policy_ohne_id.json").write_text(json.dumps(_pol2))
        _common[_common.index("--policy") + 1] = str(tmp / "policy_ohne_id.json")
        _py_rc2, _ = _python_relation_label("relation-statement", str(_fall / "receipt.json"), _pub, _common)
        _rs_rc2, _rs_out2 = _run_mit_grund("verify-relation-statement", str(_fall / "receipt.json"), _pub, *_common)
        if _py_rc2 != 2 or _rs_rc2 != 2:
            failures.append(f"policy without policy_id: python exit {_py_rc2}, rust exit {_rs_rc2} — expected 2 in both")

    # (4g) S106 (6.2.0 E1): AN EMPTY CONTAINER IS MALFORMED, on both sides. Python
    # `dsse.verify_envelope` and `trust_pack.verify_trust_pack` refuse `signatures: []` as
    # "must be a non-empty list"; Rust ran zero elements through its loop to "not verified"
    # (exit 1) or "threshold not met". Measured 2026-09-25 at four surfaces; three of them are
    # held here differentially, each with its reason, not only with its exit.
    _LEER = "must be a non-empty list"
    env_leer = dict(env, signatures=[])
    (tmp / "env_leer.json").write_text(json.dumps(env_leer))
    try:
        _verify_env(env_leer, decode_b64(pub))
        py_leer = "accepted"
    except Exception as exc:  # noqa: BLE001 — the typed refusal is the verdict
        py_leer = f"{type(exc).__name__}: {exc}"
    code, out = _run_mit_grund("verify-dsse", str(tmp / "env_leer.json"), pub)
    if _LEER not in py_leer:
        failures.append(f"empty signatures fixture bug: python did not refuse as malformed: {py_leer}")
    if code != 2 or _LEER not in out:
        failures.append(f"empty signatures (verify-dsse): python refuses as malformed ({py_leer}), "
                        f"rust exit {code}: {out!r}")
    tp_leer = {"payloadType": INTOTO_PT, "payload": env["payload"], "signatures": []}
    (tmp / "tp_leer.json").write_text(json.dumps(tp_leer))
    _py_tp = _verify_tp(tp_leer)
    code, out = _run_mit_grund("verify-trust-pack-threshold", str(tmp / "tp_leer.json"))
    if _py_tp.get("structure_ok") is not False or not any(_LEER in str(x) for x in _py_tp.get("errors", [])):
        failures.append(f"empty signatures fixture bug (trust pack): python {_py_tp.get('errors')}")
    if code != 2 or _LEER not in out:
        failures.append(f"empty signatures (trust pack): python malformed, rust exit {code}: {out!r} "
                        f"-- a threshold verdict over an envelope Python refuses to read")
    _fall_r = ROOT / "conformance" / "relation" / "statement-supersedes-verified-blocked"
    if (_fall_r / "case.json").is_file():
        _case_r = json.loads((_fall_r / "case.json").read_text(encoding="utf-8"))
        _pub_r = (_fall_r / "pub.b64").read_text(encoding="utf-8").strip()
        _rel = (_case_r.get("related") or [None])[0]
        if _rel:
            _renv = json.loads((_fall_r / _rel).read_text(encoding="utf-8"))
            _renv["signatures"] = []
            (tmp / "rel_leer.json").write_text(json.dumps(_renv))
            _common_r = ["--with-related", str(tmp / "rel_leer.json")]
            _py_rc_r, _, _py_blob_r = _python_relation("relation-statement", str(_fall_r / "receipt.json"),
                                                       _pub_r, _common_r)
            _rs_rc_r, _rs_out_r = _run_mit_grund("verify-relation-statement", str(_fall_r / "receipt.json"),
                                                 _pub_r, *_common_r)
            if (_py_rc_r, _rs_rc_r) != (2, 2) or "cannot read --with-related" not in _rs_out_r \
                    or _LEER not in _rs_out_r or _LEER not in _py_blob_r:
                failures.append(f"empty signatures (attached target): python exit {_py_rc_r}, rust exit "
                                f"{_rs_rc_r}: {_rs_out_r[:200]!r} -- both must refuse to read it, with the reason")

        # (4h) PR 272, Codex round one: the per-target KEY is not the envelope. Bytes that decode but
        # are no Ed25519 key leave the target attached-but-unverified in Python (`verify_ed25519`
        # returns False); only text that is not base64 is a usage error, "cannot decode --related-pub".
        # The first S106 fold turned every key error into "cannot read --with-related".
        if _rel:
            _common_k = ["--with-related", str(_fall_r / _rel), "--policy", str(_fall_r / _case_r["policy"])]
            for _name_k, _rp_k in (("one-byte key", "AA=="), ("key that is not base64", "@@@@")):
                _argv_k = [*_common_k, "--related-pub", _rp_k]
                _py_rc_k, _py_label_k, _py_blob_k = _python_relation(
                    "relation-statement", str(_fall_r / "receipt.json"), _pub_r, _argv_k)
                _rs_rc_k, _rs_out_k = _run_mit_grund(
                    "verify-relation-statement", str(_fall_r / "receipt.json"), _pub_r, *_argv_k)
                try:
                    _rs_lineage_k = json.loads(_rs_out_k.splitlines()[0]).get("lineage")
                except (ValueError, IndexError, AttributeError):
                    _rs_lineage_k = None
                if _rp_k == "AA==":
                    _gleich = (_py_rc_k == _rs_rc_k and _py_label_k.get("lineage") == _rs_lineage_k
                               and _py_label_k.get("lineage") is not None
                               and "cannot read --with-related" not in _rs_out_k)
                else:
                    _gleich = (_py_rc_k == _rs_rc_k == 2 and "cannot decode --related-pub" in _py_blob_k
                               and "cannot decode --related-pub" in _rs_out_k)
                if not _gleich:
                    failures.append(f"{_name_k} (attached target): python exit {_py_rc_k} lineage "
                                    f"{_py_label_k.get('lineage')}, rust exit {_rs_rc_k}: {_rs_out_k[:200]!r}")

    # (4i) B22 at all three relation surfaces (deep gate 6.6.0 at d8881edc; Codex thread on pull request 519, P1).
    # Python fails the requested lineage check for an attached target that did not verify under its key, also where
    # no edge names it: `decision verify` since B22, `outcome verify` and `relation-statement verify` since the fix of
    # finding Z4. `pb_verify_rs` judged only a target that an edge names, so the same bytes gave exit 0 there and
    # exit 2 here. Each base case passes in both without the extra target, the control that lets this vector fail;
    # with a foreign target that no edge names, both must exit 2 and name the reason.
    _fremd = ROOT / "conformance" / "relation" / "target-subject-missing" / "related_r0.json"
    _B22 = "relation:target_verification_failed"
    for _name_b, _verb_b, _sub_b in (("declared-supersedes-verified", "decision", "verify-relation"),
                                     ("outcome-declared-supersedes-verified", "outcome", "verify-relation"),
                                     ("statement-supersedes-verified", "relation-statement",
                                      "verify-relation-statement")):
        _fall_b = ROOT / "conformance" / "relation" / _name_b
        if not ((_fall_b / "case.json").is_file() and _fremd.is_file()):
            failures.append(f"B22 vector: {_name_b} or the foreign target is missing from the corpus")
            continue
        _case_b = _loads_strict((_fall_b / "case.json").read_bytes())
        _pub_b = (_fall_b / _case_b["pub"]).read_text(encoding="utf-8").strip()
        _in_b = str(_fall_b / _case_b["input"])
        _common_b = _relation_argv_common(_case_b, _fall_b)
        _py_0, _, _ = _python_relation(_verb_b, _in_b, _pub_b, _common_b)
        _rs_0, _ = _run_mit_grund(_sub_b, _in_b, _pub_b, *_common_b)
        if (_py_0, _rs_0) != (0, 0):
            failures.append(f"B22 control {_name_b}: python exit {_py_0}, rust exit {_rs_0}, expected 0 in both")
            continue
        _argv_b = [*_common_b, "--with-related", str(_fremd)]
        _py_b, _, _py_blob_b = _python_relation(_verb_b, _in_b, _pub_b, _argv_b)
        _rs_b, _rs_out_b = _run_mit_grund(_sub_b, _in_b, _pub_b, *_argv_b)
        if (_py_b, _rs_b) != (2, 2) or _B22 not in _py_blob_b or _B22 not in _rs_out_b:
            failures.append(f"B22 {_name_b} with a foreign target that no edge names: python exit {_py_b}, rust "
                            f"exit {_rs_b}: {_rs_out_b[:200]!r} -- both must exit 2 and name {_B22}")

    # (4j) THE PRIMARY PAYLOAD AT BOTH RELATION SURFACES (deep gate 6.6.0 at c3472f6f, lens L6, finding Z11, P1).
    # Python refuses a primary statement that is not its own RFC 8785 serialization, and a relation statement without
    # a required member or with one of the wrong form; `pb_verify_rs` parsed the primary payload without the JCS
    # comparison and checked only the allowed keys, so the same bytes gave exit 0 there and exit 2 here. Each surface
    # has its control: the canonical form passes in both, which lets every mutant below fail.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _Ed  # noqa: PLC0415
    from proofbundle.decision import emit_decision_receipt as _emit_decision  # noqa: PLC0415
    from proofbundle.dsse import pae as _pae  # noqa: PLC0415
    from proofbundle.relation_statement import RELATION_STATEMENT_PREDICATE_TYPE as _RS_TYP  # noqa: PLC0415
    _sk_j = _Ed.from_private_bytes(b"\x06" * 32)
    _pub_j = base64.b64encode(_sk_j.public_key().public_bytes_raw()).decode("ascii")

    def _umschlag_j(body: bytes, name: str) -> str:
        # Built by hand, as the block above builds envelopes past a producer: `sign_envelope` would sign a
        # non-canonical body as well, but the vector must not depend on what a producer accepts.
        _env = {"payload": base64.b64encode(body).decode("ascii"), "payloadType": INTOTO_PT,
                "signatures": [{"sig": base64.b64encode(_sk_j.sign(_pae(INTOTO_PT, body))).decode("ascii")}]}
        _pfad = tmp / f"z11_{name}.json"
        _pfad.write_text(json.dumps(_env), encoding="utf-8")
        return str(_pfad)

    def _rs_aussage(praedikat: dict) -> dict:
        return {"_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "relation",
                             "digest": {"sha256": hashlib.sha256(canonical.canonicalize_statement(praedikat)).hexdigest()}}],
                "predicateType": _RS_TYP, "predicate": praedikat}

    _rs_gut = {"schemaVersion": "0.1.0", "statementId": "urn:test:relation",
               "relationships": [{"relation": "supersedes",
                                  "targetReceiptDigest": {"digestAlgorithm": "jcs-sha256-v1", "digest": "0" * 64}}]}
    _ohne = lambda k: {x: y for x, y in _rs_gut.items() if x != k}  # noqa: E731
    _z11 = [("relation-statement", "verify-relation-statement", "canonical", canonical.canonicalize_statement(_rs_aussage(_rs_gut)), 0)]
    _z11.append(("relation-statement", "verify-relation-statement", "trailing-newline",
                 canonical.canonicalize_statement(_rs_aussage(_rs_gut)) + b"\n", 2))
    for _k in ("schemaVersion", "statementId"):
        _z11.append(("relation-statement", "verify-relation-statement", f"missing-{_k}",
                     canonical.canonicalize_statement(_rs_aussage(_ohne(_k))), 2))
    for _name_j, _wert_j in (("schemaVersion-0.2.0", {"schemaVersion": "0.2.0"}),
                             ("schemaVersion-0.1.", {"schemaVersion": "0.1."}),
                             ("schemaVersion-number", {"schemaVersion": 1}),
                             ("statementId-empty", {"statementId": ""}),
                             ("statementId-number", {"statementId": 7})):
        _z11.append(("relation-statement", "verify-relation-statement", _name_j,
                     canonical.canonicalize_statement(_rs_aussage({**_rs_gut, **_wert_j})), 2))
    _code_j, _text_j = 0, ""
    try:
        import contextlib as _cl  # noqa: PLC0415
        import io as _io  # noqa: PLC0415
        from proofbundle.cli import main as _cli_j  # noqa: PLC0415
        _o = _io.StringIO()
        with _cl.redirect_stdout(_o), _cl.redirect_stderr(_io.StringIO()):
            _code_j = _cli_j(["decision", "init"])
        _dp = _loads_strict(_o.getvalue().encode("utf-8"))
        _dp["decisionMaker"]["version"] = {"proofbundle": "crosscheck"}
        from proofbundle.dsse import load_payload as _nutzlast  # noqa: PLC0415
        _d_body = _nutzlast(_emit_decision(_dp, _sk_j))
        _z11.append(("decision", "verify-relation", "decision-canonical", _d_body, 0))
        _z11.append(("decision", "verify-relation", "decision-trailing-newline", _d_body + b"\n", 2))
    except Exception as _exc:  # noqa: BLE001 -- the vector names why it could not be built
        failures.append(f"Z11 vector: the decision receipt could not be built ({type(_exc).__name__}: {_exc})")
    for _verb_j, _sub_j, _name_j, _body_j, _soll_j in _z11:
        _pfad_j = _umschlag_j(_body_j, _name_j)
        _py_j, _, _py_blob_j = _python_relation(_verb_j, _pfad_j, _pub_j, [])
        _rs_j, _rs_out_j = _run_mit_grund(_sub_j, _pfad_j, _pub_j)
        if (_py_j, _rs_j) != (_soll_j, _soll_j):
            failures.append(f"Z11 {_sub_j} {_name_j}: python exit {_py_j}, rust exit {_rs_j}, expected {_soll_j} in "
                            f"both: {_rs_out_j[:200]!r}")

    # (4k) A KEY WITHOUT ITS TARGET AT ALL THREE RELATION SURFACES (deep gate 6.6.0 at c71eeb12, lens L6, finding Z11A).
    # Python refuses a `--related-pub` past the last `--with-related` in `decision verify`, `outcome verify` and
    # `relation-statement verify` since 6.6.0; `pb_verify_rs` read keys only up to the last target, so the same
    # arguments gave exit 0 there and exit 2 here. The control pairs one key with each target and passes in both,
    # which lets the vector fail; one key more must exit 2 in both and name the pairing.
    _PAAR = "--related-pub given for"
    for _name_p, _verb_p, _sub_p in (("declared-supersedes-verified", "decision", "verify-relation"),
                                     ("outcome-declared-supersedes-verified", "outcome", "verify-relation"),
                                     ("statement-supersedes-verified", "relation-statement",
                                      "verify-relation-statement")):
        _fall_p = ROOT / "conformance" / "relation" / _name_p
        if not (_fall_p / "case.json").is_file():
            failures.append(f"Z11A vector: {_name_p} is missing from the corpus")
            continue
        _case_p = _loads_strict((_fall_p / "case.json").read_bytes())
        _pub_p = (_fall_p / _case_p["pub"]).read_text(encoding="utf-8").strip()
        _in_p = str(_fall_p / _case_p["input"])
        _ziele_p = len(_case_p.get("related", []) or [])
        _ohne_keys_p = _relation_argv_common({k: v for k, v in _case_p.items() if k != "relatedPubs"}, _fall_p)
        _gepaart_p = [*_ohne_keys_p, *(["--related-pub", _pub_p] * _ziele_p)]
        _py_0p, _, _ = _python_relation(_verb_p, _in_p, _pub_p, _gepaart_p)
        _rs_0p, _rs_out_0p = _run_mit_grund(_sub_p, _in_p, _pub_p, *_gepaart_p)
        if (_py_0p, _rs_0p) != (0, 0):
            failures.append(f"Z11A control {_name_p} with {_ziele_p} paired key(s): python exit {_py_0p}, rust exit "
                            f"{_rs_0p}, expected 0 in both: {_rs_out_0p[:200]!r}")
            continue
        _ueber_p = [*_gepaart_p, "--related-pub", _pub_p]
        _py_p, _, _py_blob_p = _python_relation(_verb_p, _in_p, _pub_p, _ueber_p)
        _rs_p, _rs_out_p = _run_mit_grund(_sub_p, _in_p, _pub_p, *_ueber_p)
        if (_py_p, _rs_p) != (2, 2) or _PAAR not in _py_blob_p or _PAAR not in _rs_out_p:
            failures.append(f"Z11A {_name_p} with a key past the last target: python exit {_py_p}, rust exit {_rs_p}: "
                            f"{_rs_out_p[:200]!r} -- both must exit 2 and name the pairing")

    # Die ZAHLEN selbst, nicht nur ihre Wirkung: `pb_verify_rs budget` gibt aus, was der Binary
    # WIRKLICH benutzt. Ein Kommentar im Quelltext waere hier kein Beleg.
    budget_geteilt: list[str] = []
    budget_nur_python: list[str] = []
    code, out = _run("budget")
    if code != 0:
        failures.append(f"the rust verifier does not report its budget (exit {code}: {out}) — a "
                        f"drift between the two schedules would be unmeasurable from here")
    else:
        try:
            rust_budget = json.loads(out)
        except ValueError:
            rust_budget = None
        if not isinstance(rust_budget, dict) or not rust_budget:
            failures.append(f"`pb_verify_rs budget` is not a JSON object: {out!r}")
        else:
            for dim, wert in sorted(rust_budget.items()):
                py_wert = getattr(DEFAULT_BUDGET, dim, None)
                if py_wert != wert:
                    failures.append(f"budget drift on {dim}: rust={wert} python={py_wert} — the "
                                    f"same document gets two verdicts depending on which verifier "
                                    f"reads it")
            # THE SET, not only the values (LAUF12-L1): every axis Python enforces on a path this
            # binary ALSO takes must be known to it. The other Python axes are paths without a Rust
            # counterpart (renewal, SD-JWT), named here rather than left unsaid.
            # `merkle_path` since 6.6.1 (review round r3b): `verify-bundle` reads the steps of an inclusion
            # proof only up to it, as bundle.py does, where the reconstruction alone bounded them before.
            _geteilt = {"input_bytes", "json_nodes", "json_depth", "string_len", "signatures", "witnesses",
                        "merkle_path"}
            _fehlt = sorted(_geteilt - set(rust_budget))
            if _fehlt:
                failures.append(f"budget axes missing in rust on a shared path: {_fehlt} — a target "
                                f"over that limit gets two verdicts")
            budget_geteilt = sorted(_geteilt & set(rust_budget))
            budget_nur_python = sorted(
                d for d in vars(DEFAULT_BUDGET) if d not in rust_budget)

    # (5) RFC 6962 Merkle head
    la = hashlib.sha256(b"leafA").hexdigest()
    lb = hashlib.sha256(b"leafB").hexdigest()
    py_merkle = hashlib.sha256(bytes([1]) + bytes.fromhex(la) + bytes.fromhex(lb)).hexdigest()
    _, rust_merkle = _run("merkle-root", la, lb)
    if rust_merkle != py_merkle:
        failures.append(f"merkle mismatch: py={py_merkle} rust={rust_merkle}")

    # (6) trust-pack/v0.1 root-of-trust THRESHOLD (Finding 11, Ed25519 leg): a 3-key root role with
    # threshold 2, signed by 2 keys (met) and by only 1 key (NOT met) — Rust's dedicated
    # verify-trust-pack-threshold subcommand must agree with Python's verify_trust_pack on BOTH.
    tp_r1, tp_r2, tp_r3 = generate_signer(), generate_signer(), generate_signer()
    tp_pub = {
        kid: base64.b64encode(sk.public_key().public_bytes_raw()).decode()
        for kid, sk in (("r1", tp_r1), ("r2", tp_r2), ("r3", tp_r3))
    }
    tp_expires = (datetime.now(timezone.utc) + timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
    tp_predicate = {
        "schemaVersion": "0.1.0", "trustPackId": "tp-crosscheck", "version": 1,
        "expires": tp_expires, "prevVersionDigest": None,
        "roles": {"root": {"keyIds": ["r1", "r2", "r3"], "threshold": 2}},
        "keys": {kid: {"publicKey": pk} for kid, pk in tp_pub.items()},
        "nonClaims": ["does not assert the key holders are honest, only that a threshold signed"],
    }
    tp_env_met = sign_trust_pack(tp_predicate, {"r1": tp_r1, "r2": tp_r2})
    tp_env_unmet = sign_trust_pack(tp_predicate, {"r1": tp_r1})
    py_met = verify_trust_pack(tp_env_met)["root_threshold_met"]
    py_unmet = verify_trust_pack(tp_env_unmet)["root_threshold_met"]
    if py_met is not True:
        failures.append(f"trust-pack fixture bug: Python root_threshold_met should be True, got {py_met}")
    if py_unmet is not False:
        failures.append(f"trust-pack fixture bug: Python root_threshold_met should be False, got {py_unmet}")
    (tmp / "tp_met.json").write_text(json.dumps(tp_env_met))
    (tmp / "tp_unmet.json").write_text(json.dumps(tp_env_unmet))
    code, out = _run("verify-trust-pack-threshold", str(tmp / "tp_met.json"))
    if not (code == 0 and out.startswith("OK") and py_met):
        failures.append(f"trust-pack threshold-met mismatch: py={py_met} rust={out}/exit{code}")
    code, out = _run("verify-trust-pack-threshold", str(tmp / "tp_unmet.json"))
    if not (code == 1 and out.startswith("FAIL") and py_unmet is False):
        failures.append(f"trust-pack threshold-unmet mismatch: py={py_unmet} rust={out}/exit{code}")

    # (6b) scitt-ccf/v1 statement signatures (ADR 0009): every shared vector through BOTH verifiers.
    # tests/fixtures/scitt_statement_signature/vectors.json carries the status and verdict each vector
    # is built to produce (the oracle); Python and Rust must both give exactly that, the Rust exit
    # class included (0 confirmed, 1 statement_signature_invalid, 3 a status that is no verdict).
    from proofbundle._strict_json import loads_strict as _loads_strict  # noqa: PLC0415
    from proofbundle.scitt_ccf import verify_statement_signature, verify_transparent_statement  # noqa: PLC0415
    scitt_doc = _loads_strict((ROOT / "tests" / "fixtures" / "scitt_statement_signature" / "vectors.json")
                              .read_text(encoding="utf-8"))

    def _scitt_bytes(parts: list) -> bytes:
        out = b""
        for p in parts:
            if isinstance(p, str):
                out += bytes.fromhex(p)
            elif "ref" in p:
                out += bytes.fromhex(scitt_doc["refs"][p["ref"]])
            else:
                out += bytes(p["zeros"])
        return out

    scitt_n = 0
    for v in scitt_doc["vectors"]:
        data = _scitt_bytes(v["statement"])
        keys = [_scitt_bytes(k) for k in v["keys"]]
        want = (v["want"]["status"], v["want"]["valid"])
        py = verify_statement_signature(data, statement_keys=keys)
        (tmp / "scitt_statement.cbor").write_bytes(data)
        code, out = _run("verify-scitt-statement-signature", str(tmp / "scitt_statement.cbor"),
                         *(k.hex() for k in keys))
        shown = {True: "true", False: "false", None: "none"}[want[1]]
        want_code = {"confirmed": 0, "statement_signature_invalid": 1}.get(want[0], 3)
        if py != want or out.split() != [want[0], shown] or code != want_code:
            failures.append(f"scitt statement signature {v['id']}: built for {want}, "
                            f"Python {py}, Rust {out}/exit{code}")
        scitt_n += 1
    # A statement file over the Rust input budget (Codex, PR 290): Python reads the bytes as malformed,
    # and Rust must too, exit 3, where it used to end in `fatal`, exit 2. A confirmed real statement,
    # padded with zeros at run time to one byte past the budget the binary reports; never checked in.
    scitt_budget = _loads_strict(subprocess.run([str(BIN), "budget"], capture_output=True, text=True,
                                                check=True).stdout)["input_bytes"]
    scitt_real = next(v for v in scitt_doc["vectors"]
                      if v["origin"] != "synthetic" and v["want"]["status"] == "confirmed")
    scitt_keys = [_scitt_bytes(k) for k in scitt_real["keys"]]
    with (tmp / "scitt_over_budget.cbor").open("wb") as f:
        f.write(_scitt_bytes(scitt_real["statement"]))
        f.truncate(scitt_budget + 1)
    py = verify_statement_signature((tmp / "scitt_over_budget.cbor").read_bytes(), statement_keys=scitt_keys)
    code, out = _run("verify-scitt-statement-signature", str(tmp / "scitt_over_budget.cbor"),
                     *(k.hex() for k in scitt_keys))
    if py != ("malformed", None) or out.split() != ["malformed", "none"] or code != 3:
        failures.append(f"scitt statement signature over the input budget ({scitt_budget + 1} bytes): "
                        f"Python {py}, Rust {out}/exit{code}, both must be malformed, exit 3")
    (tmp / "scitt_over_budget.cbor").unlink()

    # (6c) scitt-ccf/v1 Transparent Statements (ADR 0009): every shared vector through BOTH verifiers.
    # tests/fixtures/scitt_transparent_statement/vectors.json carries the verdict each vector is built to
    # produce (for a statement the ledger served, the status its corpus round recorded and the leaf
    # data-hash of the ledger's receipt). Python and Rust must both give it, the Rust exit class included
    # (0 confirmed, 1 a check over the evidence failed, 3 no verdict), and each other's result on every
    # field but the prose. The file is read by the generator's own functions, as the parity test reads it.
    sys.path.insert(0, str(ROOT / "tools" / "scitt_ccf_external"))
    import transparent_statement_vectors as tsv  # noqa: PLC0415
    ts_doc = json.loads((ROOT / "tests" / "fixtures" / "scitt_transparent_statement" / "vectors.json")
                        .read_text(encoding="utf-8"))
    ts_failed = {"unbound", "statement_signature_invalid", "root_mismatch", "signature_invalid",
                 "receipt_not_bound"}
    ts_n = 0
    for v in ts_doc["vectors"]:
        ts_trust = tsv.trust_of(ts_doc, v)
        (tmp / "scitt_ts.cbor").write_bytes(tsv.assemble(v["statement"], ts_doc["refs"]))
        ts_argv = [str(tmp / "scitt_ts.cbor"), tsv.assemble(v["root"], ts_doc["refs"]).hex()]
        if ts_trust is not None:
            (tmp / "scitt_ts_trust.json").write_text(json.dumps(ts_trust), encoding="utf-8")
            ts_argv.append(str(tmp / "scitt_ts_trust.json"))
        code, out = _run("verify-scitt-transparent-statement", *ts_argv)
        py = tsv.python_result(ts_doc, v)
        try:
            rs = json.loads(out)
        except ValueError:
            rs = None
        want = v["want"]["status"]
        want_code = 0 if want == "confirmed" else 1 if want in ts_failed else 3
        if rs != py or tsv.mismatch(v["want"], py) or code != want_code:
            failures.append(f"scitt transparent statement {v['id']}: built for {v['want']}, Python "
                            f"{tsv.observed(py)}, Rust {tsv.observed(rs) if rs else out}/exit{code}")
        ts_n += 1
    # The input budget, as in (6b): a confirmed synthetic statement one byte past it is malformed, exit 3.
    ts_s01 = next(v for v in ts_doc["vectors"] if v["id"] == "s01-confirmed")
    ts_root = tsv.assemble(ts_s01["root"], ts_doc["refs"]).hex()
    with (tmp / "scitt_ts_over_budget.cbor").open("wb") as f:
        f.write(tsv.assemble(ts_s01["statement"], ts_doc["refs"]))
        f.truncate(scitt_budget + 1)
    code, out = _run("verify-scitt-transparent-statement", str(tmp / "scitt_ts_over_budget.cbor"), ts_root)
    py_status = verify_transparent_statement((tmp / "scitt_ts_over_budget.cbor").read_bytes(),
                                             canonical_root=bytes.fromhex(ts_root)).status
    if py_status != "malformed" or '"status":"malformed"' not in out or code != 3:
        failures.append(f"scitt transparent statement over the input budget: Python {py_status}, Rust "
                        f"{out[:80]}/exit{code}, both must be malformed, exit 3")
    (tmp / "scitt_ts_over_budget.cbor").unlink()

    # (6d) scitt-ccf/v1 consistency receipts (draft-ietf-scitt-receipts-ccf-profile-05, section 4): every
    # shared vector through BOTH verifiers. tests/fixtures/scitt_consistency_receipt/vectors.json carries
    # the verdict each vector is built to produce (for the local ledger's states, the roots the fixture
    # recorded from the ledger). Python and Rust must both give it, the Rust exit class included (0
    # confirmed or confirmed_without_tree_sizes, 1 a check over the evidence failed, 3 no verdict), and each
    # other's result on every field but the prose. Rust takes no tree sizes, so each vector is the Python
    # call without them. The file is read by the generator's own functions, as the parity test reads it.
    import consistency_receipt_vectors as crv  # noqa: PLC0415
    from proofbundle.scitt_ccf import verify_consistency_receipt  # noqa: PLC0415
    cr_doc = json.loads((ROOT / "tests" / "fixtures" / "scitt_consistency_receipt" / "vectors.json")
                        .read_text(encoding="utf-8"))
    cr_confirmed = {"confirmed", "confirmed_without_tree_sizes"}
    cr_failed = {"consistency_newer_roots_differ", "consistency_anchor_not_canonical",
                 "consistency_older_root_mismatch", "consistency_issuer_mismatch", "signature_invalid"}
    cr_n = 0
    for v in cr_doc["vectors"]:
        cr_trust = crv.trust_of(cr_doc, v)
        (tmp / "scitt_cr.cbor").write_bytes(crv.assemble(v["receipt"], cr_doc["refs"]))
        cr_argv = [str(tmp / "scitt_cr.cbor"), crv.assemble(v["older_root"], cr_doc["refs"]).hex(),
                   v["older_issuer"]]
        if cr_trust is not None:
            (tmp / "scitt_cr_trust.json").write_text(json.dumps(cr_trust), encoding="utf-8")
            cr_argv.append(str(tmp / "scitt_cr_trust.json"))
        code, out = _run("verify-scitt-consistency-receipt", *cr_argv)
        py = crv.python_result(cr_doc, v)
        try:
            rs = json.loads(out)
        except ValueError:
            rs = None
        want = v["want"]["status"]
        want_code = 0 if want in cr_confirmed else 1 if want in cr_failed else 3
        if rs != py or crv.mismatch(v["want"], py) or code != want_code:
            failures.append(f"scitt consistency receipt {v['id']}: built for {v['want']}, Python "
                            f"{crv.observed(py)}, Rust {crv.observed(rs) if rs else out}/exit{code}")
        cr_n += 1
    # The input budget, as in (6b): the confirmed control receipt one byte past it is malformed, exit 3.
    cr_s01 = next(v for v in cr_doc["vectors"] if v["id"] == "s01-control")
    cr_older = crv.assemble(cr_s01["older_root"], cr_doc["refs"])
    with (tmp / "scitt_cr_over_budget.cbor").open("wb") as f:
        f.write(crv.assemble(cr_s01["receipt"], cr_doc["refs"]))
        f.truncate(scitt_budget + 1)
    code, out = _run("verify-scitt-consistency-receipt", str(tmp / "scitt_cr_over_budget.cbor"), cr_older.hex(),
                     cr_s01["older_issuer"])
    py_status = verify_consistency_receipt((tmp / "scitt_cr_over_budget.cbor").read_bytes(), older_root=cr_older,
                                           older_issuer=cr_s01["older_issuer"]).status
    if py_status != "malformed" or '"status":"malformed"' not in out or code != 3:
        failures.append(f"scitt consistency receipt over the input budget: Python {py_status}, Rust "
                        f"{out[:80]}/exit{code}, both must be malformed, exit 3")
    (tmp / "scitt_cr_over_budget.cbor").unlink()

    # (7) reproduce the actual conformance corpus (§7 "Zweitverifier reproduziert den Conformance-Corpus")
    corpus = ROOT / "conformance"
    manifest = json.loads((corpus / "manifest.json").read_text())
    reproduced = 0
    skipped: list[str] = []
    #: kind -> Fall-Kennungen, die BENANNT nicht differentiell gefahren werden.
    nicht_gedeckt: dict[str, list[str]] = {}
    matrix_rows: list[dict] = []
    marker_faelle = 0
    marker_beide = 0
    for cid in manifest.get("cases", []):
        cdir = corpus / cid
        case = json.loads((cdir / "case.json").read_text())
        kind, expected = case.get("kind"), case.get("expected", {})
        if kind == "decision_crossimpl":
            # independent Rust content root of the decision statement == the pinned corpus value,
            # and the committed .jcs bytes hash to the same root (byte-identical canonicalization).
            want = expected.get("decision_content_root")
            _, got = _run("content-root", str(cdir / "decision_receipt.json"))
            if want and got != want:
                failures.append(f"corpus {cid}: content root py-pinned={want} rust={got}")
            jcs_hash = hashlib.sha256((cdir / "decision_receipt.jcs").read_bytes()).hexdigest()
            if want and jcs_hash != want:
                failures.append(f"corpus {cid}: committed .jcs hash {jcs_hash} != pinned root {want}")
            reproduced += 1
        elif kind == "native_bundle":
            # The Rust verify-bundle reproduces the exit-code contract on the signature + RFC 6962 merkle
            # + relying-party root/tree-size surface. Cases whose DECIDING check is the sd_jwt_vc block or an
            # external anchor need the not-yet-built sd-jwt / anchor slices and are honestly skipped.
            if False:  # all native_bundle cases now covered
                skipped.append(cid)
                continue
            args = case.get("verifyArgs") or []
            code, _ = _run("verify-bundle", str(cdir / "bundle.json"), *args)
            want = expected.get("exitCode")
            if want is not None and exit_class(code) != exit_class(want):
                failures.append(f"corpus {cid}: verify-bundle {exit_class(code)} (exit {code}) "
                                f"!= expected {exit_class(want)} (exit {want})")
            reproduced += 1
        elif kind in _RELATION_KINDS:
            # (8) relation/relation-statement differential (3.5.0 WP-B): the INDEPENDENT Rust relation
            # engine must land on the SAME common-vocabulary label (exit class + lineage) as the Python
            # CLI on EVERY relation vector — positive AND negative (incl. the 3.4.0 decoy-parent /
            # subject-mismatch / signer / t1 vectors and the new standalone statement vectors). A
            # mismatch on any axis, or a divergence from the case's declared expectation, is a hard fail.
            rust_sub, py_verb = _RELATION_KINDS[kind]
            pub = (cdir / case.get("pub", "pub.b64")).read_text(encoding="utf-8").strip()
            inp = str(cdir / case.get("input", "receipt.json"))
            common = _relation_argv_common(case, cdir)
            _p = subprocess.run([str(BIN), rust_sub, inp, pub, *common], capture_output=True, text=True)
            rust_rc, rust_out = _p.returncode, (_p.stdout or "").strip()
            rust_blob = (_p.stdout or "") + (_p.stderr or "")
            try:
                rust_report = json.loads(rust_out)
            except ValueError:
                rust_report = None
            rust_label = label_from_verify(rust_rc, rust_report)
            py_rc, py_label, py_blob = _python_relation(py_verb, inp, pub, common)
            exp_label = expected_label(expected)
            ok_pr, diffs_pr = compare(py_label, rust_label)   # Python<->Rust agreement
            ok_re, diffs_re = compare(exp_label, rust_label)   # Rust reproduces the declared expectation
            if not ok_pr:
                failures.append(f"corpus {cid}: Python!=Rust differential — {'; '.join(diffs_pr)}")
            if not ok_re:
                failures.append(f"corpus {cid}: Rust!=declared-expectation — {'; '.join(diffs_re)}")
            # S32 (6.2.0 E1): THE DECLARED REASON, ON BOTH SIDES. A case's `errorContains` read as a
            # statement about the case, and it was held against the Python output only: the Rust
            # verifier printed `{"lineage": ...}` and no reason at all, so it could reach the same
            # exit class for an entirely different reason and nothing noticed. Measured 2026-09-25:
            # 21 relation vectors declare a marker, Python carried 21, Rust carried 0. Rust now
            # prints `reasons`, and the marker must be in both outputs.
            marker = expected.get("errorContains")
            if marker is not None:
                marker_faelle += 1
                befunde = marker_befunde(marker, py_blob, rust_blob)
                failures += [f"corpus {cid}: {b}" for b in befunde]
                if not befunde:
                    marker_beide += 1
            matrix_rows.append({
                "caseId": case.get("caseId", cid), "kind": kind,
                "expected": exp_label, "python": py_label, "rust": rust_label,
                "python_exit": py_rc, "rust_exit": rust_rc,
                "agree_python_rust": ok_pr, "rust_reproduces_expectation": ok_re,
            })
            reproduced += 1
        elif kind == "envelope_profile_rule":
            # R1, die EINE normative Kanonisierung. Der positive Kontrollfall pinnt die content-root
            # des Eingabeobjekts; der unabhaengige Rust-Verifizierer muss sie byte-genau
            # reproduzieren. Genau dieser Fall lag bis zum 10.09.2026 im stummen Pfad.
            # GENAU EINE ERWARTUNGSACHSE, uebernommen aus run_conformance.py Zeile 359 folgende:
            # ein unter-deklarierter Fall kann nicht fehlschlagen, ein ueber-deklarierter verdeckt
            # alles nach der ersten Achse. Die Achsenliste wird DORT gefuehrt; hier wird nur
            # geprueft, dass genau eine davon dasteht.
            _ACHSEN = ("contentRootHex", "nonConformantDiffers", "canonicalizeRefuses",
                       "classification")
            genannt = [a for a in _ACHSEN if a in expected]
            if len(genannt) != 1:
                failures.append(f"corpus {cid}: envelope_profile_rule muss GENAU EINE "
                                f"Erwartungsachse tragen, gefunden {genannt or 'keine'}")
                continue
            want = expected.get("contentRootHex")
            if want:
                _, got = _run("content-root", str(cdir / case.get("input", "object.json")))
                if got != want:
                    failures.append(f"corpus {cid}: content root pinned={want} rust={got} "
                                    f"— the second verifier does not reproduce the normative "
                                    f"canonical root (RFC 8785 §3.2.3)")
                reproduced += 1
            elif "canonicalizeRefuses" in expected:
                # ZURUECKGENOMMEN, gemessen 10.09.2026. Mein erster Entwurf fuhr diese Achse ueber
                # `content-root` auf der Eingabedatei und meldete "rust emitted a root, Python
                # refuses". Das war FALSCH und haette einen erfundenen Befund gelandet: gemessen
                # liefert `statement_content_root([{"x":1e-07},{"x":2.0}])` den Hash 62f69993…,
                # also GENAU den, den Rust liefert — Python weist hier gar nichts ab.
                #
                # Die Achse meint etwas anderes: run_conformance.py Zeile 391 folgende prueft
                # JEDES OBJEKT DER LISTE EINZELN mit `proofbundle.evalclaim.canonicalize` und
                # erwartet EvalClaimError. Das ist die Profilschicht, nicht die
                # RFC-8785-Kanonisierung — und dafuer hat der Rust-Verifizierer keinen
                # Unterbefehl. Eine benannte Luecke, kein Fehler.
                #
                # Die Lehre steht hier, weil sie teuer war: eine Erwartung auf den falschen
                # PRUEFPFAD zu legen erzeugt einen Befund, der ueberzeugend aussieht und niemanden
                # meint. Vor jedem neuen Zweig lesen, was die bestehende Fassung damit TUT.
                nicht_gedeckt.setdefault(kind, []).append(cid)
            elif expected.get("nonConformantDiffers") is True:
                # Der Gegenbeweis-Vektor sagt etwas ueber einen FREMDEN, nicht-konformen
                # Serialisierer aus, nicht ueber uns. Dazu hat dieser Verifizierer nichts
                # beizutragen — eine benannte Grenze, keine stille.
                nicht_gedeckt.setdefault(kind, []).append(cid)
            elif "classification" in expected:
                # R2/R3/R4 pruefen Schema-Klassifikation, Sample-Binding und Issuer-Bindung. Der
                # Rust-Verifizierer hat dafuer keinen Unterbefehl; der Python-Konformanzlauf faehrt
                # sie. GEMESSEN am 10.09.2026: sieben der zehn envelope_profile_rule-Vektoren
                # tragen genau diese Form.
                nicht_gedeckt.setdefault(kind, []).append(cid)
            else:
                # Die vier Erwartungsformen oben sind GEMESSEN, nicht angenommen. Eine fuenfte ist
                # damit neu — und neu heisst hier: jemand hat eine Regel hinzugefuegt, ohne zu
                # sagen, ob der zweite Verifizierer sie tragen soll.
                failures.append(f"corpus {cid}: kind={kind} traegt eine unbekannte Erwartungsform "
                                f"{sorted(expected)} — gefahren werden contentRootHex und "
                                f"canonicalizeRefuses, benannt uebersprungen nonConformantDiffers "
                                f"und classification. Nicht lesbar ist keine Freigabe")
        elif kind == "content_root_vector":
            # THE PINNED ROOTS RUN IN THE SECOND IMPLEMENTATION, through the `content-root` subcommand
            # the rows above already use (the second reading of this change, 2026-10-18: the first
            # form named the whole kind a gap because `coverage-report` lists verify subcommands only,
            # and pb_verify_rs reproduced 9 of 9 pinned roots unchanged). A `binding` vector pins a
            # verdict of the Python content-root binding, not a root, and pb_verify_rs has no
            # subcommand for that verdict: those two are a named gap, the others are run.
            mode = case.get("mode")
            if mode == "canonical":
                _, got = _run("content-root", str(cdir / case.get("input", "statement.json")))
                if got != expected.get("contentRoot"):
                    failures.append(f"corpus {cid}: content root pinned={expected.get('contentRoot')} "
                                    f"rust={got}")
                reproduced += 1
            elif mode == "pair_reference":
                for datei, schluessel in (("decision.json", "decisionRoot"), ("evidence.json", "evidenceRoot")):
                    _, got = _run("content-root", str(cdir / datei))
                    if got != expected.get(schluessel):
                        failures.append(f"corpus {cid}: {schluessel} pinned={expected.get(schluessel)} "
                                        f"rust={got}")
                reproduced += 1
            elif mode == "envelope_invariance":
                # The root is taken over the payload a DSSE envelope carries: both envelopes of the
                # vector carry the same payload under different signatures, and both must give the pin.
                # The envelope is read strictly: a duplicate payload key is refused, not read last-wins.
                # The payload is decoded as every DSSE envelope field is, canonical in either alphabet,
                # through the one wire decoder and not the stdlib, so this tool accepts no wire form
                # the verifiers refuse.
                from proofbundle._strict_json import loads_strict as _loads_strict  # noqa: PLC0415
                from proofbundle._wire_b64 import decode_b64_either  # noqa: PLC0415
                for datei in (case.get("input", "envelope_a.json"), expected.get("secondEnvelope")):
                    umschlag = _loads_strict((cdir / datei).read_bytes())
                    with tempfile.NamedTemporaryFile("wb", suffix=".json", delete=False) as f:
                        f.write(decode_b64_either(umschlag["payload"]))
                        nutzlast = f.name
                    try:
                        _, got = _run("content-root", nutzlast)
                    finally:
                        pathlib.Path(nutzlast).unlink()
                    if got != expected.get("contentRoot"):
                        failures.append(f"corpus {cid}: content root of the payload of {datei} "
                                        f"pinned={expected.get('contentRoot')} rust={got}")
                reproduced += 1
            elif mode == "binding":
                nicht_gedeckt.setdefault(kind, []).append(cid)
            else:
                failures.append(f"corpus {cid}: content_root_vector with an unknown mode {mode!r}; this "
                                f"differential runs canonical, pair_reference and envelope_invariance and "
                                f"names binding as a gap")
        elif kind in _NICHT_DIFFERENTIELL:
            nicht_gedeckt.setdefault(kind, []).append(cid)
        else:
            # DER SCHLUSS-ARM. Ohne ihn ist jede kuenftige `kind` ein stiller Durchgang, und die
            # Erfolgszeile zaehlt sie trotzdem nicht — der Leser sieht eine Zahl und keinen Grund.
            failures.append(f"corpus {cid}: unbekannte kind {kind!r}. Dieses Differential faehrt "
                            f"sie nicht und kennt sie auch nicht als benannte Luecke. Entweder "
                            f"einen Zweig dafuer bauen oder sie in _NICHT_DIFFERENTIELL mit Grund "
                            f"eintragen — schweigend ueberspringen ist keine der beiden Optionen")

    # Nachtrag 50b: the JWS `crit` differential (built here, not a corpus case) — Python and Rust
    # verify-bundle must agree that an un-understood issuer `crit` header is rejected and that the
    # control without `crit` verifies.
    crit_failures = _crit_bundle_differential(tmp)
    failures += crit_failures
    crit_n = 2  # control + crit-unknown vectors, both compared Python<->Rust

    if failures:
        print("CROSS-IMPL DISAGREEMENT:")
        for f in failures:
            print("  -", f)
        return 1
    total = len(manifest.get("cases", []))
    tail = f" ({len(skipped)} skipped: {', '.join(skipped)})" if skipped else ""
    rel_n = len(matrix_rows)
    matrix_path = _matrix_out_path()
    if matrix_path is not None:
        _write_matrix_artifact(matrix_path, matrix_rows)
        print(f"wrote relation differential matrix ({rel_n} vector(s)) -> {matrix_path}")
    # DIE ZAHL MUSS SAGEN, WAS SIE NICHT ENTHAELT. Bis zum 10.09.2026 stand hier nur
    # "57/94 reproduced" — woertlich wahr und trotzdem irrefuehrend: die fehlenden 37 waren nicht
    # etwa geprueft und schwach, sie waren NIE BETRACHTET. Wer eine Erfolgszeile liest, nimmt das
    # Gegenteil an. Die benannten Luecken stehen deshalb ab jetzt mit Zahl und Grund daneben.
    if nicht_gedeckt:
        n_offen = sum(len(v) for v in nicht_gedeckt.values())
        print(f"NOT RUN DIFFERENTIALLY: {n_offen} of {total} corpus case(s), by kind — "
              + "; ".join(f"{k} ({len(v)}): {_NICHT_DIFFERENTIELL.get(k, 'siehe Zweig oben')}"
                          for k, v in sorted(nicht_gedeckt.items())))
    # DIE ERFOLGSZEILE NENNT, WAS GEMESSEN WURDE — nicht mehr. Lauf 12 (L4, P2) las hier "budget axis
    # (over-limit refused by both)" und hielt die ganze Budget-Flaeche fuer gedeckt; gemessen war eine
    # Achse ueber die Huelle und nur der Exit-Code. Jetzt stehen die Achsen und die Grenze daneben.
    print("CROSS-IMPL OK: content-root, DSSE verify (real+tampered), dup-key reject, RFC6962 merkle, "
          "budget axes string_len (via the outer payload field), signatures, witnesses, lone-surrogate rejection, policy-typo refusal, "
          "empty signature list malformed on verify-dsse, trust pack and an attached target, "
          "per-target key: undecodable refused, no Ed25519 key unverified (over-limit "
          "refused by both WITH the budget reason; schedules identical on "
          f"{', '.join(budget_geteilt)}; Python-only axes not ported to Rust: "
          f"{', '.join(budget_nur_python)}), "
          "trust-pack root-threshold (met+unmet) agree; "
          f"JWS crit header fail-closed on both sides ({crit_n} vectors: control + crit-unknown, "
          "RFC 7515 §4.1.11, Nachtrag 50b); "
          f"scitt-ccf/v1 statement signature: {scitt_n} shared vector(s), Python == Rust == the built "
          "verdict, the Rust exit class included, and a statement file over the input budget malformed "
          "in both; "
          f"scitt-ccf/v1 transparent statement: {ts_n} shared vector(s), Python == Rust on every field but "
          "the prose, both == the built verdict, the Rust exit class included, and a file over the input "
          "budget malformed in both; "
          f"scitt-ccf/v1 consistency receipt: {cr_n} shared vector(s), Python == Rust on every field but the "
          "prose, both == the built verdict, the Rust exit class included, and a file over the input budget "
          "malformed in both; "
          f"{reproduced}/{total} conformance-corpus case(s) reproduced independently"
          f" (incl. {rel_n} relation vector(s) differentially, Python==Rust on exit-class + lineage, "
          f"and the declared error marker found in both outputs on {marker_beide} of the "
          f"{marker_faelle} that declare one)"
          f"{tail}")
    return 0


def _matrix_out_path() -> pathlib.Path | None:
    """--matrix <path> (optional) writes the reproducible differential matrix artifact. Kept opt-in so
    the default crosscheck run stays read-only (writes only to a temp dir)."""
    argv = sys.argv[1:]
    if "--matrix" in argv:
        i = argv.index("--matrix")
        if i + 1 < len(argv):
            return pathlib.Path(argv[i + 1])
    return None


def _tool_version(*cmd: str) -> str:
    try:
        p = subprocess.run(list(cmd), capture_output=True, text=True, timeout=10)
        return (p.stdout or p.stderr or "").strip().splitlines()[0] if (p.stdout or p.stderr) else "unknown"
    except (OSError, ValueError):
        return "unavailable"


def _write_matrix_artifact(path: pathlib.Path, rows: list[dict]) -> None:
    """No-Fake: the Vector x {Python, Rust} result matrix as a reproducible artifact WITH an
    environment freeze (cargo / rustc / python), so "Rust == Python on these vectors" is BELEGT, not
    behauptet (SPEC §3.4). Deterministic ordering; the frozen tool versions are the only run-specific
    field, and they are captured explicitly."""
    import platform  # noqa: PLC0415
    rows_sorted = sorted(rows, key=lambda r: r.get("caseId", ""))
    artifact = {
        "schema": "proofbundle.rust_relation_differential_matrix.v1",
        "description": ("Vector x {Python, Rust} differential result matrix for the relation/v0.1 and "
                        "relation-statement/v0.1 conformance vectors. Each row is one vector verified by "
                        "BOTH the Python CLI and the independent Rust verifier (pb_verify_rs); "
                        "agree_python_rust asserts they land on the SAME common-vocabulary label "
                        "(exit class + lineage). Differential AGREEMENT on these vectors, NOT a "
                        "correctness proof of either implementation."),
        "environment": {
            "cargo": _tool_version("cargo", "--version"),
            "rustc": _tool_version("rustc", "--version"),
            "python": platform.python_version(),
        },
        "total_relation_vectors": len(rows_sorted),
        "all_agree": all(r.get("agree_python_rust") and r.get("rust_reproduces_expectation")
                         for r in rows_sorted),
        "rows": rows_sorted,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(artifact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
