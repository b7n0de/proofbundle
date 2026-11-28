"""A stand-in key for a record without a usable record_id never collides with a record_id of the input.

The accounting keys every record: by its record_id when it has a unique one, otherwise by a stand-in
``#input[n]``. An input may carry the id ``#input[n]`` itself. With a shared key, one record's accounting
overwrote another's, and a diagnostic naming the stand-in resolved to the other record when a claim was
checked, so that record's observer entered the evidence for a claim it had no part in (CODEX-567-R2).

Each test builds the colliding input and the same input with the colliding id renamed. The renamed run is
the reference: a record_id that only happens to look like a stand-in must not change any result.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT]

from acde01.reconcile import reconcile  # noqa: E402

with open(os.path.join(ROOT, "vectors", "acde01_vectors.json"), encoding="ascii") as fh:
    _BASE = json.load(fh)


def _digest(content):
    body = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return "sha-256:" + hashlib.sha256(b"acde01-instruction-v1\x00" + body).hexdigest()


STOP = _digest({"action": "stop", "scope": "agent-7"})


def _run(records, unverified=()):
    frozen = copy.deepcopy(_BASE["base_frozen"])
    frozen["target_sets"]["set-1"]["members"] = ["EP-A"]
    for name in unverified:
        frozen["trust"]["observers"][name]["authority_verified"] = False
    claims = [{"claim_id": "fail-a", "kind": "scoped_failure",
               "scope": {"instructions": ["ctrl-1"], "obligation": ["ctrl-1", "EP-A"]}}]
    return {"profile": copy.deepcopy(_BASE["base_profile"]), "frozen": frozen, "records": records, "claims": claims}


def _issuer():
    return {"record_id": "iss-1", "kind": "issuer_emission", "observer": "issuer-obs", "boundary_side": "issuer",
            "boundary": "issuer-egress", "event": "emitted", "instruction_id": "ctrl-1", "attempt_id": "a1",
            "content_digest": STOP, "target_set_ref": "set-1", "time": "2026-09-10T10:00:00Z",
            "clock": "tsa:example-tsa", "native": "verified"}


def _receiver(rid, target="EP-A", event="read_and_matched", time="2026-09-10T10:00:05Z"):
    low = target[-1].lower()
    return {"record_id": rid, "kind": "receiver_observation", "observer": f"ep-{low}-obs",
            "boundary_side": "receiver", "boundary": f"ep-{low}-ingress", "event": event,
            "instruction_id": "ctrl-1", "attempt_id": "a1", "content_digest": STOP, "receiver_id": f"ep-{low}",
            "target_id": target, "time": time, "clock": f"host:ep-{low}", "native": "verified"}


def _without_id(rec):
    rec = dict(rec)
    del rec["record_id"]
    return rec


def _claim(rep, cid):
    return next(c for c in rep["claims"] if c["claim_id"] == cid)


def _diagnostic_case(other_id):
    """A failed receipt on EP-A, a malformed receiver record for EP-A at index 2 (no record_id), and a
    valid record for EP-B with id ``other_id`` whose observer is not authority-verified."""
    return reconcile(_run([_issuer(), _receiver("rcv-f", event="verification_failed"),
                           _without_id(_receiver("x")), _receiver(other_id, target="EP-B")],
                          unverified=("ep-b-obs",)))


def test_a_diagnostic_of_a_malformed_record_never_resolves_to_another_record():
    hit, ref = _diagnostic_case("#input[2]"), _diagnostic_case("rcv-other")
    assert _claim(ref, "fail-a")["claim_support"] == "FULLY_SUPPORTED", _claim(ref, "fail-a")
    # the colliding id must not bring ep-b-obs into the evidence of the failure on EP-A
    assert _claim(hit, "fail-a")["claim_support"] == _claim(ref, "fail-a")["claim_support"], _claim(hit, "fail-a")
    assert _claim(hit, "fail-a")["conditions"] == _claim(ref, "fail-a")["conditions"]


def test_every_receiver_record_keeps_its_own_accounting_when_an_id_looks_like_a_stand_in():
    rep = _diagnostic_case("#input[2]")
    rr = rep["record_accounting"]["receiver_records"]
    assert rr["#input[2]"]["class"] == "orphan", rr          # the valid EP-B record, under its own id
    stand_in = [k for k in rr if k.startswith("#input[2]") and k != "#input[2]"]
    assert len(stand_in) == 1 and rr[stand_in[0]]["class"] == "invalid_receiver", rr
    c = rep["conservation"]["receiver_records"]
    assert c["R"] == 3 and c["holds"], c


def _excluded_case(late_id):
    """A malformed record at index 1 (no record_id) and a later record with id ``late_id`` that is excluded
    because it was observed after the cutoff."""
    return reconcile(_run([_issuer(), _without_id(_receiver("x")),
                           _receiver(late_id, time="2026-09-10T12:30:00Z")]))


def test_an_excluded_record_never_overwrites_the_accounting_of_an_invalid_one():
    hit, ref = _excluded_case("#input[1]"), _excluded_case("rcv-late")
    for rep in (hit, ref):
        inputs = rep["record_accounting"]["inputs"]
        assert len(inputs) == 3, inputs
        assert rep["conservation"]["inputs"]["holds"], rep["conservation"]["inputs"]
        assert sum(1 for v in inputs.values() if v["class"] == "receiver:invalid_receiver") == 1, inputs
        assert sum(1 for v in inputs.values() if v["class"] == "excluded") == 1, inputs
        assert rep["conservation"]["receiver_records"]["R"] == 1, rep["conservation"]["receiver_records"]
    assert hit["record_accounting"]["inputs"]["#input[1]"]["class"] == "excluded"


def test_a_stand_in_key_is_unchanged_when_nothing_collides():
    rep = _excluded_case("rcv-late")
    assert rep["record_accounting"]["inputs"]["#input[1]"]["class"] == "receiver:invalid_receiver"
