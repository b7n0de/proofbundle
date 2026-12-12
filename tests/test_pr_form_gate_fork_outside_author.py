"""The form check does not ask the house footer of a fork pull request by an outside author.

Owner card OA-3a6d27c368, option C, 2026-12-12: the footer is our statement about our own work. Pull request 587 came
from a fork by a first-time contributor, and rule (b) kept it red unless we wrote our sentence into a description
someone else wrote. `pr-form` judges such a pull request by (a) and (c) without (b).

WHO COUNTS. The payload GitHub writes, both halves: the head repository has `fork` true and a `full_name` other than
the base repository's, and `pull_request.author_association` is CONTRIBUTOR, FIRST_TIME_CONTRIBUTOR, FIRST_TIMER or
NONE. An owner, a member, a collaborator, a pull request from a branch of this repository and a payload where either
half cannot be read keep all three rules. Dependabot's own exemption, from all three, comes first and has its own test
file; this file holds the fork exemption and only it.

EVERY CASE CAN FAIL. A fork pull request of each of the four outside associations, without the footer, is red against
the gate without the exemption (the counter probe takes it away and runs them again); a branch of this repository is
green against a gate that reads only the association, and an owner's fork against a gate that reads only the fork (the
two counter probes after it); and each property the pull request lists under its mutants has
a mutant of the gate that turns a case here red (measured on the Farmer).
"""
import importlib.util
import json
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("pr_form_gate_fork", REPO / "scripts" / "b7_pr_form_gate.py")
GATE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(GATE)

MILESTONE = {"number": 9, "title": "7.1.0", "state": "open"}
#: A description as an outside author writes one: their own words, no house footer.
BODY = "Adds the draft -05 to the list of implementations.\n\nThanks for the review."
BASE = {"ref": "main", "repo": {"full_name": "b7n0de/proofbundle", "fork": False}}
FORK = {"ref": "patch-1", "repo": {"full_name": "outside-author/proofbundle", "fork": True}}
BRANCH = {"ref": "fix/x", "repo": {"full_name": "b7n0de/proofbundle", "fork": False}}
_ABSENT = object()
#: The four associations, written here and not read from the gate, so the cases stand against a gate without them.
OUTSIDE = ("CONTRIBUTOR", "FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER", "NONE")


def _judge(tmp_path, capsys, *, association="FIRST_TIME_CONTRIBUTOR", head=FORK, base=BASE, body=BODY,
           milestone=MILESTONE):
    pr = {"number": 587, "milestone": milestone, "created_at": "2026-12-11T09:00:00Z",
          "user": {"login": "outside-author", "type": "User"}}
    for key, value in (("author_association", association), ("head", head), ("base", base), ("body", body)):
        if value is not _ABSENT:
            pr[key] = value
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"action": "synchronize", "pull_request": pr}), encoding="utf-8")
    code = GATE.main(["--event", str(event)])
    return code, capsys.readouterr().out


@pytest.mark.parametrize("association", OUTSIDE)
def test_green_a_fork_pull_request_of_an_outside_author_without_the_footer(tmp_path, capsys, association):
    code, out = _judge(tmp_path, capsys, association=association)
    assert code == 0, out
    assert out.splitlines()[0] == "pr-form: green"
    assert "(b) does not apply" in out and association in out, out


def test_the_outside_authors_are_the_four_github_gives_a_person_outside_the_repository():
    assert GATE.OUTSIDE_AUTHOR == set(OUTSIDE)


def test_green_whatever_the_description_ends_with(tmp_path, capsys):
    """The exemption is for (b) only: an empty description, a null one and one that ends with our footer all pass."""
    for body in (None, "", BODY + "\n\n" + GATE.FOOTER):
        code, out = _judge(tmp_path, capsys, body=body)
        assert code == 0, (body, out)


def test_red_a_the_milestone_is_still_asked(tmp_path, capsys):
    code, out = _judge(tmp_path, capsys, milestone=None)
    assert code == 1, out
    assert "(a) the pull request carries no milestone" in out, out
    assert "(b) the description" not in out, out


def test_red_c_an_attribution_is_still_refused(tmp_path, capsys):
    code, out = _judge(tmp_path, capsys, body=BODY + "\n\nGenerated with [ExampleTool](https://tool.example/)")
    assert code == 1, out
    assert "(c) the description carries a tool attribution" in out, out
    assert "(b) the description" not in out, out


def test_red_c_a_session_link_is_still_refused(tmp_path, capsys):
    """Codex prformfork_diff_r1: the attribution case alone would stay green under a gate that skipped only the session
    rule for these pull requests."""
    code, out = _judge(tmp_path, capsys, body=BODY + "\n\nSee https://tool.example/code/session_0000 for the run.")
    assert code == 1, out
    assert "(c) the description carries a session link" in out, out
    assert "(b) the description" not in out and "(a)" not in out, out


@pytest.mark.parametrize("sentence, name", [
    ("Written by the operating agent under a standing owner authorisation for Codex threads.",
     "the retired closing sentence of the operating agent"),
    ("Prepared with AI agent involvement, reviewed and submitted under human oversight.",
     "the retired closing sentence of human oversight"),
], ids=["operating-agent", "human-oversight"])
def test_red_c_a_retired_sentence_is_still_refused(tmp_path, capsys, sentence, name):
    """Codex prformfork_diff_r3: the third part of rule (c), each retired sentence alone, nothing else wrong."""
    code, out = _judge(tmp_path, capsys, body=BODY + "\n\n" + sentence)
    assert code == 1, out
    assert f"(c) the description carries {name}" in out, out
    assert "(b) the description" not in out and "(a)" not in out, out


def test_red_c_a_payload_without_the_body_field_is_still_not_measurable(tmp_path, capsys):
    """Codex prformfork_diff_r4: the branch for a missing `body` field, the other changed branch of `judge`."""
    code, out = _judge(tmp_path, capsys, body=_ABSENT)
    assert code == 1, out
    assert "(c) NOT MEASURABLE: the payload's pull request has no body field" in out, out
    assert "(b)" not in out.replace("(b) does not apply", ""), out


def test_red_b_a_payload_without_the_body_field_keeps_b_for_anyone_else(tmp_path, capsys):
    """The same branch outside the exemption: (b) and (c) are both NOT MEASURABLE, as on main."""
    code, out = _judge(tmp_path, capsys, body=_ABSENT, association="OWNER", head=BRANCH)
    assert code == 1, out
    assert "(b) NOT MEASURABLE: the payload's pull request has no body field" in out, out
    assert "(c) NOT MEASURABLE: the payload's pull request has no body field" in out, out


def test_red_c_without_the_parser_is_still_not_measurable(tmp_path, capsys, monkeypatch):
    """Codex prformfork_diff_r5: rule (c) unread is red for these pull requests as well, never a pass."""
    monkeypatch.setattr(GATE, "MarkdownIt", None)
    code, out = _judge(tmp_path, capsys)
    assert code == 1, out
    assert "(c) NOT MEASURABLE: the CommonMark parser markdown-it-py is not installed" in out, out
    assert "(b)" not in out.replace("(b) does not apply", ""), out


def test_red_c_a_description_that_is_not_text_is_still_not_measurable(tmp_path, capsys):
    code, out = _judge(tmp_path, capsys, body=["a", "list"])
    assert code == 1, out
    assert "(c) NOT MEASURABLE" in out and "(b) NOT MEASURABLE" not in out, out


@pytest.mark.parametrize("association", ["OWNER", "MEMBER", "COLLABORATOR", "MANNEQUIN", "contributor",
                                         "CONTRIBUTOR ", "", None, 7, ["CONTRIBUTOR"], {"CONTRIBUTOR": 1}, _ABSENT],
                         ids=["owner", "member", "collaborator", "mannequin", "lower-case", "trailing-space", "empty",
                              "null", "a-number", "a-list", "an-object", "absent"])
def test_red_b_a_fork_pull_request_of_anyone_else_keeps_the_footer_rule(tmp_path, capsys, association):
    code, out = _judge(tmp_path, capsys, association=association)
    assert code == 1, out
    assert "(b) the description does not end with exactly the house footer" in out, out
    assert "does not apply" not in out, out


@pytest.mark.parametrize("head, base", [
    (BRANCH, BASE),
    ({"repo": {"full_name": "B7N0DE/Proofbundle", "fork": True}}, BASE),
    ({"repo": {"full_name": " b7n0de/proofbundle\t", "fork": True}}, BASE),
    ({"repo": {"full_name": "b7n0de/proofbundle", "fork": True}}, {"repo": {"full_name": " b7n0de/proofbundle\t"}}),
    ({"repo": {"full_name": "outside-author/proofbundle", "fork": False}}, BASE),
    ({"repo": {"full_name": "outside-author/proofbundle", "fork": "true"}}, BASE),
    ({"repo": {"full_name": "outside-author/proofbundle"}}, BASE),
    ({"repo": None}, BASE),
    ({"ref": "patch-1"}, BASE),
    (None, BASE),
    (_ABSENT, BASE),
    ({"repo": {"full_name": "", "fork": True}}, BASE),
    ({"repo": {"full_name": " \t", "fork": True}}, BASE),
    ({"repo": {"full_name": 5, "fork": True}}, BASE),
    (FORK, {"repo": {"fork": False}}),
    (FORK, {"repo": {"full_name": ""}}),
    (FORK, {"repo": {"full_name": " \t"}}),
    (FORK, {"repo": None}),
    (FORK, _ABSENT),
    ("outside-author/proofbundle", BASE),
], ids=["a-branch-of-this-repository", "the-same-name-in-other-letter-case", "the-same-name-in-whitespace",
        "the-base-name-in-whitespace", "fork-false", "fork-as-text",
        "no-fork-field", "null-head-repo", "head-without-repo", "null-head", "no-head", "empty-head-name", "blank-head-name",
        "head-name-a-number", "base-without-name", "empty-base-name", "blank-base-name", "null-base-repo", "no-base", "head-as-text"])
def test_red_b_an_outside_author_whose_head_is_not_a_readable_fork_keeps_the_footer_rule(tmp_path, capsys, head, base):
    code, out = _judge(tmp_path, capsys, association="FIRST_TIME_CONTRIBUTOR", head=head, base=base)
    assert code == 1, out
    assert "(b) the description does not end with exactly the house footer" in out, out
    assert "does not apply" not in out, out


#: Every place of the two halves the gate reads, as a path into the pull request object.
_PLACES = [("head",), ("head", "repo"), ("head", "repo", "fork"), ("head", "repo", "full_name"),
           ("base",), ("base", "repo"), ("base", "repo", "full_name")]
#: The values a place can carry that are not the one the exemption needs, with the values that equal true in Python
#: without being it (1, 1.0); a name may be any other text, so text is a wrong value only where the place is not a name,
#: and true is the one right value where the place is `fork`.
_WRONG = [("absent", _ABSENT), ("null", None), ("text", "text"), ("number", 7), ("one", 1), ("one-float", 1.0),
          ("true", True), ("false", False), ("list", []), ("object", {})]


def _wrong(place, name):
    return not ((place[-1] == "full_name" and name == "text") or (place[-1] == "fork" and name == "true"))


def _with(place, value):
    """The payload of pull request 587 with one place replaced by a value, or removed."""
    head = {"ref": "main", "repo": {"full_name": "outside-author/proofbundle", "fork": True}}
    base = {"ref": "main", "repo": {"full_name": "b7n0de/proofbundle", "fork": False}}
    root = {"head": head, "base": base}
    *weg, last = place
    node = root
    for key in weg:
        node = node[key]
    if value is _ABSENT:
        del node[last]
    else:
        node[last] = value
    return root.get("head", _ABSENT), root.get("base", _ABSENT)


@pytest.mark.parametrize("place, value", [(p, v) for p in _PLACES for name, v in _WRONG if _wrong(p, name)],
                         ids=[f"{'.'.join(p)}-{name}" for p in _PLACES for name, _v in _WRONG if _wrong(p, name)])
def test_red_b_every_place_of_the_fork_half_with_a_wrong_value_keeps_the_footer_rule(tmp_path, capsys, place, value):
    """Codex prformfork_diff_r8: the class of an unreadable fork half, generated over every place and every wrong type
    instead of one case per finding."""
    head, base = _with(place, value)
    code, out = _judge(tmp_path, capsys, association="FIRST_TIME_CONTRIBUTOR", head=head, base=base)
    assert code == 1, out
    assert "(b) the description does not end with exactly the house footer" in out, out
    assert "does not apply" not in out, out


def test_control_the_generator_without_a_change_is_the_exempt_payload(tmp_path, capsys):
    """The control of the generator: with every place as it is, the payload is exempt."""
    head, base = _with(("head", "ref"), "main")
    code, out = _judge(tmp_path, capsys, head=head, base=base)
    assert code == 0, out


def test_counter_probe_without_the_exemption_the_fork_cases_are_red(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(GATE, "_is_outside_fork", lambda _pr: False)
    for association in OUTSIDE:
        code, out = _judge(tmp_path, capsys, association=association)
        assert code == 1, (association, out)
        assert "(b)" in out, out


def test_counter_probe_a_gate_that_reads_only_the_association_turns_a_branch_green(tmp_path, capsys, monkeypatch):
    """The cases of a branch of this repository can fail: an exemption by association alone lets them through."""
    monkeypatch.setattr(GATE, "_is_outside_fork", lambda pr: pr.get("author_association") in OUTSIDE)
    code, out = _judge(tmp_path, capsys, head=BRANCH)
    assert code == 0, out


def test_counter_probe_a_gate_that_reads_only_the_fork_turns_an_owner_green(tmp_path, capsys, monkeypatch):
    """The cases of an owner from a fork can fail: an exemption by the fork alone lets them through."""
    monkeypatch.setattr(GATE, "_is_outside_fork", lambda pr: (pr.get("head") or {}).get("repo", {}).get("fork") is True)
    code, out = _judge(tmp_path, capsys, association="OWNER")
    assert code == 0, out


def test_the_shape_of_pull_request_587_is_exempt(tmp_path, capsys):
    """The fields as measured on pull request 587 on 2026-12-12: FIRST_TIME_CONTRIBUTOR, head a fork, not the base."""
    head = {"ref": "main", "repo": {"full_name": "outside-author/proofbundle", "fork": True}}
    code, out = _judge(tmp_path, capsys, association="FIRST_TIME_CONTRIBUTOR", head=head)
    assert code == 0, out


def test_the_shape_of_our_own_pull_request_589_is_not(tmp_path, capsys):
    """The fields as measured on pull request 589: OWNER, head a branch of this repository."""
    code, out = _judge(tmp_path, capsys, association="OWNER", head=BRANCH)
    assert code == 1, out
    assert "(b)" in out, out


def test_dependabot_stays_ahead_of_the_fork_rule(tmp_path, capsys):
    """A Dependabot pull request is green by its own exemption and is not described as an outside fork."""
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"action": "opened", "pull_request": {
        "number": 349, "body": "", "milestone": None, "user": {"login": "dependabot[bot]", "type": "Bot"},
        "author_association": "NONE", "head": FORK, "base": BASE}}), encoding="utf-8")
    assert GATE.main(["--event", str(event)]) == 0
    out = capsys.readouterr().out
    assert "dependabot[bot]" in out and "does not apply" not in out, out


#: A workflow command at the start of the text and after a line break, in the description and in the fork's name.
_BODY_MARKS = "::warning::BODY-7f3a\n" + BODY + "\n::error::BODY-7f3a\n"
_FORK_MARKS = {"repo": {"full_name": "::error::FORK-7f3a/proofbundle\n::warning::FORK-7f3a", "fork": True}}


_NOTE = ("  (b) does not apply: the head is a fork, and the author association FIRST_TIME_CONTRIBUTOR is outside this "
         "repository")


@pytest.mark.parametrize("milestone, body, expected", [
    (MILESTONE, _BODY_MARKS, ["pr-form: green", _NOTE, "  milestone '7.1.0'"]),
    (None, _BODY_MARKS, ["pr-form: RED", _NOTE, "  (a) the pull request carries no milestone"]),
    (MILESTONE, _BODY_MARKS + "Generated with [ExampleTool](https://tool.example/)",
     ["pr-form: RED", _NOTE, "  (c) the description carries a tool attribution", "  milestone '7.1.0'"]),
], ids=["green", "red-a", "red-c"])
def test_the_exemption_prints_exactly_its_fixed_lines(tmp_path, capsys, milestone, body, expected):
    """Codex prformfork_diff_r1 and r2: the whole output of each run, so no part of the description or of the fork's
    name, marked or not, can reach it; the markers stand at the start of a line and after a line break."""
    code, out = _judge(tmp_path, capsys, head=_FORK_MARKS, body=body, milestone=milestone)
    assert code == (0 if expected[0] == "pr-form: green" else 1), out
    assert out.splitlines() == expected, out
