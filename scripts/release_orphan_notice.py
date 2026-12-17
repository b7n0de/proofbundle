#!/usr/bin/env python3
# BETRIEBSART: ci · release.yml calls it in orphan-draft-notice
"""Say what a failed release run left behind on GitHub, measured on the releases of the repository, not inferred.

WHY THIS EXISTS. The notice used to read the results of the jobs and say "the draft was NOT published, no DOI". Two cases
made that sentence wrong or absent (Codex, reading r1 of the release page from the tag, 13 December 2026):
- the draft step creates the draft and then uploads its assets; when an upload fails, build-and-attest fails, the notice
  required its success and stayed silent, and the action names no release id, so the draft lay there unreported;
- when publish-release fails after its PATCH, for example in the read-back of the published page, the release IS public,
  and the notice still said it was not.
So the notice reads the releases of the repository (`gh api repos/<repo>/releases?per_page=100`, newest first, drafts
included with write access) and reports what carries the tag: each draft by its id, each published release by its id, or
that none does. A listing it cannot read is said to be NOT MEASURED, never "nothing lies".

SAYS ONLY WHAT IT READ (Codex, reading r1 of the release page slice, 16 December 2026, P1 3). A listing without a release of
the tag does not show that the run stopped before a draft: a draft may have been deleted or moved to another tag since. A
published release in the listing does not show when it was published. So the notice says what the listing holds and calls
the rest NOT MEASURED. When the run named a release id, the release read directly by that id is reported as well.

LIMITS. It sees the newest releases of the repository, at most 100, and says how many it read. The results of the jobs are
printed as they came and decide nothing. It always exits 0: the run is already red where it failed, and this job only has
to say what is there. It reads its arguments and the files they name, writes nothing, no network, standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def lies_liste(roh: bytes) -> "list | None":
    """The listing as a list of objects, or None when it is not one."""
    try:
        daten = json.loads(roh.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(daten, list) or not all(isinstance(r, dict) for r in daten):
        return None
    return daten


def lies_objekt(roh: bytes) -> "dict | None":
    """One release object read by its id, or None when it is not one."""
    try:
        daten = json.loads(roh.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return daten if isinstance(daten, dict) else None


def _id(r: dict) -> "str | None":
    """The id of a release as GitHub writes it, a positive integer, as text; None when the value is no such integer. AN ID
    THAT WAS NOT READ IS NEVER PRINTED AS ONE (Codex, reading r6 of the slice, P2 2: a draft without an id was named
    `id None`, and the line offered a DELETE path ending in /None)."""
    i = r.get("id")
    return str(i) if type(i) is int and i > 0 else None


def _ids(rs: list) -> str:
    """The ids of the releases `rs` as a line names them: every id read, and how many were not read."""
    gelesen = [x for x in (_id(r) for r in rs) if x is not None]
    teile = ["id " + ", ".join(gelesen)] if gelesen else []
    if len(gelesen) != len(rs):
        teile.append(f"{len(rs) - len(gelesen)} whose id is NOT MEASURED")
    return " and ".join(teile)


def meldung(liste: "list | None", repo: str, tag: str, release_id: str, ergebnisse: str,
            nach_id: "dict | None" = None, nach_id_gelesen: bool = False) -> list:
    """The annotation lines for the log of the run, in the order they are printed. `nach_id` is the release read directly
    by `release_id`; `nach_id_gelesen` says whether such a read was asked for."""
    vorn = f"{ergebnisse}." if ergebnisse else "The job results were not given."
    zeilen = []
    if liste is None:
        # THE TWO READS ARE JUDGED APART (Codex, reading r2 of the release page slice, P1 4): a listing that cannot be read
        # leaves the read by id standing, and the other way round.
        zeilen.append(f"::warning title=Release state not readable::{vorn} The releases of {repo} could not be read, so "
                      f"which releases of {tag} exist is NOT MEASURED. Look at the releases of the repository before "
                      f"running again or deleting anything.")
        entwuerfe = oeffentlich = unklar = []
    else:
        api = f"https://api.github.com/repos/{repo}/releases/"
        eigene = [r for r in liste if r.get("tag_name") == tag and str(r.get("url", "")).startswith(api)]
        # A LISTED RELEASE OF THE TAG THAT NAMES NO REPOSITORY IS NO ABSENCE (Codex, reading r3 of the release page slice, P2
        # 4): an object with the tag whose url is missing or names another repository was dropped, and the notice said none
        # of the releases carries the tag. Its state is not readable, so it is NOT MEASURED, and "none" is said only when no
        # object of the listing carries the tag at all.
        ungebunden = [r for r in liste if r.get("tag_name") == tag and r not in eigene]
        if ungebunden:
            zeilen.append(f"::warning title=Release state not readable::{vorn} The listing holds {len(ungebunden)} release(s) "
                          f"with the tag {tag} ({_ids(ungebunden)}) whose repository is not readable as {repo}; their "
                          f"state is NOT MEASURED.")
        # A DRAFT STATE IS A JSON BOOLEAN AND NOTHING ELSE (Codex, reading r4 of the slice, P2 4): `draft: 1` compared equal
        # to True in the membership test below and fell out of every list. Every other type is a state not read.
        entwuerfe = [r for r in eigene if r.get("draft") is True]
        oeffentlich = [r for r in eigene if r.get("draft") is False]
        unklar = [r for r in eigene if type(r.get("draft")) is not bool]
        # AN ENTRY WITHOUT A READABLE TAG IS NO ENTRY WITHOUT THIS TAG (reading r4, P2 4): whether it carries the tag is
        # not read, so "none carries the tag" is not said while one stands in the listing.
        ohne_tag = [r for r in liste if type(r.get("tag_name")) is not str or not r.get("tag_name")]
        if ohne_tag:
            zeilen.append(f"::warning title=Release state not readable::{vorn} The listing holds {len(ohne_tag)} release(s) "
                          f"({_ids(ohne_tag)}) without a readable tag; whether one of them carries {tag} is NOT "
                          f"MEASURED.")
        # EACH KIND SAYS WHAT IT IS, NOTHING ABOUT THE OTHERS (reading r2, P1 3): a draft shows neither that this run made
        # it nor that no release of the tag is public, so the lines never claim "no DOI" or "no public release".
        if entwuerfe:
            erste = next((x for x in (_id(r) for r in entwuerfe) if x is not None), None)
            weg = (f"Once its cause is known, discard it by its id: gh api -X DELETE repos/{repo}/releases/{erste}" if erste
                   else "Its release id is NOT MEASURED, so no command to discard it is given.")
            zeilen.append(f"::warning title=A draft of this tag is not published::{vorn} The listing holds a draft of "
                          f"{tag} ({_ids(entwuerfe)}); it is not published now. Whether this run made it is NOT "
                          f"MEASURED. {weg}")
        if oeffentlich:
            zeilen.append(f"::warning title=A release of this tag is published::{vorn} The release {tag} "
                          f"({_ids(oeffentlich)}) IS public, so its DOI may be minted. When it was published is not "
                          f"determined by this listing. Do not delete it; read the log of publish-release.")
        if unklar:
            zeilen.append(f"::warning title=Release state not readable::{vorn} The release {tag} ({_ids(unklar)}) "
                          f"names no draft state; whether it is public is NOT MEASURED.")
        if not eigene and not ungebunden and not ohne_tag:
            zeilen.append(f"::notice title=No release of this tag::{vorn} None of the {len(liste)} releases of {repo} read "
                          f"(the newest, at most 100) carries the tag {tag}. Whether this run made a draft before is NOT "
                          f"MEASURED: a draft deleted or moved to another tag since leaves no trace in this listing.")
        # THE ID OF THE RUN IS LOOKED UP IN THE WHOLE LISTING (Codex, reading r7 of the slice, P2 3: a release listed under
        # another tag was titled "not listed", and an unread id under another tag was not counted as an uncertainty).
        gelistet = entwuerfe + oeffentlich + unklar + ungebunden + ohne_tag
        anderswo = [r for r in liste if _id(r) == release_id and r not in gelistet]
        if release_id and release_id not in {_id(r) for r in gelistet}:
            if anderswo:
                t = anderswo[0].get("tag_name")
                zeilen.append(f"::warning title=The release of this run carries another tag::The run named the release "
                              f"id {release_id}; the listing shows it with the tag {t!r}, not {tag}.")
            elif any(_id(r) is None for r in liste):
                zeilen.append(f"::warning title=Release state not readable::The run named the release id {release_id}; "
                              f"whether the listing shows it is NOT MEASURED, since a release there has no readable id.")
            else:
                zeilen.append(f"::warning title=The release of this run is not listed::The run named the release id "
                              f"{release_id}, which none of the {len(liste)} releases read shows.")
    if release_id and nach_id_gelesen:
        if nach_id is None or _id(nach_id) != release_id:
            zeilen.append(f"::warning title=Release state not readable::The release id {release_id} of this run could not "
                          f"be read directly; its state is NOT MEASURED.")
        else:
            d = nach_id.get("draft")
            zustand = "a draft" if d is True else "public" if d is False else "of no readable draft state"
            # A TAG IS A STRING THAT IS NOT EMPTY (Codex, reading r5 of the slice, P2 5): a missing tag was printed as None.
            t = nach_id.get("tag_name")
            welcher = f"carries the tag {t!r}" if type(t) is str and t else "has a tag that is NOT MEASURED"
            zeilen.append(f"::notice title=The release of this run, read by its id::The release id {release_id} {welcher} "
                          f"and is {zustand}, read directly by its id.")
    return zeilen


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--releases-json", type=Path, required=True, help="the listing as `gh api` returned it, or an empty file")
    p.add_argument("--repo", required=True, help="owner/name")
    p.add_argument("--tag", required=True)
    p.add_argument("--release-id", default="", help="the id build-and-attest named, empty when it named none")
    p.add_argument("--results", default="", help="the job results, printed as they came")
    p.add_argument("--release-by-id-json", type=Path, default=None,
                   help="the release as `gh api repos/<repo>/releases/<id>` returned it, or an empty file")
    a = p.parse_args(argv)
    try:
        roh = a.releases_json.read_bytes()
    except OSError:
        roh = b""
    nach_id = None
    if a.release_by_id_json is not None:
        try:
            nach_id = lies_objekt(a.release_by_id_json.read_bytes())
        except OSError:
            nach_id = None
    for zeile in meldung(lies_liste(roh), a.repo, a.tag, a.release_id.strip(), a.results.strip(), nach_id,
                         a.release_by_id_json is not None):
        print(zeile)
    return 0


if __name__ == "__main__":
    sys.exit(main())
