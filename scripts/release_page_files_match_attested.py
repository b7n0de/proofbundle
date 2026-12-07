#!/usr/bin/env python3
# BETRIEBSART: ci · .github/workflows/release.yml runs it in the job build-and-attest, right before the draft release
"""The four files a tag run attaches to the draft release are the attested ones, checked right before the draft.

FINDING (reading of the 7.0.0 release plan, round 30; owner answer B on card OA-969bbef1b7). The core rule asks
that every artifact made after the signing GO is checked before it is published and that its SHA-256 stands in
the log of the run. `release.yml` compared the built wheel and sdist with the owner-signed candidate pair before
any upload, but it wrote SHA256SUMS and a copy of the provenance for the release page and attached all four
files to the draft without their own digests in the log and with no check of the two page files beyond one that
the provenance is not empty.

WHAT THIS SCRIPT CHECKS, in this order, and it prints the SHA-256 of each of the four files first, so that the
log carries them also when a check fails:

  1. `dist/` holds exactly one wheel and one sdist of the version, and their digests are the ones the step
     `digests` recorded and the provenance attests.
  2. `release-assets/SHA256SUMS` holds exactly two lines, `<sha256>  <name>` for that wheel and that sdist.
  3. `release-assets/proofbundle-<version>-provenance.intoto.jsonl` is byte for byte the file the attestation
     action named as its output `bundle-path`.
  4. Each line of that file is a Sigstore bundle whose DSSE envelope carries an in-toto Statement v1, and the
     subjects of all its statements are exactly that wheel and that sdist with their recorded digests.

WHAT IT DOES NOT CHECK. It verifies no signature: `release.yml` runs `gh attestation verify` beside it for that.
The statement is read with the strict JSON reader of this package, from the checkout of the tag.

CLI:
  python scripts/release_page_files_match_attested.py --version X.Y.Z --wheel-sha256 HEX --sdist-sha256 HEX \\
      --bundle PATH [--repo DIR]

Exit 0 when every check holds, 1 otherwise; every refusal says why.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
_BUNDLE_MEDIA_PREFIX = "application/vnd.dev.sigstore.bundle"
_INTOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
_STATEMENT_V1 = "https://in-toto.io/Statement/v1"


class Refusal(Exception):
    """One check does not hold; the message says which and why."""


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _strict(raw: bytes, what: str):
    from proofbundle._strict_json import loads_strict  # noqa: PLC0415
    from proofbundle.errors import ProofBundleError  # noqa: PLC0415
    try:
        return loads_strict(raw)
    except (ProofBundleError, ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise Refusal(f"{what} is not valid strict JSON: {exc}") from None


def _one(folder: Path, pattern: str, what: str) -> Path:
    found = sorted(p for p in folder.glob(pattern) if p.is_file())
    if len(found) != 1:
        raise Refusal(f"{folder} holds {len(found)} {what} files matching {pattern}, expected exactly one")
    return found[0]


def page_files(repo: Path, version: str) -> dict:
    """The four files by role, each required to exist as a regular file."""
    dist, assets = repo / "dist", repo / "release-assets"
    files = {
        "wheel": _one(dist, f"proofbundle-{version}-*.whl", "wheel"),
        "sdist": _one(dist, f"proofbundle-{version}.tar.gz", "sdist"),
        "sums": assets / "SHA256SUMS",
        "provenance": assets / f"proofbundle-{version}-provenance.intoto.jsonl",
    }
    for role in ("sums", "provenance"):
        if not files[role].is_file():
            raise Refusal(f"{files[role]} is absent")
    return files


def check_sums(text: str, expected: dict) -> None:
    """SHA256SUMS names exactly the wheel and the sdist, each with its recorded digest."""
    lines = text.splitlines()
    seen: dict = {}
    for line in lines:
        m = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line)
        if m is None:
            raise Refusal(f"SHA256SUMS line {line!r} is not of the form '<sha256>  <name>'")
        if m.group(2) in seen:
            raise Refusal(f"SHA256SUMS names {m.group(2)} twice")
        seen[m.group(2)] = m.group(1)
    if seen != expected:
        raise Refusal(f"SHA256SUMS names {seen}, the recorded digests are {expected}")
    if not text.endswith("\n"):
        raise Refusal("SHA256SUMS does not end with a line break")


def bundle_subjects(raw: bytes) -> dict:
    """``{name: sha256}`` over the subjects of every statement in the bundle file; refuses a malformed bundle."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Refusal(f"the provenance is not UTF-8: {exc}") from None
    lines = [ln for ln in text.split("\n") if ln.strip()]
    if not lines:
        raise Refusal("the provenance holds no bundle")
    subjects: dict = {}
    for n, line in enumerate(lines, 1):
        bundle = _strict(line.encode("utf-8"), f"bundle {n}")
        if not isinstance(bundle, dict):
            raise Refusal(f"bundle {n} is not a JSON object")
        media = bundle.get("mediaType")
        if not isinstance(media, str) or not media.startswith(_BUNDLE_MEDIA_PREFIX):
            raise Refusal(f"bundle {n} has media type {media!r}, not a Sigstore bundle")
        env = bundle.get("dsseEnvelope")
        if not isinstance(env, dict) or env.get("payloadType") != _INTOTO_PAYLOAD_TYPE:
            raise Refusal(f"bundle {n} carries no DSSE envelope with payload type {_INTOTO_PAYLOAD_TYPE}")
        payload = env.get("payload")
        try:
            body = base64.b64decode(payload, validate=True) if isinstance(payload, str) else None
        except (binascii.Error, ValueError):
            body = None
        if body is None:
            raise Refusal(f"bundle {n} has a payload that is not base64 text")
        statement = _strict(body, f"the statement of bundle {n}")
        if not isinstance(statement, dict) or statement.get("_type") != _STATEMENT_V1:
            raise Refusal(f"the statement of bundle {n} is not an in-toto Statement v1")
        items = statement.get("subject")
        if not isinstance(items, list) or not items:
            raise Refusal(f"the statement of bundle {n} names no subject")
        for item in items:
            name = item.get("name") if isinstance(item, dict) else None
            digest = item.get("digest") if isinstance(item, dict) else None
            if not isinstance(name, str) or not isinstance(digest, dict) or set(digest) != {"sha256"} \
                    or not isinstance(digest["sha256"], str) or not _HEX64.fullmatch(digest["sha256"]):
                raise Refusal(f"bundle {n} names a subject that is not a name with exactly one sha256 digest: {item!r}")
            if name in subjects and subjects[name] != digest["sha256"]:
                raise Refusal(f"the bundles name {name} with two digests")
            subjects[name] = digest["sha256"]
    return subjects


def check(repo: Path, version: str, wheel_sha256: str, sdist_sha256: str, bundle_path: Path, say=print) -> None:
    """Prints each line as it goes, the digests first; raises Refusal at the first check that does not hold."""
    for what, value in (("--wheel-sha256", wheel_sha256), ("--sdist-sha256", sdist_sha256)):
        if not _HEX64.fullmatch(value or ""):
            raise Refusal(f"{what} is {value!r}, not a recorded sha256 digest")
    files = page_files(repo, version)
    for role, p in files.items():
        say(f"sha256 {_sha256(p)}  {role} {p.relative_to(repo)}")
    say(f"sha256 {_sha256(bundle_path)}  attestation output {bundle_path}")
    expected = {files["wheel"].name: wheel_sha256, files["sdist"].name: sdist_sha256}
    if {files["wheel"].name: _sha256(files["wheel"]), files["sdist"].name: _sha256(files["sdist"])} != expected:
        raise Refusal("the wheel or the sdist in dist/ is not the one the step `digests` recorded")
    check_sums(files["sums"].read_text(encoding="utf-8"), expected)
    if files["provenance"].read_bytes() != bundle_path.read_bytes():
        raise Refusal(f"{files['provenance'].name} is not byte for byte the attestation output {bundle_path}")
    subjects = bundle_subjects(bundle_path.read_bytes())
    if subjects != expected:
        raise Refusal(f"the provenance attests {subjects}, the recorded digests are {expected}")
    say("OK: the four files for the release page are the attested ones")


def main(argv: list | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--version", required=True, help="the version of the tag, without the leading v")
    p.add_argument("--wheel-sha256", required=True)
    p.add_argument("--sdist-sha256", required=True)
    p.add_argument("--bundle", required=True, type=Path, help="the output bundle-path of the attestation step")
    p.add_argument("--repo", type=Path, default=Path.cwd(), help="the checkout (default: the current directory)")
    args = p.parse_args(argv)
    repo = args.repo.resolve()
    try:
        if not args.bundle.is_file():
            raise Refusal(f"the attestation output {args.bundle} is absent")
        check(repo, args.version, args.wheel_sha256, args.sdist_sha256, args.bundle)
    except (Refusal, OSError) as exc:
        print(f"NOT THE ATTESTED FILES: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
