#!/usr/bin/env python3
# BETRIEBSART: ci · .github/workflows/release.yml runs it in the job build-and-attest, right before the draft release
"""The files a tag run attaches to the draft release are exactly the attested ones, checked right before the draft.

FINDING (reading of the 7.0.0 release plan, round 30; owner answer B on card OA-969bbef1b7). The core rule asks
that every artifact made after the signing GO is checked before it is published and that its SHA-256 stands in
the log of the run. `release.yml` compared the built wheel and sdist with the owner-signed candidate pair before
any upload, but it wrote SHA256SUMS and a copy of the provenance for the release page and attached all four
files to the draft without their own digests in the log and with no check of the two page files beyond one that
the provenance is not empty.

WHAT THIS SCRIPT CHECKS. It first prints, for each of the four upload patterns of the draft step
(:data:`DRAFT_GLOBS`, the test holds them equal to the `files:` list in `release.yml`), the SHA-256 of every file
the pattern matches, and of the attestation output, or says that a file is absent or unreadable. Only then does
it check, and the first check that fails ends it with exit 1:

  1. The two recorded digests are digests, and the attestation output exists.
  2. Each pattern matches exactly one regular file: the wheel `proofbundle-<version>-*.whl`, the sdist
     `proofbundle-<version>.tar.gz`, `SHA256SUMS` and `proofbundle-<version>-provenance.intoto.jsonl`. The draft
     uploads what the patterns match, so a second match is refused rather than left unchecked.
  3. The wheel and the sdist have the digests the step `digests` recorded.
  4. `SHA256SUMS` holds exactly two lines, `<sha256>  <name>` for that wheel and that sdist.
  5. The provenance copy is byte for byte the file the attestation action named as its output `bundle-path`.
  6. That file holds exactly one Sigstore bundle, whose DSSE envelope carries an in-toto Statement v1 whose
     subject list is exactly two entries, that wheel and that sdist, each with exactly its recorded sha256.

WHAT IT DOES NOT CHECK. It verifies no signature. `release.yml` runs `gh attestation verify --bundle` on the same
attestation output in the next step, so the signature checked there is the one over the statement read here.

CLI:
  python scripts/release_page_files_match_attested.py --version X.Y.Z --wheel-sha256 HEX --sdist-sha256 HEX \\
      --bundle PATH [--repo DIR]

Exit 0 when every check holds, 1 otherwise; every refusal says why.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

#: The upload patterns of the draft step in `release.yml`, in its order, by role. The test reads the step and
#: holds its `files:` list equal to these patterns, so the check and the upload select the same files.
DRAFT_GLOBS = (
    ("wheel", "dist/*.whl"),
    ("sdist", "dist/*.tar.gz"),
    ("sums", "release-assets/SHA256SUMS"),
    ("provenance", "release-assets/*-provenance.intoto.jsonl"),
)

_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
_BUNDLE_MEDIA_PREFIX = "application/vnd.dev.sigstore.bundle"
_INTOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
_STATEMENT_V1 = "https://in-toto.io/Statement/v1"


class Refusal(Exception):
    """One check does not hold; the message says which and why."""


def _b64(text: str) -> bytes:
    """The payload of the envelope through the strict decoder of this package: standard alphabet, canonical
    padding, no second spelling of the same bytes."""
    from proofbundle._wire_b64 import decode_b64  # noqa: PLC0415
    from proofbundle.errors import ProofBundleError  # noqa: PLC0415
    try:
        return decode_b64(text)
    except (ProofBundleError, ValueError, TypeError):
        raise Refusal("the bundle has a payload that is not canonical base64 text") from None


def _strict(raw: bytes, what: str):
    from proofbundle._strict_json import loads_strict  # noqa: PLC0415
    from proofbundle.errors import ProofBundleError  # noqa: PLC0415
    try:
        return loads_strict(raw)
    except (ProofBundleError, ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise Refusal(f"{what} is not valid strict JSON: {exc}") from None


def _digest_line(p: Path, label: str) -> tuple:
    """``(line, sha256 or None)`` for one file, never raising: a file that cannot be read is said so."""
    try:
        if not p.exists():
            return f"absent {label}", None
        if not p.is_file():
            return f"not a regular file {label}", None
        h = hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError as exc:
        return f"unreadable {label}: {exc}", None
    return f"sha256 {h}  {label}", h


def log_digests(repo: Path, bundle_path: Path, say) -> dict:
    """Prints a line for every file each upload pattern matches and for the attestation output, before any
    check; returns ``{role: [matched paths]}``."""
    found = {}
    for role, pattern in DRAFT_GLOBS:
        paths = sorted(repo.glob(pattern))
        found[role] = paths
        if not paths:
            say(f"absent {role} {pattern}")
        for p in paths:
            say(_digest_line(p, f"{role} {p.relative_to(repo)}")[0])
    say(_digest_line(bundle_path, f"attestation output {bundle_path}")[0])
    return found


def check_selection(found: dict, version: str) -> dict:
    """Each pattern matches exactly one regular file of the expected name; returns ``{role: path}``."""
    names = {
        "wheel": re.compile(re.escape(f"proofbundle-{version}-") + r"[^/]+\.whl"),
        "sdist": re.compile(re.escape(f"proofbundle-{version}.tar.gz")),
        "sums": re.compile("SHA256SUMS"),
        "provenance": re.compile(re.escape(f"proofbundle-{version}-provenance.intoto.jsonl")),
    }
    pattern = dict(DRAFT_GLOBS)
    chosen = {}
    for role, paths in found.items():
        if len(paths) != 1:
            raise Refusal(f"the draft pattern {pattern[role]} matches {len(paths)} files, expected exactly one: "
                          f"{[str(p) for p in paths]}")
        p = paths[0]
        if not p.is_file():
            raise Refusal(f"{p} is not a regular file")
        if not names[role].fullmatch(p.name):
            raise Refusal(f"{p.name} is not the {role} of version {version}")
        chosen[role] = p
    return chosen


def check_sums(text: str, expected: dict) -> None:
    """SHA256SUMS names exactly the wheel and the sdist, each with its recorded digest."""
    seen: dict = {}
    for line in text.splitlines():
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


def bundle_subjects(raw: bytes) -> list:
    """The subject list of the one statement in the bundle file, as ``[(name, sha256), ...]`` in its order;
    refuses a file that does not hold exactly one well-formed bundle."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Refusal(f"the provenance is not UTF-8: {exc}") from None
    lines = [ln for ln in text.split("\n") if ln.strip()]
    if len(lines) != 1:
        raise Refusal(f"the provenance holds {len(lines)} bundles, expected exactly one")
    bundle = _strict(lines[0].encode("utf-8"), "the bundle")
    if not isinstance(bundle, dict):
        raise Refusal("the bundle is not a JSON object")
    media = bundle.get("mediaType")
    if not isinstance(media, str) or not media.startswith(_BUNDLE_MEDIA_PREFIX):
        raise Refusal(f"the bundle has media type {media!r}, not a Sigstore bundle")
    env = bundle.get("dsseEnvelope")
    if not isinstance(env, dict) or env.get("payloadType") != _INTOTO_PAYLOAD_TYPE:
        raise Refusal(f"the bundle carries no DSSE envelope with payload type {_INTOTO_PAYLOAD_TYPE}")
    payload = env.get("payload")
    if not isinstance(payload, str):
        raise Refusal("the bundle has a payload that is not canonical base64 text")
    body = _b64(payload)
    statement = _strict(body, "the statement of the bundle")
    if not isinstance(statement, dict) or statement.get("_type") != _STATEMENT_V1:
        raise Refusal("the statement of the bundle is not an in-toto Statement v1")
    items = statement.get("subject")
    if not isinstance(items, list):
        raise Refusal("the statement of the bundle has no subject list")
    subjects = []
    for item in items:
        name = item.get("name") if isinstance(item, dict) else None
        digest = item.get("digest") if isinstance(item, dict) else None
        if not isinstance(name, str) or not isinstance(digest, dict) or set(digest) != {"sha256"} \
                or not isinstance(digest["sha256"], str) or not _HEX64.fullmatch(digest["sha256"]):
            raise Refusal(f"the statement names a subject that is not a name with exactly one sha256 digest: {item!r}")
        subjects.append((name, digest["sha256"]))
    return subjects


def check(repo: Path, version: str, wheel_sha256: str, sdist_sha256: str, bundle_path: Path, say=print) -> None:
    """Logs every digest first, then raises Refusal at the first check that does not hold."""
    found = log_digests(repo, bundle_path, say)
    for what, value in (("--wheel-sha256", wheel_sha256), ("--sdist-sha256", sdist_sha256)):
        if not _HEX64.fullmatch(value or ""):
            raise Refusal(f"{what} is {value!r}, not a recorded sha256 digest")
    if not bundle_path.is_file():
        raise Refusal(f"the attestation output {bundle_path} is absent")
    files = check_selection(found, version)
    expected = {files["wheel"].name: wheel_sha256, files["sdist"].name: sdist_sha256}
    for role in ("wheel", "sdist"):
        if hashlib.sha256(files[role].read_bytes()).hexdigest() != expected[files[role].name]:
            raise Refusal(f"the {role} {files[role].name} is not the one the step `digests` recorded")
    check_sums(files["sums"].read_text(encoding="utf-8"), expected)
    if files["provenance"].read_bytes() != bundle_path.read_bytes():
        raise Refusal(f"{files['provenance'].name} is not byte for byte the attestation output {bundle_path}")
    subjects = bundle_subjects(bundle_path.read_bytes())
    if len(subjects) != 2 or len({n for n, _ in subjects}) != 2 or dict(subjects) != expected:
        raise Refusal(f"the statement names the subjects {subjects}, expected exactly {sorted(expected.items())}")
    say("OK: the files for the release page are exactly the attested ones")


def main(argv: list | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--version", required=True, help="the version of the tag, without the leading v")
    p.add_argument("--wheel-sha256", required=True)
    p.add_argument("--sdist-sha256", required=True)
    p.add_argument("--bundle", required=True, type=Path, help="the output bundle-path of the attestation step")
    p.add_argument("--repo", type=Path, default=Path.cwd(), help="the checkout (default: the current directory)")
    args = p.parse_args(argv)
    try:
        check(args.repo.resolve(), args.version, args.wheel_sha256, args.sdist_sha256, args.bundle)
    except (Refusal, OSError) as exc:
        print(f"NOT THE ATTESTED FILES: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
