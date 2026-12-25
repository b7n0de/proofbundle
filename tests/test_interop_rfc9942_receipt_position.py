"""interop/rfc9942_receipt_position: ten RFC 9942 receipts, an oracle for them, and five paths of proofbundle.

Each vector is a Receipt of Inclusion for RFC9162_SHA256 (vds 1) with ES384 and a detached root. The signature covers
the root; tree-size and leaf-index stand in the unprotected header. expected.json comes from oracle.py, which recurses
over the tree shape of RFC 9162 Section 2.1.1 and shares no code with proofbundle. This module pins the bytes of every
vector and checks that git takes none of them for text, checks the oracle against expected.json and each case.json
against both, verifies the ES384 signature of each receipt with the cryptography package, and runs every case through
the paths of proofbundle against expected.json.
The checkpoint key of those paths is generated for the run and never written; the folder holds public keys only.

Planted changes show that the checks can fail: one byte of a vector, one value of expected.json, and three defects in
a copy of the oracle, each named by exactly the cases it changes.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

# The repository root by name, as tests/conftest.py derives repo-context modules: the sdist does not ship interop/,
# and from an extracted sdist this module is then skipped as N/A instead of failing on a missing file.
ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "interop" / "rfc9942_receipt_position"
ORACLE = FOLDER / "oracle.py"
SERVICE_PEM = FOLDER / "keys" / "receipt_service_es384_public.pem"

ATTRIBUTION = "proofbundle — RFC 9942 receipt position, synthetic test vector (2026-12-21)"
ISSUER = "https://log.example"
#: The origin and key name of the checkpoints this module signs with a key of its own run.
ORIGIN = "rfc9942-receipt-position.example/log"

CASES = [
    "A1_honest_7_5",
    "A2_size_8",
    "A3_size_6",
    "A4_size_255_to_256",
    "B1_equal_siblings_index_2_to_3",
    "B1k_control_distinct_index_2_to_3",
    "B2_equal_subtree_index_0_to_2",
    "B3_distant_copy_index_1_to_5",
    "B3b_distant_copy_honest_5",
    "B4_size_and_index_7_4_to_8_5",
]

#: SHA-256 of every file the folder holds besides its two Markdown texts, by path below the folder.
PINNED = {
    "expected.json": "80a54fbe4b893267a118cfcff4f891f6fcf9f138b8fc0cf31fb733c3969687ff",
    "keys/receipt_service_es384_public.pem": "bec55135eb86855798fbbe54c6a55def4778e821718952ef8ba54da8171db6ad",
    "oracle.py": "0ffa1bdc170acb28a1bb717f4f11b79f64a85d1c03e6da8f7c0b255312df15bb",
    "vectors/A1_honest_7_5/case.json": "8650c6bf15c72a8e03f8c7afe959ae831280b706bef1c6c2591920f76131130a",
    "vectors/A1_honest_7_5/entry.bin": "2e369f9d35512d27276a7d246d5315fc41c479bed598254ee5022a210c930f0b",
    "vectors/A1_honest_7_5/receipt.cbor": "5fdd24f417a1f293ba45e419978f1d0625fcbd1d425baf9b956487a981f75373",
    "vectors/A2_size_8/case.json": "fb03733917e8dca9e8e9cc0ab22ea51ed31a8952a32dec6dc4b1509d749a5646",
    "vectors/A2_size_8/entry.bin": "2e369f9d35512d27276a7d246d5315fc41c479bed598254ee5022a210c930f0b",
    "vectors/A2_size_8/receipt.cbor": "cf0f4a8d29b262da9131098f72d704fb15c56164472f5c673514d12d0ca00596",
    "vectors/A3_size_6/case.json": "f816797b00d4aed69952382c551cfce29152568e034930c9b98a6ea94f511e5c",
    "vectors/A3_size_6/entry.bin": "2e369f9d35512d27276a7d246d5315fc41c479bed598254ee5022a210c930f0b",
    "vectors/A3_size_6/receipt.cbor": "15a4933e161c4afa24ae55bc25494d8942b1e7e3ba5151f272f14d13c4cc429f",
    "vectors/A4_size_255_to_256/case.json": "380686d6d5ae6eea63795e49939bcf86679b8085be2697d848450877066d8c10",
    "vectors/A4_size_255_to_256/entry.bin": "2e369f9d35512d27276a7d246d5315fc41c479bed598254ee5022a210c930f0b",
    "vectors/A4_size_255_to_256/receipt.cbor": "730ed46680d96be0427e32e447351f52eada421ece896714e8d860693cc8d324",
    "vectors/B1_equal_siblings_index_2_to_3/case.json":
        "54174fc3e2534d592b2c05d463a46cb8aa820676aa4e7f29c6024aa61d20b49e",
    "vectors/B1_equal_siblings_index_2_to_3/entry.bin":
        "2e369f9d35512d27276a7d246d5315fc41c479bed598254ee5022a210c930f0b",
    "vectors/B1_equal_siblings_index_2_to_3/receipt.cbor":
        "cd9e8f643ceb0ea3a6c69da49c5566785669369c17da1ce1bf4f0e0a56e802be",
    "vectors/B1k_control_distinct_index_2_to_3/case.json":
        "78d3a8de71a02b619b9b271b0e0d411cd0dc02e279265a9f8ca82a25d6864221",
    "vectors/B1k_control_distinct_index_2_to_3/entry.bin":
        "2e369f9d35512d27276a7d246d5315fc41c479bed598254ee5022a210c930f0b",
    "vectors/B1k_control_distinct_index_2_to_3/receipt.cbor":
        "0f55c1d162a71f0333a18ae0244227f07b892d2c1db5f9dc90b73773371695e2",
    "vectors/B2_equal_subtree_index_0_to_2/case.json":
        "3a66364174a6aa64de4263eb8fe56b1915a25fa75c4ec68d080fd288b6ca2f42",
    "vectors/B2_equal_subtree_index_0_to_2/entry.bin":
        "2e369f9d35512d27276a7d246d5315fc41c479bed598254ee5022a210c930f0b",
    "vectors/B2_equal_subtree_index_0_to_2/receipt.cbor":
        "a4d0255616db6eea3df7e2f4ba89dd0db4121ae84489aaeb1590e8c2199c7826",
    "vectors/B3_distant_copy_index_1_to_5/case.json":
        "bcfefe3f3046bffd89a868ba1d51ece900c9d1daafe5dcbfe8bcf6b044bfb540",
    "vectors/B3_distant_copy_index_1_to_5/entry.bin":
        "2e369f9d35512d27276a7d246d5315fc41c479bed598254ee5022a210c930f0b",
    "vectors/B3_distant_copy_index_1_to_5/receipt.cbor":
        "c4af8afd3ef82bbc782e62251fac0b58a452f172ada3c2bf530ce267dd71c9cb",
    "vectors/B3b_distant_copy_honest_5/case.json":
        "5645ccf71d63c446e550fa91b75336e72a8d5cdd3b08b2ee42299a6291520ded",
    "vectors/B3b_distant_copy_honest_5/entry.bin":
        "2e369f9d35512d27276a7d246d5315fc41c479bed598254ee5022a210c930f0b",
    "vectors/B3b_distant_copy_honest_5/receipt.cbor":
        "73ac62e0acfc75c2454208c4d600e306e899774b839e9da7d1c2f70b93446e15",
    "vectors/B4_size_and_index_7_4_to_8_5/case.json":
        "8ed80924fff5a189c1f4c6ade99bb3789809f39833e57cdb2c016cdf4dd827d0",
    "vectors/B4_size_and_index_7_4_to_8_5/entry.bin":
        "2e369f9d35512d27276a7d246d5315fc41c479bed598254ee5022a210c930f0b",
    "vectors/B4_size_and_index_7_4_to_8_5/receipt.cbor":
        "105d5a7ad0617c2a1e4c0b0349acd2c38b86e98b6c345207714cafeb1a12342d",
}


#: The two texts of the folder that are not pinned.
UNPINNED = {"README.md", "RUN_RECORD.md"}


def _digest_mismatches(folder: Path) -> list[str]:
    """Every pinned path that is missing or holds other bytes, and every file of the folder that is neither pinned
    nor one of the two texts."""
    on_disk = {p.relative_to(folder).as_posix() for p in folder.rglob("*")
               if p.is_file() and "__pycache__" not in p.parts} - UNPINNED
    out = sorted(set(PINNED) ^ on_disk)
    out += sorted(rel for rel in set(PINNED) & on_disk
                  if hashlib.sha256((folder / rel).read_bytes()).hexdigest() != PINNED[rel])
    return out


def _load_oracle():
    """oracle.py as a module, loaded without writing a bytecode cache into the folder."""
    old, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec = importlib.util.spec_from_file_location("rfc9942_receipt_position_oracle", ORACLE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = old
    return mod


def _run_oracle(folder: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-B", str(folder / "oracle.py"), "--check", "--folder", str(folder)],
                          capture_output=True, text=True, timeout=300)


def _mismatches(p: subprocess.CompletedProcess) -> set:
    found = re.findall(r"^mismatch: (.*)$", p.stdout, re.M)
    return set(found[0].split(", ")) if found else set()


def _copy(tmp_path: Path) -> Path:
    dst = tmp_path / "folder"
    shutil.copytree(FOLDER, dst, ignore=shutil.ignore_patterns("__pycache__"))
    return dst


def _case(name: str) -> dict:
    return json.loads((FOLDER / "vectors" / name / "case.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def oracle():
    return _load_oracle()


@pytest.fixture(scope="module")
def expected() -> dict:
    return json.loads((FOLDER / "expected.json").read_text(encoding="utf-8"))["cases"]


@pytest.fixture(scope="module")
def checkpoint_signer():
    """An Ed25519 checkpoint key of this run. It lives in memory only and is never written."""
    from proofbundle.emit import generate_signer  # noqa: PLC0415
    return generate_signer()


# ---------------------------------------------------------------------------------------------------------------
# The bytes, the oracle and the records


def test_every_file_of_the_folder_but_its_two_texts_has_its_pinned_digest():
    assert len(PINNED) == 3 * len(CASES) + 3
    assert all((FOLDER / name).is_file() for name in UNPINNED)
    assert _digest_mismatches(FOLDER) == []


def test_git_takes_no_pinned_file_for_text():
    """A checkout that rewrote line ends would change the pinned bytes, and four receipts hold no NUL byte, so git
    would take them for text. .gitattributes unsets `text` for the folder."""
    paths = sorted(f"interop/rfc9942_receipt_position/{rel}" for rel in PINNED)
    try:
        p = subprocess.run(["git", "-C", str(ROOT), "check-attr", "-z", "text", "--", *paths],
                           capture_output=True, timeout=60)
    except FileNotFoundError:
        pytest.skip("NOT MEASURABLE: no git to read the attributes with")
    assert p.returncode == 0, p.stderr[-400:]
    fields = p.stdout.split(b"\0")[:-1]
    assert len(fields) == 3 * len(paths), fields[:6]
    seen = {fields[i].decode("utf-8"): fields[i + 2].decode("utf-8") for i in range(0, len(fields), 3)}
    assert seen == dict.fromkeys(paths, "unset")


def test_the_oracle_uses_the_standard_library_only():
    names = set()
    for node in ast.walk(ast.parse(ORACLE.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and not node.level:
            names.add(node.module.split(".")[0])
    assert names and names <= set(sys.stdlib_module_names), names - set(sys.stdlib_module_names)


def test_the_oracle_computes_expected_json_byte_for_byte():
    p = _run_oracle(FOLDER)
    assert p.returncode == 0, p.stdout[-800:] + p.stderr[-800:]
    assert p.stdout.splitlines()[0] == f"{len(CASES)} of {len(CASES)} cases match expected.json"


def test_each_case_json_carries_the_values_of_expected_json(expected):
    assert sorted(expected) == CASES
    assert sorted(p.name for p in (FOLDER / "vectors").iterdir()) == CASES
    for name in CASES:
        case = _case(name)
        assert case["case"] == name
        assert case["attribution"] == ATTRIBUTION
        assert (FOLDER / "vectors" / name / case["service_key"]).resolve() == SERVICE_PEM.resolve()
        assert case["expected"] == expected[name], name


def rfc9942_steps(name: str, oracle) -> dict:
    """RFC 9942 Section 5.2.1, both steps, with the cryptography package for the signature: the path applied to the
    entry at the claimed values gives a root, and the ES384 signature is checked over that root. Also whether the
    signature holds over the signed root, and the header values the signature step relies on."""
    from cryptography.exceptions import InvalidSignature  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec, utils  # noqa: PLC0415
    key = serialization.load_pem_public_key(SERVICE_PEM.read_bytes())
    spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    d = FOLDER / "vectors" / name
    receipt = oracle.read_receipt((d / "receipt.cbor").read_bytes())
    sig = receipt["signature"]
    der = utils.encode_dss_signature(int.from_bytes(sig[:48], "big"), int.from_bytes(sig[48:], "big"))

    def signed_over(root) -> bool:
        if root is None:
            return False
        try:
            key.verify(der, oracle.sig_structure(receipt["protected"], root), ec.ECDSA(hashes.SHA384()))
            return True
        except InvalidSignature:
            return False

    root = oracle.root_from(receipt["leaf_index"], receipt["tree_size"],
                            oracle.leaf_hash((d / "entry.bin").read_bytes()), receipt["path"])
    return {"key_is_p384": isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == "secp384r1",
            "alg_vds_payload": (receipt["alg"], receipt["vds"], receipt["payload"]),
            "kid_is_the_key_digest": receipt["kid"] == hashlib.sha256(spki).hexdigest().encode("ascii"),
            "signature_length": len(sig),
            "signed_over_the_signed_root": signed_over(bytes.fromhex(_case(name)["signed_root_hex"])),
            "rfc9942_5_2_1_receipt_verifies": signed_over(root)}


@pytest.mark.parametrize("name", CASES)
def test_the_signature_covers_the_signed_root_and_decides_like_the_oracle(name, oracle, expected):
    """The signature holds over the signed root of every vector, so the signature step decides as the oracle's
    comparison of roots does."""
    assert rfc9942_steps(name, oracle) == {
        "key_is_p384": True, "alg_vds_payload": (-35, 1, None), "kid_is_the_key_digest": True,
        "signature_length": 96, "signed_over_the_signed_root": True,
        "rfc9942_5_2_1_receipt_verifies": expected[name]["rfc9942_5_2_1_receipt_verifies"]}


# ---------------------------------------------------------------------------------------------------------------
# The paths of proofbundle


def proofbundle_paths(name: str, oracle, checkpoint_signer, workdir: Path) -> dict:
    """The results of four paths of proofbundle for one vector, under the names of expected.json:
    (1) merkle.verify_inclusion with the values of the receipt, (2) `proofbundle verify` on a bundle that carries
    them with the signed root, (3) the same with --trusted-checkpoint for the true size and the signed root, and
    (4) `proofbundle verify-proof` on a tlog-proof with the index and path of the receipt and that checkpoint."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: PLC0415

    from proofbundle import checkpoint, merkle, tlogproof  # noqa: PLC0415
    from proofbundle.cli import main  # noqa: PLC0415
    from proofbundle.emit import emit_bundle, generate_signer  # noqa: PLC0415
    work = Path(workdir)
    d = FOLDER / "vectors" / name
    case = _case(name)
    entry = (d / "entry.bin").read_bytes()
    receipt = oracle.read_receipt((d / "receipt.cbor").read_bytes())
    size, index, hashes = receipt["tree_size"], receipt["leaf_index"], receipt["path"]
    root = bytes.fromhex(case["signed_root_hex"])
    true_size = len(case["tree_entries_hex"])

    got = {"rfc9942_5_2_1_receipt_verifies": merkle.verify_inclusion(entry, index, size, hashes, root)}
    bundle = emit_bundle(entry, generate_signer())
    bundle["merkle"] = {"hash_alg": "sha256-rfc6962", "leaf_index": index, "tree_size": size,
                        "inclusion_proof_b64": [base64.b64encode(h).decode("ascii") for h in hashes],
                        "root_b64": base64.b64encode(root).decode("ascii")}
    bundle_path = work / "bundle.json"
    bundle_path.write_text(json.dumps(bundle, indent=1), encoding="utf-8")
    got["pb_cli_verify_exit"] = main(["verify", str(bundle_path)])

    vkey = checkpoint.vkey(ORIGIN, checkpoint_signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    note = checkpoint.sign_checkpoint(ORIGIN, true_size, root, checkpoint_signer, ORIGIN)
    note_path = work / "checkpoint.txt"
    note_path.write_text(note, encoding="utf-8")
    got["pb_cli_verify_with_checkpoint_exit"] = main(
        ["verify", str(bundle_path), "--trusted-checkpoint", str(note_path), "--checkpoint-vkey", vkey,
         "--expected-origin", ORIGIN])

    proof_path = work / "entry.tlog-proof"
    proof_path.write_text(tlogproof.format_tlog_proof(index, hashes, note), encoding="utf-8")
    got["pb_cli_verify_proof_exit"] = main(
        ["verify-proof", str(proof_path), "--payload-file", str(d / "entry.bin"), "--log-vkey", vkey,
         "--expected-origin", ORIGIN, "--json"])
    return got


def proofbundle_ccf_status(name: str) -> str:
    """(5) The status proofbundle.scitt_ccf, the reader of the CCF receipt profile, gives the receipt of one vector
    inside a Transparent Statement. Needs cbor2, the [scitt] extra."""
    import cbor2  # noqa: PLC0415
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

    from proofbundle import scitt_ccf  # noqa: PLC0415
    raw = (FOLDER / "vectors" / name / "receipt.cbor").read_bytes()
    spki = serialization.load_pem_public_key(SERVICE_PEM.read_bytes()).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    statement = cbor2.dumps(cbor2.CBORTag(18, [cbor2.dumps({1: -7}), {394: [raw]}, b"x", b"\x00" * 64]))
    v = scitt_ccf.verify_transparent_statement(statement, canonical_root=b"x",
                                               rp_trust={"scitt_ccf_services": {ISSUER: [spki]}})
    return v.receipts[0].status if v.receipts else v.status


@pytest.mark.parametrize("name", CASES)
def test_each_case_through_four_paths_of_proofbundle(name, oracle, expected, checkpoint_signer, tmp_path, capsys):
    got = proofbundle_paths(name, oracle, checkpoint_signer, tmp_path)
    capsys.readouterr()
    assert got == {k: expected[name][k] for k in got}


@pytest.mark.skipif(importlib.util.find_spec("cbor2") is None, reason="the scitt-ccf reader needs the [scitt] extra")
@pytest.mark.parametrize("name", CASES)
def test_the_ccf_reader_places_each_receipt_outside_its_profile(name, expected):
    assert proofbundle_ccf_status(name) == expected[name]["pb_scitt_ccf_status"]


# ---------------------------------------------------------------------------------------------------------------
# Planted changes: each must turn exactly what it changes


def test_a_changed_byte_in_a_vector_is_named_by_its_pin(tmp_path):
    folder = _copy(tmp_path)
    target = folder / "vectors" / "B1_equal_siblings_index_2_to_3" / "receipt.cbor"
    data = bytearray(target.read_bytes())
    data[-1] ^= 0x01
    target.write_bytes(bytes(data))
    assert _digest_mismatches(folder) == ["vectors/B1_equal_siblings_index_2_to_3/receipt.cbor"]


def test_a_changed_value_in_expected_json_is_named_by_the_oracle(tmp_path):
    folder = _copy(tmp_path)
    data = json.loads((folder / "expected.json").read_text(encoding="utf-8"))
    data["cases"]["B1_equal_siblings_index_2_to_3"]["pb_cli_verify_exit"] = 1
    (folder / "expected.json").write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    p = _run_oracle(folder)
    assert p.returncode == 1, p.stdout[-600:]
    assert _mismatches(p) == {"B1_equal_siblings_index_2_to_3"}, p.stdout[-600:]


ORACLE_DEFECTS = {
    "the sibling of a left step put on the left": (
        "            return node_hash(rec(m, k, p[:-1]), sib)\n",
        "            return node_hash(sib, rec(m, k, p[:-1]))\n",
        set(CASES)),
    "the accepted pairs counted up to the true size only": (
        "for size in range(1, 2 * n + 2)", "for size in range(1, n + 1)",
        set(CASES) - {"B1_equal_siblings_index_2_to_3", "B1k_control_distinct_index_2_to_3",
                      "B3_distant_copy_index_1_to_5"}),
    "the checkpoint path read at the claimed size": (
        "at_true_size = root_from(i, n, lh, p) == root", "at_true_size = root_from(i, s, lh, p) == root",
        {"A3_size_6"}),
}


@pytest.mark.parametrize("name", sorted(ORACLE_DEFECTS))
def test_a_planted_defect_in_the_oracle_is_caught_where_it_changes_a_result(tmp_path, name):
    old, new, changed = ORACLE_DEFECTS[name]
    folder = _copy(tmp_path)
    source = (folder / "oracle.py").read_text(encoding="utf-8")
    assert source.count(old) == 1, name
    (folder / "oracle.py").write_text(source.replace(old, new), encoding="utf-8")
    p = _run_oracle(folder)
    assert p.returncode == 1, p.stdout[-600:]
    assert _mismatches(p) == changed, p.stdout[-600:]
