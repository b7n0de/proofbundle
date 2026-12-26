"""Who signed an RFC 3161 token is decided against the roots of the relying party alone.

A root that came with the token or with the anchor ends no path, and every certificate of the signer's serial number
has to stand on a path of its own. Both are held here on the anchor and on the Sigstore adapter, together with the
honest forms that must keep verifying. All keys and tokens are made in this file.
"""
import base64
import datetime
import functools
import hashlib
import math
import unittest
from types import SimpleNamespace
from unittest import mock

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from proofbundle.anchors import verify_anchors
from proofbundle.policy import PolicyError, load_policy
from proofbundle.signature import _certificate_key_refusal, _is_probable_prime

try:
    import rfc3161_client
    _HAS_TSA = True
except ImportError:
    _HAS_TSA = False

TARGET = hashlib.sha256(b"receipt").digest()
IDENTITY = bytes([1]) + bytes(31)          # the Ed25519 identity point: (R = identity, S = 0) verifies for every message
TSA = [ExtendedKeyUsageOID.TIME_STAMPING]


@functools.lru_cache(maxsize=None)
def key(name):
    """One RSA key per name; ``name`` only tells the keys apart."""
    return rsa.generate_private_key(65537, 2048)


def der(cert):
    return cert.public_bytes(Encoding.DER)


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def tlv(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    size = (n.bit_length() + 7) // 8
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([128 | size]) + n.to_bytes(size, "big")) + body


def oid(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    out = bytes([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 127]
        while arc := arc >> 7:
            chunk.append(128 | (arc & 127))
        out += bytes(reversed(chunk))
    return tlv(6, out)


def integer(n):
    return tlv(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def cert(subject, issuer, public, signer, *, ca, serial, purposes=None, path_length=None, since=2015, until=2045,
         basic=True, extra=None, signs=True, usage=True, critical=None):
    def name(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
    b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer)).public_key(public)
         .serial_number(serial).not_valid_before(datetime.datetime(since, 1, 1))
         .not_valid_after(datetime.datetime(until, 1, 1)))
    if basic:
        b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
    if basic and usage:
        b = b.add_extension(x509.KeyUsage(not ca, False, False, False, False, ca and signs, ca, False, False), critical=True)
    if purposes is not None:
        b = b.add_extension(x509.ExtendedKeyUsage(purposes), critical=not ca if critical is None else critical)
    if extra is not None:
        b = b.add_extension(extra, critical=True)
    return b.sign(signer, None if isinstance(signer, ed25519.Ed25519PrivateKey) else hashes.SHA256())


def rsa_with(number):
    return tlv(0x30, oid("1.2.840.113549.1.1." + number), tlv(5))


def signed_anew(made, sign, *swaps, algorithm=rsa_with("11")):
    """``made``, signed with RSA and SHA-256, with each (old, new) of ``swaps``, of one length, replaced in its signed
    part, ``algorithm`` as its signature algorithm inside and outside, and ``sign(signed part)`` as its signature."""
    assert made.tbs_certificate_bytes[1] == 0x82 and all(len(old) == len(new) for old, new in swaps)
    body = made.tbs_certificate_bytes[4:]
    for old, new in (*swaps, (rsa_with("11"), algorithm)):
        assert body.count(old) == 1
        body = body.replace(old, new)
    tbs = tlv(0x30, body)
    return x509.load_der_x509_certificate(tlv(0x30, tbs, algorithm, tlv(3, b"\x00", sign(tbs))))


def key_unread(made):
    """``made`` with an algorithm for its key that no library knows; the signature no longer fits."""
    known, foreign = oid("1.2.840.113549.1.1.1"), oid("1.2.840.113549.1.1.99")
    raw = der(made)
    assert raw.count(known) == 1
    return x509.load_der_x509_certificate(raw.replace(known, foreign))


def token(signer, signing_key, certs, message=TARGET):
    """A granted TimeStampResp for ``message`` at 2016-01-01, naming ``signer``, signed by ``signing_key``."""
    sha256 = tlv(0x30, oid("2.16.840.1.101.3.4.2.1"), tlv(5))
    tst_type = oid("1.2.840.113549.1.9.16.1.4")
    tst = tlv(0x30, integer(1), oid("1.2.3.4.1"), tlv(0x30, sha256, tlv(4, hashlib.sha256(message).digest())),
              integer(1), tlv(0x18, b"20160101000000Z"))
    attrs = sorted([tlv(0x30, oid("1.2.840.113549.1.9.3"), tlv(0x31, tst_type)),
                    tlv(0x30, oid("1.2.840.113549.1.9.4"), tlv(0x31, tlv(4, hashlib.sha256(tst).digest())))])
    signature = signing_key.sign(tlv(0x31, *attrs), padding.PKCS1v15(), hashes.SHA256())
    info = tlv(0x30, integer(1), tlv(0x30, signer.issuer.public_bytes(), integer(signer.serial_number)), sha256,
               tlv(0xA0, *attrs), tlv(0x30, oid("1.2.840.113549.1.1.1"), tlv(5)), tlv(4, signature))
    bag = [tlv(0xA0, *sorted(der(c) for c in certs))] if certs else []
    signed = tlv(0x30, integer(3), tlv(0x31, sha256), tlv(0x30, tst_type, tlv(0xA0, tlv(4, tst))), *bag, tlv(0x31, info))
    return tlv(0x30, tlv(0x30, integer(0)), tlv(0x30, oid("1.2.840.113549.1.7.2"), tlv(0xA0, signed)))


def root(name="Root", who="root", serial=1, **kw):
    return cert(name, name, key(who).public_key(), key(who), ca=True, serial=serial, **kw)


def leaf(issuer="Root", signer="root", who="tsa", serial=8, purposes=TSA, **kw):
    return cert("TSA", issuer, key(who).public_key(), key(signer), ca=False, serial=serial, purposes=purposes, **kw)


def anchor(tok, trusted, **frozen):
    entry = {"type": "rfc3161-tsa", "target": "receipt", "canonicalRoot": b64(TARGET), "proof": b64(tok), "frozen": frozen}
    return verify_anchors([entry], target_roots={"receipt": TARGET}, require="rfc3161-tsa",
                          rp_trust={"trusted_tsa_roots": [b64(der(c)) for c in trusted]})


@unittest.skipUnless(_HAS_TSA, "needs proofbundle[anchors] (rfc3161-client)")
class TestTheAnchor(unittest.TestCase):
    def passes(self, tok, trusted, **frozen):
        res = anchor(tok, trusted, **frozen)
        self.assertEqual(res["status"], "PASS", res)
        self.assertTrue(res["require_met"])

    def refused(self, tok, trusted, **frozen):
        res = anchor(tok, trusted, **frozen)
        self.assertEqual(res["status"], "FAIL", res)
        self.assertFalse(res["require_met"])
        return res["results"][0]["detail"]

    @staticmethod
    def rule(tok, trusted, untrusted=()):
        """The path rule alone. The library may refuse a token first, for a reason of its own."""
        from proofbundle.anchors_rfc3161 import _require_signer_path
        _require_signer_path(rfc3161_client.decode_timestamp_response(tok), roots=list(trusted), untrusted=list(untrusted))

    def test_honest_tokens_keep_verifying(self):
        good = leaf()
        sub = cert("Sub", "Root", key("sub").public_key(), key("root"), ca=True, serial=2, purposes=TSA, path_length=0)
        below = leaf("Sub", "sub")
        with self.subTest("the signer's certificate in the token"):
            self.passes(token(good, key("tsa"), [good]), [root()])
        with self.subTest("the signer's certificate frozen in the anchor"):
            self.passes(token(good, key("tsa"), []), [root()], tsaCertDerB64=b64(der(good)))
        with self.subTest("the root of the relying party in the token as well"):
            self.passes(token(good, key("tsa"), [good, root()]), [root()])
        with self.subTest("an intermediate in the token"):
            self.passes(token(below, key("tsa"), [below, sub]), [root()])
        with self.subTest("an intermediate frozen in the anchor"):
            self.passes(token(below, key("tsa"), [below]), [root()], intermediateCertsDerB64=[b64(der(sub))])
        with self.subTest("a second root of the relying party"):
            self.passes(token(good, key("tsa"), [good]), [root("Other", "other"), root()])
        with self.subTest("a root without basicConstraints"):   # OpenSSL takes one of X.509 version 1 only
            self.rule(token(good, key("tsa"), [good]), [root(basic=False)])
        with self.subTest("an intermediate for any purpose"):
            for_all = cert("Sub", "Root", key("sub").public_key(), key("root"), ca=True, serial=2,
                           purposes=[ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE])
            self.rule(token(below, key("tsa"), [below, for_all]), [root()])
        with self.subTest("an intermediate that has the serial number of the signer"):
            twin = cert("Sub", "Root", key("sub").public_key(), key("root"), ca=True, serial=8)
            self.passes(token(below, key("tsa"), [below, twin]), [root()])

    def test_a_ca_that_changed_its_key_is_not_refused(self):
        # A self-issued certificate is not counted against the path length (RFC 5280 section 6.1.4 (l)). The rule
        # alone: what the library answers for two certificates of one name is its own matter.
        new = cert("Root", "Root", key("new").public_key(), key("root"), ca=True, serial=5)
        signer = leaf("Root", "new")
        for length in (None, 0):
            with self.subTest(path_length=length):
                self.rule(token(signer, key("tsa"), [signer, new]), [root(path_length=length)])

    def test_an_archived_path_signed_with_sha1_keeps_verifying(self):
        # The library verifies no such certificate, so the signature is checked with the issuer's key directly.
        sha1, curve = hashes.SHA1(), ec.SECP256R1()
        dsa_key = dsa.generate_private_key(2048)
        for why, algorithm, holder, stranger, scheme in (
                ("RSA", rsa_with("5"), key("root"), key("attacker"), (padding.PKCS1v15(), sha1)),
                ("RSA-PSS", tlv(0x30, oid("1.2.840.113549.1.1.10"), tlv(0x30)), key("root"), key("attacker"),
                 (padding.PSS(padding.MGF1(sha1), 20), sha1)),
                ("ECDSA", tlv(0x30, oid("1.2.840.10045.4.1")), ec.generate_private_key(curve),
                 ec.generate_private_key(curve), (ec.ECDSA(sha1),)),
                ("DSA", tlv(0x30, oid("1.2.840.10040.4.3")), dsa_key, dsa_key.parameters().generate_private_key(), (sha1,))):
            ca = cert("Old", "Old", holder.public_key(), holder, ca=True, serial=1)
            for who, holds in ((holder, True), (stranger, False)):
                signer = signed_anew(leaf("Old", "root"), lambda tbs: who.sign(tbs, *scheme), algorithm=algorithm)
                tok = token(signer, key("tsa"), [signer])
                with self.subTest(why, holds=holds):
                    if holds:
                        self.passes(tok, [ca])
                        self.rule(tok, [ca])
                    else:
                        with self.assertRaisesRegex(ValueError, "of the issuer's name did not sign it"):
                            self.rule(tok, [ca])
        with self.subTest("a scheme the certificate does not name"):
            ca = cert("Old", "Old", dsa_key.public_key(), dsa_key, ca=True, serial=1)
            mixed = signed_anew(leaf("Old", "root"), lambda tbs: dsa_key.sign(tbs, sha1),
                                algorithm=tlv(0x30, oid("1.2.840.10045.4.1")))
            with self.assertRaisesRegex(ValueError, "does not chain to a root of the relying party"):
                self.rule(token(mixed, key("tsa"), [mixed]), [ca])
        with self.subTest("MD5"):   # verified until 7.0.0, refused now
            old = signed_anew(leaf(), lambda tbs: key("root").sign(tbs, padding.PKCS1v15(), hashes.MD5()),
                              algorithm=rsa_with("4"))
            self.refused(token(old, key("tsa"), [old]), [root()])

    def test_an_unrelated_root_that_shares_the_signers_serial_number_refuses_nothing(self):
        good = leaf()
        for why, kw in {"valid": {}, "expired": dict(since=2010, until=2015), "not yet valid": dict(since=2020),
                        "without basicConstraints": dict(basic=False)}.items():
            other = root("Other", "other", 8, **kw)
            with self.subTest(why):
                self.passes(token(good, key("tsa"), [good]), [other, root()])
            with self.subTest(why, carried=True):   # the token may carry that root as well
                self.rule(token(good, key("tsa"), [good, other]), [other, root()])
        with self.assertRaisesRegex(ValueError, "is no time-stamping certificate"):   # asked when it is the only one
            self.rule(token(good, key("tsa"), []), [root("Other", "other", 8, basic=False)])

    def test_a_root_that_signs_tokens_itself_shares_its_serial_number_with_another_root(self):
        own = cert("TSA", "TSA", key("tsa").public_key(), key("tsa"), ca=False, serial=8, purposes=TSA)
        for carried, frozen in (([own], {}), ([], {"tsaCertDerB64": b64(der(own))})):
            tok = token(own, key("tsa"), carried)
            self.passes(tok, [own], **frozen)
            for why, kw in {"valid": {}, "expired": dict(since=2010, until=2015), "not yet valid": dict(since=2020),
                            "without basicConstraints": dict(basic=False)}.items():
                other = root("Other", "other", 8, **kw)
                with self.subTest(why, carried=bool(carried)):
                    self.passes(tok, [own, other], **frozen)
                    self.passes(tok, [other, own], **frozen)
                    self.refused(tok, [other], **frozen)

    def test_a_root_that_can_vouch_for_nothing_takes_no_part(self):
        good = leaf()
        tok = token(good, key("tsa"), [good])
        self.passes(tok, [root("Root", "root", 5, since=2010, until=2015), root()])
        self.assertIn("no root of the relying party can be used: a certificate of the path is not valid",
                      self.refused(tok, [root(since=2010, until=2015)]))

    def test_a_pinned_root_nobody_can_read_does_not_stop_the_next_one(self):
        from proofbundle.anchors_rfc3161 import _token_time, _usable_roots
        good, unreadable, honest = leaf(), key_unread(root()), root()
        with self.assertRaises(Exception):
            unreadable.public_key()
        tok = token(good, key("tsa"), [good])
        at = _token_time(rfc3161_client.decode_timestamp_response(tok))
        for roots in ([unreadable, honest], [honest, unreadable]):   # such a root reaches neither the library nor the rule
            self.assertEqual(_usable_roots(roots, at), [honest])
            self.passes(tok, roots)
            self.rule(tok, roots)
        self.assertIn("no root of the relying party can be used: a certificate of the path carries a refused key: key the "
                      "installed cryptography cannot read", self.refused(tok, [unreadable]))
        with self.assertRaisesRegex(ValueError, "does not chain to a root of the relying party"):
            self.rule(tok, [unreadable])
        with self.subTest("the signer itself"):   # a ValueError like every other refusal of the rule
            strange = key_unread(good)
            with self.assertRaisesRegex(ValueError, "carries a refused key: key the installed cryptography cannot read"):
                self.rule(token(strange, key("tsa"), [strange]), [root()])

    def test_the_subject_is_encoded_exactly_as_the_issuer_below_it(self):
        # RFC 5280 section 4.1.2.6. One name as UTF8String and as PrintableString is two encodings, whatever signed it.
        from proofbundle.anchors_rfc3161 import _written_names
        utf8, printable = tlv(0x0C, b"Root"), tlv(0x13, b"Root")
        for number, digest in (("11", hashes.SHA256()), ("5", hashes.SHA1())):
            def sign(tbs):
                return key("root").sign(tbs, padding.PKCS1v15(), digest)
            same = signed_anew(leaf(), sign, algorithm=rsa_with(number))
            other = signed_anew(leaf(), sign, (utf8, printable), algorithm=rsa_with(number))
            self.assertEqual((_written_names(same)[0].count(utf8), _written_names(other)[0].count(printable)), (1, 1))
            with self.subTest(digest=digest.name):
                self.rule(token(same, key("tsa"), [same]), [root()])
                self.refused(token(other, key("tsa"), [other]), [root()])
                with self.assertRaisesRegex(ValueError, "no known certificate carries the name of its issuer"):
                    self.rule(token(other, key("tsa"), [other]), [root()])
        for made in (root(), leaf(), x509.load_der_x509_certificate(TestAPinnedCertificateIsAPinnedKey.rebuilt(3, version=1))):
            self.assertEqual(_written_names(made), (made.issuer.public_bytes(), made.subject.public_bytes()))

    def test_a_token_that_carries_a_foreign_root_beside_an_honest_path_keeps_verifying(self):
        # A cross certificate: the relying party trusts Old, the token carries the self-signed New as well.
        cross = cert("New", "Old", key("new").public_key(), key("old"), ca=True, serial=3)
        signer = leaf("New", "new")
        self.passes(token(signer, key("tsa"), [signer, cross, root("New", "new", 4)]), [root("Old", "old")])

    def test_a_root_that_travels_along_is_no_trust_anchor(self):
        foreign = root("Foreign", "foreign")
        signer = leaf("Foreign", "foreign", "attacker")
        with self.subTest("control: without the foreign root the library itself refuses"):
            self.refused(token(signer, key("attacker"), [signer]), [root()])
        with self.subTest("control: the relying party that trusts the foreign root accepts"):
            self.passes(token(signer, key("attacker"), [signer]), [foreign])
        with self.subTest("in the token"):
            self.refused(token(signer, key("attacker"), [signer, foreign]), [root()])
        with self.subTest("as a frozen intermediate"):
            self.refused(token(signer, key("attacker"), [signer]), [root()], intermediateCertsDerB64=[b64(der(foreign))])
        with self.subTest("under the name of the trusted root"):
            twin, own = root("Root", "foreign", 77), leaf("Root", "foreign", "attacker")
            self.refused(token(own, key("attacker"), [own]), [root()], intermediateCertsDerB64=[b64(der(twin))])

    def test_a_second_certificate_with_the_signers_serial_number_is_refused(self):
        # Refused whichever of the two signed: the honest certificate beside it does not vouch for the other one.
        good = leaf()
        for other in ("Root", "Foreign"):
            foreign = root(other, "foreign", 77)
            bad = leaf(other, "foreign", "attacker")
            for who in ("attacker", "tsa"):
                tok = token(good, key(who), [good, bad, foreign])
                with self.subTest(issuer=other, signed_by=who):
                    self.refused(tok, [root()])
                    self.refused(tok, [root()], tsaCertDerB64=b64(der(good)))
                    with self.assertRaisesRegex(ValueError, "does not chain to a root of the relying party"):
                        self.rule(tok, [root()], [good])

    def test_each_rule_for_an_issuer_refuses(self):
        def path(**kw):
            args = dict(ca=True, serial=2)
            args.update(kw)
            sub = cert("Sub", "Root", key("sub").public_key(), key("root"), **args)
            signer = leaf("Sub", "sub")
            return token(signer, key("tsa"), [signer, sub])
        self.passes(path(), [root()])
        self.rule(path(), [root()])
        for why, (kw, reason) in {
                "no CA": (dict(ca=False), "an issuer is no CA"),
                "no CA, no keyUsage": (dict(ca=False, usage=False), "an issuer is no CA"),
                "no basicConstraints": (dict(basic=False), "an issuer has no basicConstraints"),
                "expired": (dict(until=2015, since=2014), "is not valid at the time of the token"),
                "not yet valid": (dict(since=2017), "is not valid at the time of the token"),
                "another purpose": (dict(purposes=[ExtendedKeyUsageOID.CODE_SIGNING]), "limited to other purposes"),
                "may not sign certificates": (dict(signs=False), "may not sign certificates"),
                "a critical extension nobody read": (dict(extra=x509.NameConstraints(
                    [x509.DNSName("example.com")], None)), r"the critical extension 2\.5\.29\.30, which this check")}.items():
            with self.subTest(why):
                self.refused(path(**kw), [root()])
                with self.assertRaisesRegex(ValueError, "does not chain to a root of the relying party: .*" + reason):
                    self.rule(path(**kw), [root()])
        good = leaf()
        for why, (kw, reason) in {   # a root may lack basicConstraints; the limits it does state hold all the same
                "may not sign certificates": (dict(extra=x509.KeyUsage(
                    True, False, False, False, False, False, False, False, False)), "may not sign certificates"),
                "another purpose": (dict(purposes=[ExtendedKeyUsageOID.CODE_SIGNING]), "limited to other purposes")}.items():
            with self.subTest("a root without basicConstraints", why=why):
                with self.assertRaisesRegex(ValueError, reason):
                    self.rule(token(good, key("tsa"), [good]), [root(basic=False, **kw)])
        orphan = leaf("Nobody", "root")
        with self.assertRaisesRegex(ValueError, "no known certificate carries the name of its issuer"):
            self.rule(token(orphan, key("tsa"), [orphan]), [root()])

    def test_a_certificate_of_the_signers_serial_number_that_is_no_time_stamping_one_is_refused(self):
        # Below the trusted root as well, so its path is sound: a certificate the root issued for something else.
        good = leaf()
        for why, kw in {"another purpose": dict(purposes=[ExtendedKeyUsageOID.CODE_SIGNING], critical=True),
                        "no purpose named": dict(purposes=None), "not critical": dict(critical=False)}.items():
            with self.subTest(why), self.assertRaisesRegex(ValueError, "is no time-stamping certificate"):
                self.rule(token(good, key("tsa"), [good, leaf("Root", "root", "sibling", **kw)]), [root()])

    def test_both_callers_ask_the_rule(self):
        # The library refuses some of the tokens of this file for reasons of its own, so the wiring is held by itself.
        from proofbundle.adapters import sigstore_bundle as sb
        good = leaf()
        tok, authority = token(good, key("tsa"), [good]), sb._Authority(uri="tsa", chain=(good, root()), start=0, end=None)
        self.passes(tok, [root()])
        self.assertEqual(sb._verify_timestamp(tok, TARGET, [authority]), 1451606400 * 10**9)
        with mock.patch("proofbundle.anchors_rfc3161._require_signer_path", side_effect=ValueError("the rule")) as asked:
            self.assertIn("the rule", self.refused(tok, [root()]))
            with self.assertRaises(sb._Fail):
                sb._verify_timestamp(tok, TARGET, [authority])
        self.assertEqual([c.kwargs.get("only") for c in asked.call_args_list], [None, good])

    def test_a_path_longer_than_a_ca_allows_is_refused(self):
        def path(length):
            first = cert("First", "Root", key("first").public_key(), key("root"), ca=True, serial=2, path_length=length)
            second = cert("Second", "First", key("second").public_key(), key("first"), ca=True, serial=3)
            signer = leaf("Second", "second")
            return token(signer, key("tsa"), [signer, first, second])
        self.passes(path(1), [root()])
        self.rule(path(1), [root()])
        self.refused(path(0), [root()])
        with self.assertRaisesRegex(ValueError, "the path is longer than a CA certificate allows"):
            self.rule(path(0), [root()])

    def test_a_path_deeper_than_the_bound_is_refused(self):
        def path(cas):
            chain = [cert(f"CA{n}", f"CA{n - 1}" if n else "Root", key(f"deep{n % 2}").public_key(),
                          key(f"deep{(n - 1) % 2}" if n else "root"), ca=True, serial=20 + n) for n in range(cas)]
            signer = leaf(f"CA{cas - 1}", f"deep{(cas - 1) % 2}")
            return token(signer, key("tsa"), [signer] + chain)
        self.rule(path(7), [root()])   # seven intermediates and the root: eight issuers
        with self.assertRaisesRegex(ValueError, "the path has more than 8 issuers"):
            self.rule(path(8), [root()])

    def test_the_search_for_an_issuer_is_bounded(self):
        signer = leaf("Many", "many")
        def crowd(size):
            return token(signer, key("tsa"), [signer] + [root("Many", f"crowd{n % 3}", 100 + n) for n in range(size)])
        with self.assertRaisesRegex(ValueError, "does not chain to a root of the relying party"):
            self.rule(crowd(5), [root()])
        with self.assertRaisesRegex(ValueError, "more than 64 candidate issuers"):
            self.rule(crowd(70), [root()])


@unittest.skipUnless(_HAS_TSA, "needs proofbundle[anchors] (rfc3161-client)")
class TestTheSigstoreAdapter(unittest.TestCase):
    def verify(self, tok, chain):
        from proofbundle.adapters import sigstore_bundle as sb
        return sb._verify_timestamp(tok, TARGET, [sb._Authority(uri="tsa", chain=tuple(chain), start=0, end=None)])

    def test_honest_tokens_keep_verifying(self):
        good = leaf()
        for tok in (token(good, key("tsa"), [good]), token(good, key("tsa"), []), token(good, key("tsa"), [good, root()])):
            self.assertEqual(self.verify(tok, [good, root()]), 1451606400 * 10**9)

    def test_a_token_by_another_key_than_the_named_tsa_certificate_is_refused(self):
        from proofbundle.adapters import sigstore_bundle as sb
        good = leaf()
        for other in ("Root", "Foreign"):
            bad = leaf(other, "foreign", "attacker")
            for who in ("attacker", "tsa"):
                with self.subTest(issuer=other, signed_by=who), self.assertRaises(sb._Fail) as caught:
                    self.verify(token(good, key(who), [good, bad, root(other, "foreign", 77)]), [good, root()])
                self.assertEqual(caught.exception.check, "timestamp-authority")

    def test_another_certificate_of_the_trusted_root_is_not_the_named_one(self):
        from proofbundle.adapters import sigstore_bundle as sb
        good = leaf()
        sibling = leaf("Root", "root", "sibling")   # issued by the trusted root as well, with the same serial number
        response = rfc3161_client.decode_timestamp_response(token(good, key("tsa"), [good, sibling]))
        from proofbundle.anchors_rfc3161 import _require_signer_path
        with self.assertRaisesRegex(ValueError, "not the TSA certificate the relying party names"):
            _require_signer_path(response, roots=[root()], untrusted=[], only=good)
        with self.assertRaises(sb._Fail):
            self.verify(token(good, key("sibling"), [good, sibling]), [good, root()])
        # An intermediate of the trusted root that has the number too: refused when the token carries it, and only then.
        twin = cert("Sub", "Root", key("sub").public_key(), key("root"), ca=True, serial=8)
        for carried, holds in (([good], True), ([], True), ([good, twin], False), ([twin], False)):
            response = rfc3161_client.decode_timestamp_response(token(good, key("tsa"), carried))
            with self.subTest(carried=len(carried), holds=holds):
                if holds:
                    _require_signer_path(response, roots=[root()], untrusted=[twin], only=good)
                else:
                    with self.assertRaisesRegex(ValueError, "not the TSA certificate the relying party names"):
                        _require_signer_path(response, roots=[root()], untrusted=[twin], only=good)


class Holds:
    """Stands for a certificate whose key is ``held``. It answers ``public_key()`` and nothing else: the rule may ask
    nothing the oldest cryptography the package allows (42) lacks."""

    def __init__(self, held):
        self.held = held

    def public_key(self):
        return self.held


class TestAPinnedCertificateIsAPinnedKey(unittest.TestCase):
    """A certificate whose key needs no secret to sign with is refused where it is pinned."""

    @staticmethod
    def weak_root():
        made = cert("Root", "Root", ed25519.Ed25519PublicKey.from_public_bytes(IDENTITY),
                    ed25519.Ed25519PrivateKey.generate(), ca=True, serial=1)
        return x509.load_der_x509_certificate(der(made)[:-64] + IDENTITY + bytes(32))

    @staticmethod
    def policy(cert_b64):
        return {"schema": "proofbundle/trust-policy/v0.2", "policy_id": "p",
                "anchors": {"require_anchor": "rfc3161-tsa", "trusted_tsa_roots": [cert_b64]}}

    def test_the_rule(self):
        self.assertIsNone(_certificate_key_refusal(root()))
        strong = ed25519.Ed25519PrivateKey.generate()
        self.assertIsNone(_certificate_key_refusal(cert("Root", "Root", strong.public_key(), strong, ca=True, serial=1)))
        self.assertIn("low-order Ed25519 key", _certificate_key_refusal(self.weak_root()))

    @staticmethod
    def stands_for(kind, **numbers):
        """A certificate whose key answers with ``numbers``, for a key the library builds no object from."""
        made = mock.Mock(spec=kind)
        made.public_numbers.return_value = SimpleNamespace(**numbers)
        return Holds(made)

    def test_an_ed448_key_of_small_order(self):
        prime = 2 ** 448 - 2 ** 224 - 1
        holder = ed448.Ed448PrivateKey.generate()
        self.assertIsNone(_certificate_key_refusal(Holds(holder.public_key())))
        zero = ed448.Ed448PublicKey.from_public_bytes(bytes(57))
        for message in (b"", b"one", b"two"):      # control: one constant signature verifies every message
            zero.verify(bytes(114), message)
        for y, sign, word in ((0, 0, "low-order"), (0, 128, "low-order"), (1, 0, "low-order"), (prime - 1, 0, "low-order"),
                              (prime, 0, "non-canonical"), (prime + 1, 0, "non-canonical"), (5, 1, "non-canonical")):
            made = mock.Mock(spec=ed448.Ed448PublicKey)
            made.public_bytes_raw.return_value = y.to_bytes(56, "little") + bytes([sign])
            with self.subTest(y=y, sign=sign):
                self.assertIn(f"{word} Ed448 key", _certificate_key_refusal(Holds(made)))
        made = cert("Root", "Root", zero, key("root"), ca=True, serial=1)
        with self.assertRaisesRegex(PolicyError, "low-order Ed448 key"):
            load_policy(self.policy(b64(der(made))))

    def test_an_rsa_key_that_leaves_every_message_unchanged(self):
        def refusal(n, e):
            return _certificate_key_refusal(self.stands_for(rsa.RSAPublicKey, n=n, e=e))
        private = key("root").private_numbers()
        n = private.public_numbers.n
        long = 1 + math.lcm(private.p - 1, private.q - 1)
        self.assertEqual(pow(12345, long, n), 12345)
        self.assertIn("an exponent above 256 bits", refusal(n, long))
        # A modulus of many primes p with p - 1 dividing one short number, so a short exponent does the same.
        step, primes = math.prod((2 ** 6, 3 ** 3, 5 ** 2, 7, 11, 13, 17, 19)), []
        divisors = [1]
        for prime, power in ((2, 6), (3, 3), (5, 2), (7, 1), (11, 1), (13, 1), (17, 1), (19, 1)):
            divisors = [d * prime ** k for d in divisors for k in range(power + 1)]
        for d in sorted(divisors, reverse=True):
            if math.prod(primes).bit_length() < 2048 and d > 2 and _is_probable_prime(d + 1):
                primes.append(d + 1)
        n = math.prod(primes)
        self.assertGreaterEqual(n.bit_length(), 2048)
        self.assertEqual(pow(12345, 1 + step, n), 12345)
        self.assertIn(f"public exponent {1 + step}, which", refusal(n, 1 + step))
        self.assertIsNone(refusal(n, 65537))
        for e in (0, 1, 2, 4, 65536):
            with self.subTest(e=e):
                self.assertIn(f"public exponent {e}, which", refusal(n, e))
        self.assertIsNone(refusal(n, 3))
        # The size is asked before any arithmetic, and a number of any length is refused without being written out.
        for big in ((1 << 16384 | 1, 65537), (n, 1 << 300), (1 << 10 ** 6 | 1, 1 << 10 ** 6 | 1)):
            self.assertIn("a modulus above 16384 bits or an exponent above 256 bits", refusal(*big))
        self.assertIsNone(refusal((1 << 16383) | 1, 65537))

    def test_a_dsa_key_outside_the_standard_sizes(self):
        real = dsa.generate_private_key(1024).public_key().public_numbers()
        base = real.parameter_numbers
        def refusal(y=real.y, **kw):
            numbers = SimpleNamespace(**{**dict(p=base.p, q=base.q, g=base.g), **kw})
            return _certificate_key_refusal(self.stands_for(dsa.DSAPublicKey, y=y, parameter_numbers=numbers))
        self.assertIsNone(refusal())
        even = (1 << 159) + 2
        self.assertEqual(pow(base.p - 1, even, base.p), 1)   # g = y = p - 1 has order 2 and passes the subgroup question
        for why, kw in {"q even": dict(q=even, g=base.p - 1, y=base.p - 1), "q composite": dict(q=(1 << 159) + 3),
                        "q short": dict(q=65537), "p long": dict(p=1 << 20000 | 1)}.items():
            with self.subTest(why):
                self.assertIn("no prime of 160, 224 or 256 bits", refusal(**kw))
        for why, kw in {"y = 1": dict(y=1), "g = 1": dict(g=1), "y = 0": dict(y=0), "g of another order": dict(g=2),
                        "y of another order": dict(y=2)}.items():
            with self.subTest(why):
                self.assertIn("g or y trivial or outside the subgroup of order q", refusal(**kw))

    def test_an_elliptic_curve_with_points_of_small_order_and_an_unknown_kind(self):
        for curve in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1(), ec.SECP256K1(), ec.BrainpoolP256R1()):
            made = ec.generate_private_key(curve).public_key()
            self.assertIsNone(_certificate_key_refusal(Holds(made)))
        binary = mock.Mock(spec=ec.EllipticCurvePublicKey)
        binary.curve = SimpleNamespace(name="sect163k1")
        self.assertIn("binary curve sect163k1", _certificate_key_refusal(Holds(binary)))
        self.assertIn("a kind this rule does not know", _certificate_key_refusal(Holds(object())))

    def test_the_primality_question(self):
        for prime in (2, 3, 5, 65537, 2 ** 127 - 1, 2 ** 255 - 19):
            self.assertTrue(_is_probable_prime(prime), prime)
        # Carmichael numbers and a strong pseudoprime to the first nine prime bases are composite, and so is 703, which
        # the first three bases taken from its digest do not betray.
        for composite in (0, 1, 4, 9, 561, 703, 41041, 3825123056546413051, (2 ** 127 - 1) * (2 ** 89 - 1)):
            self.assertFalse(_is_probable_prime(composite), composite)

    def test_an_rsa_key_with_exponent_one(self):
        self.assertIsNone(_certificate_key_refusal(x509.load_der_x509_certificate(self.rebuilt(65537))))
        loaded = x509.load_der_x509_certificate(self.rebuilt(1))   # cryptography 51 reads no such key, 42 and 49 do
        self.assertRegex(_certificate_key_refusal(loaded), "public exponent 1, which|installed cryptography cannot read")

    def test_the_rule_answers_for_every_certificate(self):
        # A caller that has to catch what the rule raises can take a key nobody judged for a key without a reason.
        for n in (0, 1, 2):
            with self.subTest(n=n):
                self.assertEqual(_certificate_key_refusal(self.stands_for(rsa.RSAPublicKey, n=n, e=3)),
                                 f"RSA key with the modulus {n}")
                self.assertIsNotNone(_certificate_key_refusal(x509.load_der_x509_certificate(self.rebuilt(3, n))))
        for raised in (ValueError("x"), TypeError("x"), RuntimeError("x"), RecursionError("x"), UnsupportedAlgorithm("x")):
            unread = mock.Mock(spec=["public_key"])
            unread.public_key.side_effect = raised
            with self.subTest(type(raised).__name__):
                self.assertIn(f"key the installed cryptography cannot read ({type(raised).__name__}: x)",
                              _certificate_key_refusal(unread))
        p = dsa.generate_private_key(1024).public_key().public_numbers().parameter_numbers
        for numbers in (dict(p=0, q=p.q, g=p.g), dict(p=1, q=p.q, g=p.g), dict(p=p.p, q=0, g=p.g), dict(p=0, q=0, g=0)):
            made = self.stands_for(dsa.DSAPublicKey, y=p.g, parameter_numbers=SimpleNamespace(**numbers))
            self.assertIn("DSA key", _certificate_key_refusal(made))

    def test_a_dsa_key_with_y_equal_to_one(self):
        real = dsa.generate_private_key(1024)
        params = real.public_key().public_numbers().parameter_numbers
        trivial = dsa.DSAPublicNumbers(1, params).public_key()
        self.assertIsNone(_certificate_key_refusal(cert("Root", "Root", real.public_key(), real, ca=True, serial=1)))
        self.assertIn("DSA key", _certificate_key_refusal(cert("Root", "Root", trivial, real, ca=True, serial=1)))

    @staticmethod
    def rebuilt(e, n=None, version=3):
        """The root's certificate with another exponent or modulus, rebuilt from its outer parts (the signature no longer
        fits)."""
        n = key("root").public_key().public_numbers().n if n is None else n
        rsa_alg = tlv(0x30, oid("1.2.840.113549.1.1.1"), tlv(5))
        spki = tlv(0x30, rsa_alg, tlv(3, b"\x00", tlv(0x30, integer(n), integer(e))))
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Root")]).public_bytes()
        alg = tlv(0x30, oid("1.2.840.113549.1.1.11"), tlv(5))
        tbs = tlv(0x30, *([tlv(0xA0, integer(version - 1))] if version > 1 else []), integer(1), alg, name,
                  tlv(0x30, tlv(0x17, b"150101000000Z"), tlv(0x17, b"450101000000Z")), name, spki)
        return tlv(0x30, tbs, alg, tlv(3, b"\x00", bytes(256)))

    def test_the_policy_loader(self):
        load_policy(self.policy(b64(der(root()))))
        with self.assertRaisesRegex(PolicyError, r"trusted_tsa_roots\[0\] is refused as a trusted certificate: low-order"):
            load_policy(self.policy(b64(der(self.weak_root()))))
        with self.assertRaisesRegex(PolicyError, r"trusted_tsa_roots\[0\] is refused as a trusted certificate: it is no "):
            load_policy(self.policy(b64(b"no certificate")))   # taken without a word until 7.0.1
        for unread in (key_unread(root()), x509.load_der_x509_certificate(self.rebuilt(3, 0))):   # a key nobody judged
            with self.assertRaisesRegex(PolicyError, r"trusted_tsa_roots\[0\] is refused as a trusted certificate: "):
                load_policy(self.policy(b64(der(unread))))

    def test_the_command_line(self):
        import argparse
        import os
        import tempfile

        from proofbundle.cli import _build_rp_trust
        with tempfile.TemporaryDirectory() as d:
            for name, made in (("good.der", root()), ("weak.der", self.weak_root()), ("unread.der", key_unread(root()))):
                with open(os.path.join(d, name), "wb") as fh:
                    fh.write(der(made))
            self.assertEqual(len(_build_rp_trust(argparse.Namespace(
                trusted_tsa_root=[os.path.join(d, "good.der")]))["trusted_tsa_roots"]), 1)
            for name, why in (("weak.der", "low-order"), ("unread.der", "key the installed cryptography cannot read")):
                with self.subTest(name), self.assertRaisesRegex(ValueError, "refused as a trusted certificate: " + why):
                    _build_rp_trust(argparse.Namespace(trusted_tsa_root=[os.path.join(d, name)]))

    def test_the_trusted_root_of_sigstore(self):
        from proofbundle.adapters import sigstore_bundle as sb
        for key_name in ("certificateAuthorities", "timestampAuthorities"):
            def entry(made):
                return [{"certChain": {"certificates": [{"rawBytes": b64(der(made))}]},
                         "validFor": {"start": "2015-01-01T00:00:00Z"}}]
            with self.subTest(key_name):
                self.assertEqual(len(sb._read_authorities(entry(root()), key_name)), 1)
                with self.assertRaisesRegex(sb._Unreadable, r"certificates\[0\] is refused as a trusted certificate: low-order"):
                    sb._read_authorities(entry(self.weak_root()), key_name)
                for unread in (key_unread(root()), x509.load_der_x509_certificate(self.rebuilt(3, 0))):
                    with self.assertRaises(sb._Unreadable):
                        sb._read_authorities(entry(unread), key_name)

    @unittest.skipUnless(_HAS_TSA, "needs proofbundle[anchors] (rfc3161-client)")
    def test_a_caller_that_skips_the_loader(self):
        weak = self.weak_root()
        made = cert("TSA", "Root", key("tsa").public_key(), ed25519.Ed25519PrivateKey.generate(), ca=False, serial=8,
                    purposes=TSA)
        signer = x509.load_der_x509_certificate(der(made)[:-64] + IDENTITY + bytes(32))
        signer.verify_directly_issued_by(weak)     # control: the library accepts a certificate nobody signed
        self.assertEqual(anchor(token(signer, key("tsa"), [signer]), [weak])["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
