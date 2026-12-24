"""No absolute path of a developer machine ships in the package.

A docstring in ``src/proofbundle/_membership.py`` named the home directory of the checkout a
measurement was taken in (it entered main after v6.1.0, so 6.2.0 would have been the first release
to ship it in the wheel). The path said nothing a reader of the package could use, and it named a
machine. This guard reads every text file under ``src/proofbundle`` and refuses a path under
``/home/<name>`` or ``/Users/<name>``, with or without a slash after the name. ``Users`` is read in
any case (``/users/<name>``), because the default macOS file system does not tell the two apart.
A slash may be written as JSON writes it, ``\\/`` (``\\/home\\/<name>``). Inside a ``file:`` URL
the path is refused when the URL names this machine: an empty host (``file:///home/<name>``) or
``localhost`` (``file://localhost/home/<name>``), which RFC 8089 reads as the same thing. RED on the
tree before this change, at that one line.

The first form wanted a slash after the name and refused any path that followed a slash, so the lens
on 8ecb6edf wrote three spellings past it: ``file:///home/<name>/x``, ``/home/<name>`` with nothing
after the name, and ``/Users/<name>`` at the end of a text. The lens on d5747000 wrote three more
(``file://localhost/home/<name>/x``, the JSON-escaped ``\\/home\\/<name>\\/x`` and a lowercase
``/users/<name>``) and two false alarms, decided below.

DECIDED, AND WHY. A request target after an HTTP method (``GET /home/index.html``) is a URL path on
a server, not a path on a machine, and is not refused. ``/home/NAME/`` IS refused: a placeholder has
the form of a path, and a form cannot tell a placeholder from a user called NAME; write a placeholder
as ``<name>``. NOT READ, and stated as limits: a ``file:`` URL that names another host
(``file://host/home/x``, a path on that host), a Windows path (a drive letter and backslashes), any
root other than ``/home`` and ``/Users`` (``/root``, ``/var/folders/...``), ``~`` and ``~name``, and
a name that starts with a decimal digit, ``\\d`` of Python's re, category Nd in the Unicode database of the
interpreter (a digit also starts a numbered directory such as ``/home/2024``, so the form cannot tell the two apart). A name that starts with another digit,
such as ² or ½, starts with a word character that is no decimal digit in the Unicode database of the
interpreter and is read (thirteenth delta reading of deep
gate E for 7.0.0, finding L6E13-02: this sentence said a name that starts with a digit is not read).

The lens on d6d89763 wrote two more past it: ``TRACE /home/x`` and ``CONNECT /home/x`` were refused
although both are HTTP methods (RFC 9110 section 9), and ``/home/`` followed by a name whose first
letter is not ASCII (a capital E with an acute accent) was not read at all, because the first letter
had to be ``[A-Za-z_]``. The method list now names all nine methods of RFC 9110 and RFC 5789, and the
first character is any word character of Python's re that is no decimal digit (``[^\\W\\d]``, which for a ``str``
pattern reads every letter, ``_`` and every other alphanumeric character, such as ² and ½, that the Unicode database
of the interpreter knows).
"""
from __future__ import annotations

import importlib.util
import io
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import _private_build_tree

SRC = Path(__file__).resolve().parents[1] / "src" / "proofbundle"

#: The HTTP methods whose request target is a URL path, each a fixed-width lookbehind of its own.
_HTTP_METHODS = ("GET", "PUT", "HEAD", "POST", "PATCH", "TRACE", "DELETE", "CONNECT",
                 "OPTIONS")

# A path segment that starts a path: not preceded by a word character, a dot, a dash, a slash or a
# backslash, so that a prose run such as "origin/root/tree-size" is no path (nor its JSON-escaped
# form), and not a request target after an HTTP method; or preceded by a `file:` URL that names this
# machine (empty host or `localhost`), whose next slash starts the path. The name ends where a word
# character or a dash no longer follows it, so the name alone is a path, and so is the name before a
# slash, a quote, a comma or the end of the text. The first character of the name is any word character
# of Python's re that is no decimal digit (`[^\W\d]`: a letter, `_`, or another alphanumeric character such
# as ² or ½ that the Unicode database of the interpreter knows), so a name that starts with such a character
# outside ASCII is read too.
_LOCAL_PATH = re.compile(
    r"(?:(?<![\w.\-/\\])" + "".join(rf"(?<!\b{m} )" for m in _HTTP_METHODS)
    + r"|(?<=(?i:file)://)|(?<=(?i:file://localhost)))"
    r"/(?:home|(?i:users))/[^\W\d][\w.\-]*(?![\w\-])")


def local_paths(text: str) -> list:
    """Every local absolute path in ``text``, as ``(line number, match)``. JSON's escaped solidus
    (``\\/``) is read as the slash it stands for, so an escaped path is the same path."""
    return [(n, m.group(0)) for n, line in enumerate(text.splitlines(), 1)
            for m in _LOCAL_PATH.finditer(line.replace("\\/", "/"))]


class NoLocalPathShipsInThePackage(unittest.TestCase):
    def test_no_file_under_src_names_a_home_directory(self):
        found = []
        for path in sorted(SRC.rglob("*")):
            if not path.is_file() or path.suffix in {".pyc", ".so", ".pyd"}:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            found += [f"{path.relative_to(SRC.parent)}:{n}: {m}" for n, m in local_paths(text)]
        self.assertEqual(found, [], "a machine-local path ships in the package")

    def test_the_guard_catches_the_forms_it_names(self):
        """Catch proof: the pattern finds the line this change removed and its macOS form, and
        leaves prose with slashes alone."""
        self.assertEqual(len(local_paths("had measured ``/home/someone/proofbundle``, a checkout")), 1)
        self.assertEqual(len(local_paths("see /Users/someone/Documents/x")), 1)
        for prose in ("origin/root/tree-size are claims", "a/home/b/ is no path",
                      "https://example.org/home/x/", "C:/home", "file://host/home/x", "/homes/x/",
                      "under /home/<name>/", "/home/", "origin\\/root\\/tree-size", "a\\/home\\/b\\/"):
            self.assertEqual(local_paths(prose), [], prose)

    def test_the_guard_catches_the_three_forms_the_lens_wrote_past_it(self):
        """The lens on 8ecb6edf: a `file://` URL, a home directory named without a slash after it,
        and a macOS home directory at the end of a text. Each is one path, found once."""
        for text in ("file:///home/someone/proofbundle/x", "the checkout `/home/someone`, 47 behind",
                     "measured in /home/someone", '"/home/someone"', "see /Users/someone",
                     "see /Users/someone."):
            with self.subTest(text=text):
                self.assertEqual(len(local_paths(text)), 1, local_paths(text))

    def test_the_guard_catches_the_three_forms_the_second_lens_wrote_past_it(self):
        """The lens on d5747000: `file://localhost/...`, a JSON-escaped path and a lowercase macOS
        home directory. Each is one path, found once; the pattern of d5747000 found none of them."""
        for text in ("file://localhost/home/someone/x", "FILE://LOCALHOST/home/someone/x",
                     '{"p": "\\/home\\/someone\\/proofbundle"}', "file:\\/\\/\\/home\\/someone",
                     "see /users/someone/x", "see /USERS/someone"):
            with self.subTest(text=text):
                self.assertEqual(len(local_paths(text)), 1, local_paths(text))

    def test_the_two_false_alarms_are_decided(self):
        """A request target after an HTTP method is a URL path, not a machine path; a placeholder
        in the form of a path is refused, because the form is all the guard can read."""
        for text in ("GET /home/index.html HTTP/1.1", "then POST /users/me", "DELETE /home/x"):
            with self.subTest(text=text):
                self.assertEqual(local_paths(text), [], text)
        self.assertEqual(len(local_paths("under /home/NAME/ each user")), 1)
        self.assertEqual(len(local_paths("FORGET /home/someone now")), 1)

    def test_the_two_forms_the_third_lens_wrote_past_it(self):
        """The lens on d6d89763: TRACE and CONNECT are HTTP methods too, so their request target is
        no machine path; and a name whose first letter is outside ASCII is a name. The pattern of
        d6d89763 refused the first two and found none of the last three."""
        for text in ("TRACE /home/x HTTP/1.1", "CONNECT /home/x:443 HTTP/1.1"):
            with self.subTest(text=text):
                self.assertEqual(local_paths(text), [], text)
        name = chr(0xC9) + "lodie"
        for text in (f"see /home/{name}/x", f"see /Users/{name}", f"file:///home/{name}/x"):
            with self.subTest(text=text):
                self.assertEqual(len(local_paths(text)), 1, local_paths(text))
        self.assertEqual(local_paths("see /home/2024/x"), [], "a leading digit stays a stated limit")

    def test_a_name_that_starts_with_a_digit_that_is_no_decimal_digit_is_read(self):
        """L6E13-02: ² and ½ are word characters of Python's re and no decimal digit in the Unicode database of the
        interpreter, so a name that starts with one is read,
        as the docstring says; an Arabic-Indic three, a decimal digit (category Nd), is not."""
        for c in ("\u00b2", "\u00bd"):
            with self.subTest(c=hex(ord(c))):
                self.assertTrue(re.fullmatch(r"\w", c) and not re.fullmatch(r"\d", c))
                self.assertEqual(len(local_paths(f"see /home/{c}x/y")), 1)
        self.assertEqual(local_paths("see /home/\u0663x/y"), [])



#: The names after /home/ or /Users/ that stand for no one in the test data of this repository. The source archive ships
#: tests/, and there such a path is the input of a test. Every other name is refused, whoever bears it.
_PLACEHOLDERS = {"NAME", "X", "b", "me", "nobody", "someone", "x"}


def archive_paths(archive: Path) -> tuple:
    """(number of files read, every local path in a file of the tar archive under a name that is no placeholder). Each
    file is read as UTF-8 with every other byte replaced, so a file that is no text is read too."""
    read, found = 0, []
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            read += 1
            text = tar.extractfile(member).read().decode("utf-8", errors="replace")
            found += [f"{member.name}:{n}: {m}" for n, m in local_paths(text)
                      if re.split(r"/", m)[2].rstrip(".") not in _PLACEHOLDERS]
    return read, found


class NoHomeDirectoryShipsInTheSourceArchive(unittest.TestCase):
    """The source archive of 7.0.0 named a home directory of a development machine at five places of one test, because the guard
    above reads src/proofbundle alone and MANIFEST.in grafts tests/."""

    def test_the_built_source_archive_names_no_home_directory_and_carries_the_licence_of_the_schema(self):
        if importlib.util.find_spec("build") is None:
            self.skipTest("the `build` frontend is not installed here")
        tree = _private_build_tree.private_build_tree()
        with tempfile.TemporaryDirectory() as out:
            run = subprocess.run([sys.executable, "-m", "build", "--sdist", "--outdir", out], cwd=str(tree),
                                 capture_output=True, text=True, timeout=900)
            self.assertEqual(run.returncode, 0, run.stderr[-800:])
            archive = next(iter(Path(out).glob("*.tar.gz")))
            read, found = archive_paths(archive)
            with tarfile.open(archive) as tar:
                names = {n.split("/", 1)[-1] for n in tar.getnames()}
        self.assertGreater(read, 1000, "control: the archive holds the package and its tests")
        self.assertEqual(found, [], "a home directory ships in the source archive")
        for name in ("eee_eval_schema.json", "eee_eval_schema.LICENSE.txt"):
            self.assertIn(f"src/proofbundle/{name}", names)

    def test_an_archive_with_such_a_path_is_refused(self):
        """One planted file per form, and a placeholder that stays allowed. The planted name is put together here, so
        that this file, which ships in the archive too, names no home directory itself."""
        name_of_someone = b"first" + b"name"
        cases = (("tests/t.py", b'D = "/home/%s/.config/x"' % name_of_someone, 1),
                 ("a.json", b'{"p": "\\/Users\\/%s"}' % name_of_someone, 1),
                 ("data.bin", b"\xff\xfe /home/%s/x \x00" % name_of_someone, 1),
                 ("tests/t.py", b'D = "/home/someone/x"', 0))
        for name, content, expected in cases:
            with self.subTest(name=name, content=content), tempfile.TemporaryDirectory() as out:
                archive = Path(out) / "a.tar.gz"
                with tarfile.open(archive, "w:gz") as tar:
                    info = tarfile.TarInfo(f"p-1/{name}")
                    info.size = len(content)
                    tar.addfile(info, io.BytesIO(content))
                read, found = archive_paths(archive)
                self.assertEqual((read, len(found)), (1, expected), found)


class TheLicenceOfTheSchemaShipsWithIt(unittest.TestCase):
    def test_the_package_data_names_the_licence_text_beside_the_schema(self):
        """The MIT licence asks that its notice goes with every copy. The wheel takes the files `package-data` names."""
        project = (SRC.parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        line = re.search(r"(?m)^proofbundle = \[(.*)\]$", project).group(1)
        for name in ("eee_eval_schema.json", "eee_eval_schema.LICENSE.txt"):
            self.assertIn(f'"{name}"', line)
        text = (SRC / "eee_eval_schema.LICENSE.txt").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("MIT License\n\nCopyright (c) 2026 EvalEval\n"))
        self.assertIn("MIT License, Copyright (c) 2026 EvalEval", (SRC / "eee_eval_schema.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
