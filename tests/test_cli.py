import contextlib
import io
import unittest

from loaderlens_core.__main__ import main
from loaderlens_core.hashes import compute


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_name_prints_all_algorithms(self):
        code, out, _ = run_cli(["--name", "LoadLibraryA"])
        self.assertEqual(code, 0)
        self.assertIn("ror13_add", out)
        self.assertIn("0xec0e4e8e", out)
        self.assertEqual(len(out.strip().splitlines()), 6)

    def test_name_with_algo_filter(self):
        code, out, _ = run_cli(["--name", "LoadLibraryA", "--algo", "fnv1a32"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip().splitlines(), ["fnv1a32    0x53b2070f"])

    def test_resolves_hash_value(self):
        value = compute("VirtualAlloc", "ror13_add")
        code, out, _ = run_cli([hex(value)])
        self.assertEqual(code, 0)
        self.assertIn("ror13_add", out)
        self.assertIn("kernel32.dll!VirtualAlloc", out)

    def test_accepts_unprefixed_hex(self):
        code, out, _ = run_cli([format(compute("LoadLibraryA", "ror13_add"), "x")])
        self.assertEqual(code, 0)
        self.assertIn("LoadLibraryA", out)

    def test_unknown_value(self):
        code, out, _ = run_cli(["0xdeadbeef"])
        self.assertEqual(code, 0)
        self.assertIn("no match", out)

    def test_invalid_value_is_an_error(self):
        code, _, err = run_cli(["not-hex"])
        self.assertEqual(code, 2)
        self.assertIn("not a hex value", err)

    def test_no_arguments_prints_help(self):
        code, out, _ = run_cli([])
        self.assertEqual(code, 1)
        self.assertIn("usage", out.lower())


if __name__ == "__main__":
    unittest.main()
