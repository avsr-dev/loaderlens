import contextlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from loaderlens_core.__main__ import main
from loaderlens_core.hashes import compute, ror13_add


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
        self.assertEqual(len(out.strip().splitlines()), 9)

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

    def test_dll_filter_limits_matches(self):
        value = ror13_add("VirtualAlloc")
        code, out, _ = run_cli([hex(value), "--algo", "ror13_add", "--dll", "ntdll"])
        self.assertEqual(code, 0)
        self.assertIn("no match", out)
        code, out, _ = run_cli(
            [hex(ror13_add("NtAllocateVirtualMemory")), "--algo", "ror13_add", "--dll", "ntdll"]
        )
        self.assertEqual(code, 0)
        self.assertIn("ntdll.dll!NtAllocateVirtualMemory", out)

    def test_scan_dll_filter(self):
        blob = struct.pack("<I", ror13_add("VirtualAlloc"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "table.bin"
            path.write_bytes(blob)
            code, out, _ = run_cli(
                ["--scan", str(path), "--algo", "ror13_add", "--dll", "kernel32", "--json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(len(json.loads(out)["hits"]), 1)
            code, out, _ = run_cli(
                ["--scan", str(path), "--algo", "ror13_add", "--dll", "winhttp", "--json"]
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hits"], [])

    def test_wordlist_from_stdin(self):
        value = ror13_add("my_custom_loader_fn")
        with mock.patch("sys.stdin", io.StringIO("custom.dll!my_custom_loader_fn\n")):
            code, out, _ = run_cli([hex(value), "--wordlist", "-", "--algo", "ror13_add"])
        self.assertEqual(code, 0)
        self.assertIn("custom.dll!my_custom_loader_fn", out)

    def test_scan_rejects_stdin_for_both_inputs(self):
        code, _, err = run_cli(["--scan", "-", "--wordlist", "-"])
        self.assertEqual(code, 2)
        self.assertIn("cannot both read stdin", err)

    def test_no_arguments_prints_help(self):
        code, out, _ = run_cli([])
        self.assertEqual(code, 1)
        self.assertIn("usage", out.lower())


    def test_list_algos(self):
        code, out, _ = run_cli(["--list-algos"])
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 9)
        self.assertIn("sdbm       32-bit", lines)
        self.assertIn("fnv1_32    32-bit", lines)


class ScanCliTests(unittest.TestCase):
    def _blob(self):
        return struct.pack("<IIII", 0x11223344, ror13_add("VirtualAlloc"), 0, ror13_add("LoadLibraryA"))

    def test_scan_file_reports_offsets_and_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "table.bin"
            path.write_bytes(self._blob())
            code, out, err = run_cli(["--scan", str(path), "--algo", "ror13_add"])
        self.assertEqual(code, 0)
        self.assertIn("0x00000004  0x91afca54  ror13_add -> kernel32.dll!VirtualAlloc", out)
        self.assertIn("0x0000000c  0xec0e4e8e  ror13_add -> kernel32.dll!LoadLibraryA", out)
        self.assertIn("2 hit(s) in 16 bytes", err)

    def test_scan_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "table.bin"
            path.write_bytes(self._blob())
            code, out, _ = run_cli(["--scan", str(path), "--algo", "ror13_add", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["bits"], 32)
        self.assertEqual([hit["offset"] for hit in payload["hits"]], [4, 12])
        self.assertEqual(payload["hits"][0]["value"], "0x91afca54")
        self.assertEqual(payload["hits"][0]["matches"][0]["label"], "kernel32.dll!VirtualAlloc")

    def test_scan_unaligned(self):
        blob = b"\x00" + struct.pack("<I", ror13_add("VirtualAlloc"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "table.bin"
            path.write_bytes(blob)
            code, out, _ = run_cli(
                ["--scan", str(path), "--algo", "ror13_add", "--unaligned", "--json"]
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hits"][0]["offset"], 1)

    def test_scan_base_offsets_output_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "table.bin"
            path.write_bytes(self._blob())
            code, out, _ = run_cli(
                ["--scan", str(path), "--algo", "ror13_add", "--base", "0x401000", "--json"]
            )
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["base"], "0x401000")
            self.assertEqual(payload["hits"][0]["offset"], 0x401004)
            self.assertEqual(payload["hits"][0]["file_offset"], 4)
            code, text, _ = run_cli(
                ["--scan", str(path), "--algo", "ror13_add", "--base", "0x401000"]
            )
        self.assertEqual(code, 0)
        self.assertIn("0x00401004", text)

    def test_scan_invalid_base_exits_2(self):
        code, _, err = run_cli(["--scan", "x.bin", "--base", "nope"])
        self.assertEqual(code, 2)
        self.assertIn("not a hex value", err)

    def test_scan_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "table.bin"
            path.write_bytes(self._blob())
            code, out, _ = run_cli(["--scan", str(path), "--algo", "ror13_add", "--limit", "1", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["hits"]), 1)

    def test_scan_missing_file_exits_2(self):
        code, _, err = run_cli(["--scan", "does-not-exist.bin"])
        self.assertEqual(code, 2)
        self.assertIn("does-not-exist.bin", err)

    def test_scan_rejects_name_flag(self):
        code, _, err = run_cli(["--scan", "x.bin", "--name", "LoadLibraryA"])
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined", err)


if __name__ == "__main__":
    unittest.main()
