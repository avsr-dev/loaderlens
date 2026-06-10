import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from loaderlens_core.winapi import SEED_APIS, entries_with_extra, load_wordlist, parse_wordlist, seed_entries


class SeedTests(unittest.TestCase):
    def test_seed_is_not_empty(self):
        entries = list(seed_entries())
        self.assertGreater(len(entries), 150)

    def test_dll_names_are_lowercase_and_unique(self):
        seen = set()
        for dll, name in seed_entries():
            self.assertEqual(dll, dll.lower())
            self.assertTrue(name)
            self.assertNotIn((dll, name), seen)
            seen.add((dll, name))

    def test_no_duplicate_names_inside_a_dll(self):
        for dll, names in SEED_APIS.items():
            self.assertEqual(len(names), len(set(names)), f"duplicates in {dll}")

    def test_core_dlls_are_present(self):
        for dll in ("kernel32.dll", "ntdll.dll", "advapi32.dll", "wininet.dll", "ws2_32.dll"):
            self.assertIn(dll, SEED_APIS)

    def test_known_functions_present(self):
        entries = set(seed_entries())
        self.assertIn(("kernel32.dll", "LoadLibraryA"), entries)
        self.assertIn(("ntdll.dll", "NtAllocateVirtualMemory"), entries)
        self.assertIn(("crypt32.dll", "CryptUnprotectData"), entries)


class WordlistTests(unittest.TestCase):
    def test_parses_names_comments_and_dll_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "apis.txt"
            path.write_text(
                "# custom loader table\n"
                "\n"
                "kernel32!LoadLibraryA\n"
                "  my_Custom_Hash  \n"
                "custom.dll!Frobnicate\n"
                "my_Custom_Hash\n",
                encoding="utf-8",
            )
            entries = load_wordlist(path)
        self.assertEqual(
            entries,
            [
                ("kernel32", "LoadLibraryA"),
                ("", "my_Custom_Hash"),
                ("custom.dll", "Frobnicate"),
            ],
        )

    def test_dll_prefix_is_lowercased(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "apis.txt"
            path.write_text("KERNEL32!ExitProcess\n", encoding="utf-8")
            self.assertEqual(load_wordlist(path), [("kernel32", "ExitProcess")])

    def test_parse_wordlist_accepts_any_iterable(self):
        entries = parse_wordlist(["# header", "kernel32!Sleep", "", "custom!Fn", "custom!Fn"])
        self.assertEqual(entries, [("kernel32", "Sleep"), ("custom", "Fn")])

    def test_dash_reads_stdin(self):
        with mock.patch("sys.stdin", io.StringIO("kernel32!LoadLibraryA\nfoo!Bar\n")):
            entries = load_wordlist("-")
        self.assertEqual(entries, [("kernel32", "LoadLibraryA"), ("foo", "Bar")])

    def test_entries_with_extra_appends(self):
        extra = [("", "zzz_custom")]
        entries = entries_with_extra(extra)
        self.assertEqual(entries[-1], ("", "zzz_custom"))
        self.assertGreater(len(entries), len(list(seed_entries())))


if __name__ == "__main__":
    unittest.main()
