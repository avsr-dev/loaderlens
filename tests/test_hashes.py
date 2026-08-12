import struct
import unittest

from loaderlens_core.hashes import (
    HASH_SPECS,
    MASK32,
    build_table,
    compute,
    djb2,
    djb2_xor,
    fnv1_32,
    fnv1a32,
    fnv1a64,
    format_comment,
    ror13_add,
    ror32,
    ror7_add,
    scan_blob,
    sdbm,
)


class HashVectorTests(unittest.TestCase):
    def test_ror13_add_known_metasploit_vector(self):
        # The classic Metasploit block_api hash for LoadLibraryA.
        self.assertEqual(ror13_add("LoadLibraryA"), 0xEC0E4E8E)

    def test_ror13_add_empty_and_single_char(self):
        self.assertEqual(ror13_add(""), 0)
        self.assertEqual(ror13_add("A"), 0x41)
        self.assertEqual(ror13_add("AB"), (ror32(0x41, 13) + 0x42) & MASK32)

    def test_ror32_rotates_within_32_bits(self):
        self.assertEqual(ror32(1, 1), 0x80000000)
        self.assertEqual(ror32(0x80000000, 31), 1)
        self.assertEqual(ror32(0x12345678, 32), 0x12345678)

    def test_ror7_add_vectors(self):
        self.assertEqual(ror7_add(""), 0)
        self.assertEqual(ror7_add("A"), 0x41)
        self.assertEqual(ror7_add("LoadLibraryA"), 0x0C917432)
        self.assertEqual(ror7_add("VirtualAlloc"), 0x1EDE5967)
        self.assertNotEqual(ror7_add("LoadLibraryA"), ror13_add("LoadLibraryA"))

    def test_fnv1a_standard_vectors(self):
        self.assertEqual(fnv1a32("hello"), 0x4F9F2CAB)
        self.assertEqual(fnv1a64("hello"), 0xA430D84680AABD0B)
        self.assertEqual(fnv1a32(""), 0x811C9DC5)
        self.assertEqual(fnv1a64(""), 0xCBF29CE484222325)

    def test_crc32_standard_vector(self):
        self.assertEqual(compute("123456789", "crc32"), 0xCBF43926)
        self.assertEqual(compute("hello", "crc32"), 0x3610A686)

    def test_djb2_vectors(self):
        self.assertEqual(djb2(""), 5381)
        self.assertEqual(djb2("a"), 177670)
        self.assertEqual(djb2_xor("a"), 5381 * 33 ^ 97)

    def test_sdbm_vectors(self):
        self.assertEqual(sdbm(""), 0)
        self.assertEqual(sdbm("a"), 0x61)
        self.assertEqual(sdbm("hello"), 0x28D19932)
        self.assertEqual(sdbm("LoadLibraryA"), 0xDF2BBBEC)

    def test_fnv1_vectors(self):
        self.assertEqual(fnv1_32(""), 0x811C9DC5)
        self.assertEqual(fnv1_32("a"), 0x050C5D7E)
        self.assertEqual(fnv1_32("hello"), 0xB6FA7167)
        self.assertNotEqual(fnv1_32("hello"), fnv1a32("hello"))

    def test_case_sensitive_by_default(self):
        self.assertNotEqual(ror13_add("LoadLibraryA"), ror13_add("loadlibrarya"))
        self.assertEqual(ror13_add("loadlibrarya"), ror13_add("loadlibrarya"))

    def test_every_spec_is_computable(self):
        for spec in HASH_SPECS:
            value = compute("VirtualAlloc", spec.name)
            self.assertLess(value, 1 << spec.bits)
            self.assertGreater(value, 0)

    def test_unknown_algo_raises(self):
        with self.assertRaises(KeyError):
            compute("VirtualAlloc", "md5")


class TableTests(unittest.TestCase):
    def test_build_table_indexes_all_algos_and_case_variants(self):
        table = build_table([("kernel32.dll", "LoadLibraryA")])
        for spec in HASH_SPECS:
            for variant in ("LoadLibraryA", "loadlibrarya"):
                matches = table.lookup(compute(variant, spec.name))
                self.assertTrue(
                    any(m.algo == spec.name and m.name == "LoadLibraryA" for m in matches),
                    f"missing {spec.name} for {variant}",
                )
        self.assertEqual(len(table), len(HASH_SPECS) * 2)

    def test_lookup_deduplicates_original_case(self):
        table = build_table([("kernel32.dll", "loadlibrarya")])
        # Lowercase name only yields one row per algorithm (no duplicate variant).
        matches = table.lookup(ror13_add("loadlibrarya"))
        self.assertEqual(sum(1 for m in matches if m.algo == "ror13_add"), 1)

    def test_lookup_accepts_sign_extended_32bit(self):
        table = build_table([("kernel32.dll", "VirtualAlloc")])
        value = ror13_add("VirtualAlloc")
        matches = table.lookup(0xFFFFFFFF00000000 | value)
        self.assertTrue(any(m.name == "VirtualAlloc" for m in matches))

    def test_lookup_ignores_high_bits_when_they_are_set(self):
        table = build_table([("kernel32.dll", "LoadLibraryA")])
        self.assertEqual(table.lookup(0xEC0E4E8E)[0].label, "kernel32.dll!LoadLibraryA")

    def test_lookup_64bit_hash(self):
        table = build_table([("ntdll.dll", "LdrLoadDll")])
        value = fnv1a64("LdrLoadDll")
        matches = table.lookup(value)
        self.assertTrue(any(m.algo == "fnv1a64" and m.name == "LdrLoadDll" for m in matches))

    def test_lookup_unknown_returns_empty(self):
        table = build_table([("kernel32.dll", "VirtualAlloc")], algos=["ror13_add"])
        self.assertEqual(table.lookup(0xDEADBEEF), [])

    def test_restrict_algorithms(self):
        table = build_table([("kernel32.dll", "VirtualAlloc")], algos=["fnv1a32"])
        self.assertEqual(table.lookup(fnv1a32("VirtualAlloc"))[0].algo, "fnv1a32")
        self.assertEqual(table.lookup(ror13_add("VirtualAlloc")), [])

    def test_label_without_dll(self):
        table = build_table([("", "my_custom_hash_fn")], algos=["ror13_add"])
        self.assertEqual(table.lookup(ror13_add("my_custom_hash_fn"))[0].label, "my_custom_hash_fn")

    def test_format_comment(self):
        matches = build_table([("kernel32.dll", "LoadLibraryA")]).lookup(0xEC0E4E8E)
        comment = format_comment(matches, max_items=1)
        self.assertTrue(comment.startswith("loaderlens: "))
        self.assertIn("kernel32.dll!LoadLibraryA", comment)
        self.assertEqual(comment.count(","), 0)

    def test_format_comment_empty(self):
        self.assertEqual(format_comment([]), "loaderlens: ?")


class ScanBlobTests(unittest.TestCase):
    def _table(self):
        return build_table(
            [("kernel32.dll", "VirtualAlloc"), ("kernel32.dll", "LoadLibraryA")],
            algos=["ror13_add"],
        )

    def test_finds_32bit_constants_at_aligned_offsets(self):
        table = self._table()
        blob = struct.pack("<IIII", 0x11223344, ror13_add("VirtualAlloc"), 0, ror13_add("LoadLibraryA"))
        hits = list(scan_blob(blob, table))
        self.assertEqual([hit.offset for hit in hits], [4, 12])
        self.assertEqual(hits[0].matches[0].name, "VirtualAlloc")
        self.assertEqual(hits[1].matches[0].name, "LoadLibraryA")

    def test_unaligned_constants_are_not_scanned(self):
        table = self._table()
        blob = b"\x00" + struct.pack("<I", ror13_add("VirtualAlloc")) + b"\x00\x00\x00"
        self.assertEqual(list(scan_blob(blob, table)), [])

    def test_unaligned_finds_shifted_constant(self):
        table = self._table()
        blob = b"\x00" + struct.pack("<I", ror13_add("VirtualAlloc")) + b"\x00\x00\x00"
        hits = list(scan_blob(blob, table, unaligned=True))
        self.assertEqual([hit.offset for hit in hits], [1])
        self.assertEqual(hits[0].matches[0].name, "VirtualAlloc")

    def test_big_endian(self):
        table = self._table()
        blob = struct.pack(">I", ror13_add("VirtualAlloc"))
        hits = list(scan_blob(blob, table, endian="big"))
        self.assertEqual(len(hits), 1)

    def test_limit_caps_hits(self):
        table = self._table()
        blob = struct.pack("<I", ror13_add("VirtualAlloc")) * 10
        self.assertEqual(len(list(scan_blob(blob, table, limit=3))), 3)

    def test_rejects_bad_bits(self):
        with self.assertRaises(ValueError):
            list(scan_blob(b"", self._table(), bits=16))

    def test_no_hits(self):
        self.assertEqual(list(scan_blob(struct.pack("<II", 1, 2), self._table())), [])


if __name__ == "__main__":
    unittest.main()
