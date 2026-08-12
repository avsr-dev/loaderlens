"""Hash algorithms and the reverse-lookup table used by loaderlens.

Supported: ROR13-add (Metasploit shellcode style), ROR7-add, FNV-1a 32/64,
FNV-1 32, CRC32 (zlib semantics), djb2 (add and xor variants) and sdbm. Every API name
is indexed as written and lowercased - most loader hash tables fold to
lowercase.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from typing import Iterable, Iterator

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

_OFFSETS = {
    "fnv1a32": 0x811C9DC5,
    "fnv1a64": 0xCBF29CE484222325,
    "fnv1_32": 0x811C9DC5,
    "djb2": 0x1505,
}
_PRIMES = {"fnv1a32": 0x01000193, "fnv1a64": 0x100000001B3, "fnv1_32": 0x01000193}


@dataclass(frozen=True)
class HashSpec:
    name: str
    bits: int


HASH_SPECS: tuple[HashSpec, ...] = (
    HashSpec("ror13_add", 32),
    HashSpec("fnv1a32", 32),
    HashSpec("fnv1a64", 64),
    HashSpec("crc32", 32),
    HashSpec("djb2", 32),
    HashSpec("djb2_xor", 32),
    HashSpec("sdbm", 32),
    HashSpec("fnv1_32", 32),
    HashSpec("ror7_add", 32),
)


def _as_bytes(name: str) -> bytes:
    return name.encode("latin-1", errors="strict")


def ror32(value: int, bits: int) -> int:
    bits &= 31
    if bits == 0:
        return value & MASK32
    return ((value >> bits) | (value << (32 - bits))) & MASK32


def ror13_add(name: str) -> int:
    """Classic shellcode hash: h = ror(h, 13); h += byte."""
    value = 0
    for byte in _as_bytes(name):
        value = ror32(value, 13)
        value = (value + byte) & MASK32
    return value


def ror7_add(name: str) -> int:
    """Same rotation-add scheme with a 7-bit rotate (some shellcode stubs)."""
    value = 0
    for byte in _as_bytes(name):
        value = ror32(value, 7)
        value = (value + byte) & MASK32
    return value


def fnv1a32(name: str) -> int:
    value = _OFFSETS["fnv1a32"]
    for byte in _as_bytes(name):
        value ^= byte
        value = (value * _PRIMES["fnv1a32"]) & MASK32
    return value


def fnv1a64(name: str) -> int:
    value = _OFFSETS["fnv1a64"]
    for byte in _as_bytes(name):
        value ^= byte
        value = (value * _PRIMES["fnv1a64"]) & MASK64
    return value


def crc32(name: str) -> int:
    return zlib.crc32(_as_bytes(name)) & MASK32


def djb2(name: str) -> int:
    value = _OFFSETS["djb2"]
    for byte in _as_bytes(name):
        value = (value * 33 + byte) & MASK32
    return value


def djb2_xor(name: str) -> int:
    value = _OFFSETS["djb2"]
    for byte in _as_bytes(name):
        value = ((value * 33) ^ byte) & MASK32
    return value


def sdbm(name: str) -> int:
    value = 0
    for byte in _as_bytes(name):
        value = (byte + (value << 6) + (value << 16) - value) & MASK32
    return value


def fnv1_32(name: str) -> int:
    value = _OFFSETS["fnv1_32"]
    for byte in _as_bytes(name):
        value = (value * _PRIMES["fnv1_32"]) & MASK32
        value ^= byte
    return value


_COMPUTE = {
    "ror13_add": ror13_add,
    "fnv1a32": fnv1a32,
    "fnv1a64": fnv1a64,
    "crc32": crc32,
    "djb2": djb2,
    "djb2_xor": djb2_xor,
    "sdbm": sdbm,
    "fnv1_32": fnv1_32,
    "ror7_add": ror7_add,
}


def compute(name: str, algo: str) -> int:
    """Compute one algorithm by name; raises KeyError for unknown names."""
    return _COMPUTE[algo](name)


@dataclass(frozen=True)
class Match:
    algo: str
    name: str
    dll: str = ""
    variant: str = "as-is"

    @property
    def label(self) -> str:
        return f"{self.dll}!{self.name}" if self.dll else self.name


@dataclass(frozen=True)
class Hit:
    offset: int
    value: int
    matches: tuple[Match, ...]


@dataclass
class HashTable:
    """Reverse table: `(bits, hash) -> [Match, ...]`."""

    entries: dict[tuple[int, int], list[Match]] = field(default_factory=dict)

    def add(self, match: Match, value: int, bits: int) -> None:
        bucket = self.entries.setdefault((bits, value & (MASK64 if bits == 64 else MASK32)), [])
        if match not in bucket:
            bucket.append(match)

    def lookup(self, value: int) -> list[Match]:
        """Resolve a 32- or 64-bit value.

        Handles zero-extended 32-bit immediates as well as values that were
        sign-extended into a 64-bit register (high dword == 0xFFFFFFFF).
        """
        value &= MASK64
        found = list(self.entries.get((64, value), ()))
        low = value & MASK32
        if low == value or (value >> 32) == 0xFFFFFFFF:
            found.extend(self.entries.get((32, low), ()))
        # Deduplicate while keeping insertion order.
        seen: set[Match] = set()
        unique: list[Match] = []
        for match in found:
            if match not in seen:
                seen.add(match)
                unique.append(match)
        return unique

    def __len__(self) -> int:
        return len(self.entries)


def build_table(
    entries: Iterable[tuple[str, str]] | None = None,
    *,
    algos: Iterable[str] | None = None,
    fold_case: bool = True,
) -> HashTable:
    """Index `(dll, function)` entries for every algorithm.

    `entries=None` pulls the built-in WinAPI seed list. Each name gets its
    own row plus a lowercase row (unless `fold_case=False`).
    """
    if entries is None:
        from .winapi import seed_entries

        entries = seed_entries()
    names = list(algos) if algos is not None else [spec.name for spec in HASH_SPECS]
    bits_by_algo = {spec.name: spec.bits for spec in HASH_SPECS}
    for algo in names:
        if algo not in _COMPUTE:
            raise KeyError(f"unknown hash algorithm: {algo}")

    table = HashTable()
    for dll, name in entries:
        variants = [("as-is", name)]
        if fold_case and name.lower() != name:
            variants.append(("lower", name.lower()))
        for variant, text in variants:
            for algo in names:
                value = compute(text, algo)
                table.add(Match(algo=algo, name=name, dll=dll, variant=variant), value, bits_by_algo[algo])
    return table


def resolve_value(value: int, table: HashTable) -> list[Match]:
    return table.lookup(value)


def format_comment(matches: Iterable[Match], max_items: int = 4) -> str:
    """One-line comment for an IDA instruction."""
    parts: list[str] = []
    for match in matches:
        parts.append(f"{match.algo} -> {match.label}")
        if len(parts) >= max_items:
            break
    return "loaderlens: " + (", ".join(parts) if parts else "?")


def scan_blob(
    blob: bytes,
    table: HashTable,
    *,
    bits: int = 32,
    endian: str = "little",
    limit: int = 1000,
    unaligned: bool = False,
) -> Iterator[Hit]:
    """Scan raw bytes for hash constants.

    Intended for dumped lookup tables or data sections. By default the window
    advances by the word size so a 4 MB blob stays cheap; `unaligned=True`
    advances one byte at a time for tables read at a odd offset. Collisions
    are possible and every candidate is returned, not just the best one.
    """
    if bits not in (32, 64):
        raise ValueError("bits must be 32 or 64")
    if endian not in ("little", "big"):
        raise ValueError("endian must be 'little' or 'big'")
    prefix = "<" if endian == "little" else ">"
    fmt = prefix + ("I" if bits == 32 else "Q")
    width = 4 if bits == 32 else 8
    step = 1 if unaligned else width
    emitted = 0
    for offset in range(0, len(blob) - width + 1, step):
        (value,) = struct.unpack_from(fmt, blob, offset)
        matches = table.lookup(value)
        if matches:
            yield Hit(offset=offset, value=value, matches=tuple(matches))
            emitted += 1
            if emitted >= limit:
                return
