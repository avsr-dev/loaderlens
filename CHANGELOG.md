# Changelog

## 0.4.0 - 2026-11-18

- `--version` prints the core version.
- `--dll kernel32` restricts scan and lookup results to one DLL.
- `--scan --base 0x401000` rebases reported offsets to the dump address.
- `scan_blob(..., unaligned=True)` and `--scan --unaligned` scan at one-byte
  stride for tables that do not start on a word boundary.
- `ror7_add` added for shellcode stubs using a 7-bit rotate-add hash.
- Wordlists can be piped on stdin with `--wordlist -`; parsing moved into
  `parse_wordlist(lines)` so callers can feed any iterable.
- New algorithms `sdbm` and `fnv1_32` (FNV-1, multiply before xor) with test
  vectors; `--list-algos` prints the supported set.
- CLI `--scan PATH` walks a dumped table or raw blob for 32/64-bit hash
  constants (`--bits`, `--endian`, `--limit`, `--json`; `-` reads stdin).

## 0.3.0 - 2026-03-08

- `loaderlens_core` package split out of the plugin: hash functions, table
  builder, blob scanner, seed wordlist - importable without IDA.
- Wordlist support: `LOADERLENS_WORDLIST` environment variable, `dll!Name`
  syntax parsed and folded to lowercase DLL names.
- CLI (`python -m loaderlens_core`): `--name`, hex values, `--algo`,
  `--wordlist`.
- Plugin comments are idempotent and appended to existing comments instead
  of overwriting them.
- Expanded seed list (ntdll, winhttp, psapi, iphlpapi, dbghelp).

## 0.2.0 - 2025-12-14

- `djb2_xor`, `djb2`, `crc32` algorithms added alongside ROR13-add and
  FNV-1a 32/64.
- Lowercase name variants indexed automatically.
- Sign-extended 32-bit immediate lookups fixed (high dword `0xffffffff`).

## 0.1.0 - 2025-10-19

- Initial IDA plugin: Shift+L resolves ROR13-add and FNV-1a hashes in the
  current function, comments each hit, logs to the Output window.
