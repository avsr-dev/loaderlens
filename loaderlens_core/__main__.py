"""Offline CLI: compute API hashes or resolve hex values against the table.

    python -m loaderlens_core --name VirtualAlloc
    python -m loaderlens_core 0xec0e4e8e 0x... --wordlist extras.txt
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .hashes import HASH_SPECS, build_table, compute, scan_blob
from .winapi import entries_with_extra, load_wordlist


def _parse_int(text: str) -> int:
    cleaned = text.strip().replace("_", "").lower()
    if cleaned.startswith("0x"):
        return int(cleaned, 16)
    return int(cleaned, 16)


def _filter_dll(
    entries: list[tuple[str, str]], dll: str | None
) -> list[tuple[str, str]]:
    if not dll:
        return entries
    wanted = dll.strip().lower()
    if not wanted.endswith(".dll"):
        wanted = f"{wanted}.dll"
    return [(entry_dll, name) for entry_dll, name in entries if entry_dll.lower() == wanted]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m loaderlens_core")
    parser.add_argument("--version", action="version", version=f"loaderlens {__version__}")
    parser.add_argument("values", nargs="*", help="hash values to resolve (hex, 0x optional)")
    parser.add_argument("--name", help="print every algorithm's hash for this API name")
    parser.add_argument("--wordlist", help="extra API names, one per line (Name or dll!Name)")
    parser.add_argument("--algo", action="append", choices=[spec.name for spec in HASH_SPECS])
    parser.add_argument("--scan", metavar="PATH", help="scan a raw dump for hash constants ('-' reads stdin)")
    parser.add_argument("--bits", type=int, choices=(32, 64), default=32, help="word size for --scan")
    parser.add_argument("--endian", choices=("little", "big"), default="little")
    parser.add_argument("--limit", type=int, default=1000, help="maximum hits reported by --scan")
    parser.add_argument("--unaligned", action="store_true", help="advance --scan one byte at a time")
    parser.add_argument("--base", default="0", help="hex address of offset 0 for --scan output")
    parser.add_argument("--dll", help="only index exports from this DLL (e.g. kernel32.dll)")
    parser.add_argument("--json", action="store_true", help="JSON output for --scan")
    parser.add_argument("--list-algos", action="store_true", help="print supported algorithms and exit")
    args = parser.parse_args(argv)

    if args.list_algos:
        for spec in HASH_SPECS:
            print(f"{spec.name:10s} {spec.bits}-bit")
        return 0

    if args.scan is not None:
        if args.name:
            print("--scan cannot be combined with --name", file=sys.stderr)
            return 2
        if args.scan == "-" and args.wordlist == "-":
            print("--scan and --wordlist cannot both read stdin", file=sys.stderr)
            return 2
        try:
            base = _parse_int(args.base)
        except ValueError:
            print(f"{args.base}: not a hex value", file=sys.stderr)
            return 2
        try:
            data = sys.stdin.buffer.read() if args.scan == "-" else Path(args.scan).read_bytes()
        except OSError as exc:
            print(f"{args.scan}: {exc}", file=sys.stderr)
            return 2
        extra = load_wordlist(args.wordlist) if args.wordlist else None
        entries = _filter_dll(entries_with_extra(extra), args.dll)
        table = build_table(entries, algos=args.algo)
        hits = list(
            scan_blob(
                data,
                table,
                bits=args.bits,
                endian=args.endian,
                limit=max(0, args.limit),
                unaligned=args.unaligned,
            )
        )
        if args.json:
            payload = {
                "path": args.scan,
                "bits": args.bits,
                "endian": args.endian,
                "base": f"0x{base:x}",
                "hits": [
                    {
                        "offset": base + hit.offset,
                        "file_offset": hit.offset,
                        "value": f"0x{hit.value:0{8 if args.bits == 32 else 16}x}",
                        "matches": [
                            {
                                "algo": match.algo,
                                "name": match.name,
                                "dll": match.dll,
                                "variant": match.variant,
                                "label": match.label,
                            }
                            for match in hit.matches
                        ],
                    }
                    for hit in hits
                ],
            }
            print(json.dumps(payload, indent=2))
            return 0
        width = 8 if args.bits == 32 else 16
        for hit in hits:
            labels = ", ".join(f"{m.algo} -> {m.label}" for m in hit.matches)
            print(f"0x{base + hit.offset:08x}  0x{hit.value:0{width}x}  {labels}")
        print(f"{len(hits)} hit(s) in {len(data)} bytes", file=sys.stderr)
        return 0

    if args.name:
        for spec in HASH_SPECS:
            if args.algo and spec.name not in args.algo:
                continue
            width = 8 if spec.bits == 32 else 16
            print(f"{spec.name:10s} 0x{compute(args.name, spec.name):0{width}x}")
        return 0

    if not args.values:
        parser.print_help()
        return 1

    extra = load_wordlist(args.wordlist) if args.wordlist else None
    table = build_table(_filter_dll(entries_with_extra(extra), args.dll), algos=args.algo)
    status = 0
    for raw in args.values:
        try:
            value = _parse_int(raw)
        except ValueError:
            print(f"{raw}: not a hex value", file=sys.stderr)
            status = 2
            continue
        matches = table.lookup(value)
        if not matches:
            print(f"0x{value:x}: no match")
            continue
        for match in matches:
            print(f"0x{value:x}: {match.algo} [{match.variant}] -> {match.label}")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
