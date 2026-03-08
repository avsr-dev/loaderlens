"""Offline CLI: compute API hashes or resolve hex values against the table.

    python -m loaderlens_core --name VirtualAlloc
    python -m loaderlens_core 0xec0e4e8e 0x... --wordlist extras.txt
"""

from __future__ import annotations

import argparse
import sys

from .hashes import HASH_SPECS, build_table, compute
from .winapi import entries_with_extra, load_wordlist


def _parse_int(text: str) -> int:
    cleaned = text.strip().replace("_", "").lower()
    if cleaned.startswith("0x"):
        return int(cleaned, 16)
    return int(cleaned, 16)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m loaderlens_core")
    parser.add_argument("values", nargs="*", help="hash values to resolve (hex, 0x optional)")
    parser.add_argument("--name", help="print every algorithm's hash for this API name")
    parser.add_argument("--wordlist", help="extra API names, one per line (Name or dll!Name)")
    parser.add_argument("--algo", action="append", choices=[spec.name for spec in HASH_SPECS])
    args = parser.parse_args(argv)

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
    table = build_table(entries_with_extra(extra))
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
