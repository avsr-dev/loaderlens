"""LoaderLens — IDA Pro plugin resolving hashed WinAPI imports.

Install: copy this file and the `loaderlens_core/` folder into your IDA
plugins directory (for example `~/.idapro/plugins/`). Restart IDA, open a
sample, put the cursor in a function and press Shift+L (or use
Edit > Plugins > LoaderLens).

The plugin decodes every instruction of the current function, looks at its
immediate operands, and resolves them against the hash table built from the
built-in WinAPI seed list (plus `LOADERLENS_WORDLIST` if set). Matches are
written as comments on the instruction and echoed to the Output window.

IDA imports are isolated to the plugin surface so `loaderlens_core` stays
importable and testable without IDA.
"""

from __future__ import annotations

import os
import sys

_PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _PLUGIN_DIR not in sys.path:
    sys.path.insert(0, _PLUGIN_DIR)

try:
    import ida_bytes
    import ida_funcs
    import ida_idaapi
    import ida_kernwin
    import ida_ua

    _IDA_AVAILABLE = True
except ImportError:  # pragma: no cover - only outside IDA
    _IDA_AVAILABLE = False

from loaderlens_core.hashes import MASK64, HashTable, build_table, format_comment  # noqa: E402
from loaderlens_core.winapi import entries_with_extra  # noqa: E402

_CACHE: dict[str, object] = {}


def _get_table() -> HashTable:
    table = _CACHE.get("table")
    wordlist = os.environ.get("LOADERLENS_WORDLIST", "")
    if isinstance(table, HashTable) and _CACHE.get("wordlist") == wordlist:
        return table
    table = build_table(entries_with_extra())
    _CACHE["table"] = table
    _CACHE["wordlist"] = wordlist
    return table


def _immediate_values(insn) -> list[int]:
    """Collect immediate operands of a decoded instruction."""
    values: list[int] = []
    try:
        count = insn.ops.size() if hasattr(insn.ops, "size") else 8
    except Exception:
        count = 8
    for index in range(min(count, 8)):
        op = insn.ops[index]
        if op.type == ida_ua.o_void:
            break
        if op.type == ida_ua.o_imm:
            values.append(int(op.value) & MASK64)
    return values


def resolve_function(start_ea: int, end_ea: int, table: HashTable | None = None) -> list[tuple[int, list]]:
    """Scan [start_ea, end_ea) and return `(ea, matches)` for each match."""
    table = table or _get_table()
    found: list[tuple[int, list]] = []
    insn = ida_ua.insn_t()
    ea = start_ea
    while ea < end_ea:
        length = ida_ua.decode_insn(insn, ea)
        if length <= 0:
            ea += 1
            continue
        matches = []
        seen = set()
        for value in _immediate_values(insn):
            for match in table.lookup(value):
                if match not in seen:
                    seen.add(match)
                    matches.append(match)
        if matches:
            found.append((ea, matches))
        ea += length
    return found


def _apply_comment(ea: int, comment: str) -> None:
    existing = ida_bytes.get_cmt(ea, False) or ""
    if comment in existing:
        return
    combined = f"{existing} | {comment}" if existing else comment
    ida_bytes.set_cmt(ea, combined, False)


def resolve_cursor() -> int:
    """Resolve hashed immediates in the function under the cursor."""
    if not _IDA_AVAILABLE:
        raise RuntimeError("IDA modules are not available; run this inside IDA Pro")
    ea = ida_kernwin.get_screen_ea()
    func = ida_funcs.get_func(ea)
    if func is None:
        ida_kernwin.warning("LoaderLens: place the cursor inside a function first.")
        return 0
    hits = resolve_function(func.start_ea, func.end_ea)
    if not hits:
        ida_kernwin.msg("LoaderLens: no hashed API constants found in this function.\n")
        return 0
    for hit_ea, matches in hits:
        comment = format_comment(matches)
        _apply_comment(hit_ea, comment)
        ida_kernwin.msg(f"LoaderLens: 0x{hit_ea:X}  {comment}\n")
    ida_kernwin.msg(f"LoaderLens: {len(hits)} site(s) resolved.\n")
    ida_kernwin.refresh_idaview_anyway()
    return len(hits)


if _IDA_AVAILABLE:

    class LoaderLensPlugin(ida_idaapi.plugin_t):
        flags = ida_idaapi.PLUGIN_PROC
        comment = "Resolve hashed WinAPI imports in the current function"
        help = "Place the cursor inside a function, then Edit > Plugins > LoaderLens (Shift+L)."
        wanted_name = "LoaderLens"
        wanted_hotkey = "Shift-L"

        def init(self):
            return ida_idaapi.PLUGIN_KEEP

        def run(self, arg):
            resolve_cursor()

        def term(self):
            _CACHE.clear()

    def PLUGIN_ENTRY():
        return LoaderLensPlugin()

else:  # pragma: no cover - import outside IDA

    def PLUGIN_ENTRY():
        raise RuntimeError("loaderlens.py must be loaded inside IDA Pro")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit("Load loaderlens.py as an IDA plugin (plugins directory).")
