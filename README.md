# loaderlens

IDA Pro plugin that resolves hashed WinAPI imports. It scans the function
under the cursor, matches every immediate operand against a hash table of
API names, and writes the resolved name as a comment on the instruction.

Built for hand-written loaders and shellcode stubs that resolve APIs through
hash lookups instead of an import table.

## Supported hashes

| Algorithm | Width | Notes |
|---|---|---|
| `ror13_add` | 32 | `h = ror(h, 13); h += byte` - Metasploit-style shellcode hash |
| `fnv1a32` | 32 | FNV-1a, offset `0x811c9dc5`, prime `0x01000193` |
| `fnv1a64` | 64 | FNV-1a, offset `0xcbf29ce484222325`, prime `0x100000001b3` |
| `crc32` | 32 | zlib CRC32 of the raw name bytes |
| `djb2` | 32 | `h = h * 33 + byte`, seed 5381 |
| `djb2_xor` | 32 | `h = (h * 33) ^ byte`, seed 5381 |

Each name is indexed as written and lowercased (most loader tables fold to
lowercase). Every candidate match is reported; with a small wordlist,
collisions between two APIs under the same algorithm are normal.

## Install

Copy `loaderlens.py` **and** the `loaderlens_core/` folder into your IDA
plugins directory, then restart IDA:

| OS | Plugins directory |
|---|---|
| Windows | `%APPDATA%\Hex-Rays\IDA Pro\plugins\` |
| macOS / Linux | `~/.idapro/plugins/` |

The plugin inserts its own directory into `sys.path`, so the folder can be a
git clone:

```bash
git clone https://github.com/avsr-dev/loaderlens ~/.idapro/plugins/loaderlens
```

IDA then loads `loaderlens.py` from that folder. Requires an IDA build with
IDAPython 3 (IDA 8.x / 9.x).

## Use

1. Open the sample in IDA and let auto-analysis finish.
2. Put the cursor inside the function that builds the hash table or resolves
   APIs.
3. Press **Shift+L** (or **Edit ▸ Plugins ▸ LoaderLens**).

Output window:

```
LoaderLens: 0x14000104A  loaderlens: ror13_add -> kernel32.dll!LoadLibraryA
LoaderLens: 0x140001064  loaderlens: ror13_add -> kernel32.dll!GetProcAddress
LoaderLens: 2 site(s) resolved.
```

Existing comments are preserved; the LoaderLens comment is appended after
` | `. Running the plugin twice on the same function does not duplicate it.

### Extending the API list

The built-in seed list covers common `kernel32`, `ntdll`, `advapi32`,
`user32`, `ws2_32`, `wininet`, `winhttp`, `shell32`, `crypt32`, `ole32`,
`psapi`, `iphlpapi` and `dbghelp` exports. To add names, create a wordlist
(one per line, `Name` or `dll!Name`, `#` comments allowed) and point the
environment variable at it before starting IDA:

```text
kernel32!LoadLibraryA
my_custom_resolver
custom.dll!Frobnicate
```

```powershell
[Environment]::SetEnvironmentVariable("LOADERLENS_WORDLIST", "C:\work\apis.txt", "User")
```

## Offline CLI

The core is independent of IDA and works as a small command line tool:

```bash
# Hashes for one API name
python -m loaderlens_core --name LoadLibraryA

# Resolve constants you found with x64dbg or a hex editor
python -m loaderlens_core 0xec0e4e8e 0x91afca54

# With your own wordlist
python -m loaderlens_core --wordlist apis.txt 0x1234abcd
```

Example:

```
ror13_add  0xec0e4e8e
fnv1a32    0x53b2070f
fnv1a64    0x69d265fe6b1c110f
crc32      0x3fc1bd8d
djb2       0x5fbff0fb
djb2_xor   0x01ed9add
```

## How it works

- `resolve_function(start_ea, end_ea, table)` walks instructions with
  `ida_ua.decode_insn`, collects `o_imm` operands (`op.value` masked to
  64 bits) and looks them up.
- `loaderlens_core.hashes.HashTable.lookup()` resolves 64-bit FNV-1a values
  directly and 32-bit values whether they are zero-extended or came from a
  sign-extended `mov r64, imm32` (high dword `0xffffffff`).
- `scan_blob()` in the core scans raw dwords/qwords for dumped hash tables
  outside IDA, aligned only, with a hit limit.
- The wordlist is cached for the life of the process; changing
  `LOADERLENS_WORDLIST` after IDA started requires a restart.

## Limits

- **Immediates only.** Hashes read from memory, registers, or computed at
  runtime are not resolved by the plugin.
- The seed list is not exhaustive; add the APIs your loader uses.
- Collisions are reported, not ranked. Verify before you rename anything.
- Hash comparison is only as good as the name list: a match means "the
  constant equals the hash of this name under this algorithm".
- Tested against IDAPython 3.9+. The core has no third-party dependency.

## Development

```bash
python -m unittest discover -s tests -t . -v
```

The tests cover the hash vectors, case folding, 32/64-bit lookups, blob
scanning, the wordlist parser and the CLI. The plugin file is syntax-checked
(`python -m py_compile loaderlens.py`); IDA itself is not required.

## License

MIT - see [LICENSE](LICENSE).
