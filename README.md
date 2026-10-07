# loaderlens

Some loaders ship without an import table. They walk the exports of `kernel32.dll` at runtime and compare each name against a list of hashes, so all you see in IDA is a row of constants.

loaderlens is an IDA Pro plugin that looks up those constants and writes the API name next to them:

```
LoaderLens: 0x14000104A  loaderlens: ror13_add -> kernel32.dll!LoadLibraryA
LoaderLens: 0x140001064  loaderlens: ror13_add -> kernel32.dll!GetProcAddress
LoaderLens: 2 site(s) resolved.
```

To check a single constant without installing anything, use the lookup at [site.avsr.dev](https://site.avsr.dev/).

## Install

Copy `loaderlens.py` and the `loaderlens_core` folder into your IDA plugins folder, then restart IDA. It needs IDA 8 or 9 with Python 3.

- Windows: `%APPDATA%\Hex-Rays\IDA Pro\plugins`
- macOS and Linux: `~/.idapro/plugins`

## Use

Put the cursor in the function that resolves the APIs and press Shift+L. Existing comments are kept, and running it twice does not add the comment twice.

The core also works outside IDA:

```
$ python -m loaderlens_core 0xec0e4e8e 0x91afca54 0x0700da41
0xec0e4e8e: ror13_add [as-is] -> kernel32.dll!LoadLibraryA
0x91afca54: ror13_add [as-is] -> kernel32.dll!VirtualAlloc
0x700da41: fnv1a32 [lower] -> kernel32.dll!VirtualAlloc
```

`--name VirtualAlloc` goes the other way and prints every hash of a name.

For a dumped hash table or data section, `--scan` walks aligned 32- or 64-bit words:

```
$ python -m loaderlens_core --scan table.bin --algo ror13_add
0x00000004  0x91afca54  ror13_add -> kernel32.dll!VirtualAlloc
0x0000000c  0xec0e4e8e  ror13_add -> kernel32.dll!LoadLibraryA
2 hit(s) in 16 bytes
```

Options: `--bits 64`, `--endian big`, `--limit N`, `--json`, and `-` as the path to read stdin. The window advances by the word size by default; pass `--unaligned` when the table starts at an odd offset (one byte at a time, slower). `--base 0x401000` adds the dump's virtual address to each printed offset; JSON keeps both `offset` (based) and `file_offset`. `--dll kernel32` restricts both `--scan` and direct value lookups to one DLL (the `.dll` suffix is optional).

## Hashes

| Name | Computation |
|---|---|
| `ror13_add` | `h = ror(h, 13) + byte`, the Metasploit one |
| `ror7_add` | same idea with a 7-bit rotate |
| `fnv1a32`, `fnv1a64` | standard FNV-1a |
| `crc32` | zlib CRC32 of the name |
| `djb2` | `h = h * 33 + byte`, seed 5381 |
| `djb2_xor` | `h = (h * 33) ^ byte`, seed 5381 |
| `sdbm` | `h = byte + (h << 6) + (h << 16) - h` |
| `fnv1_32` | FNV-1 (multiply before xor), 32-bit |

`--list-algos` prints the current set.

Names are hashed as written and in lowercase.

## Adding names

The built-in list has 249 exports from 13 DLLs. For anything else, point `LOADERLENS_WORDLIST` at a text file with one `Name` or `dll!Name` per line, then restart IDA. The command line takes the same file with `--wordlist`, or `--wordlist -` to pipe a list on stdin:

```
$ cat extra.txt | python -m loaderlens_core --wordlist - 0xdeadbeef
```

## What it will not do

- Resolve hashes read from memory or a register. The plugin only looks at immediate operands; dump the table and use the command line for those.
- Handle a salted or modified hash.
- Pick between two names with the same hash. It lists both.

## Tests

```
python -m unittest discover -s tests -t .
```

IDA is not needed. MIT license.
