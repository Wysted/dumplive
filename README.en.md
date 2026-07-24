# dumplive

[Español](README.md) | **English**

A read-only, dependency-free live-memory dumper for Windows processes packed
with a decrypt-on-demand protector (Themida and similar). It exists to feed
Ghidra (or any other disassembler) the bytes static analysis cannot see.

## Why

A decrypt-on-demand packer leaves most of a protected binary's sections
zeroed or encrypted on disk — static analysis hits padding, because the
loader never wrote the real bytes to the section table your disassembler
reads. The *running* process has no such luxury: it must decrypt each page of
code before the CPU can execute it, so the real bytes sit in RAM for as long
as that code has run at least once. Dumping the live image recovers exactly
what a static disassembler cannot.

This only captures what actually executed in one session — a decrypt-on-demand
packer never decrypts code paths you did not take. That is what `--merge` is
for: several runs at different points in a program's life accumulate more
code into the same dump, each filling gaps the others left behind.

## Design

- **Generic, on purpose.** `--pid` and `--process` are both explicit and
  required — no auto-detection, no assumption about which process is "the
  right one." The correctness check is a page-level statistic plus a handful
  of automatically chosen probe offsets (the PE entry point, the first and
  last non-empty page), never a fixed table of known-good virtual addresses
  for one particular build. A hardcoded VA table is meaningless — or actively
  misleading — for any binary other than the exact one it was recorded from.
- **Zero dependencies.** `ctypes` + the standard library only. Copy this one
  file anywhere and run it; it does not import anything else.
- **Read-only, enforced by the OS.** The target is opened with
  `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` only — never
  `PROCESS_VM_WRITE`. That is enforced at `OpenProcess` time, not merely
  promised in a docstring. The only effect this tool can have on the target
  is the optional, always-reverted thread suspension from `--freeze`.

## Usage

```
python dump_live_image.py --pid 1234 --process game.exe
python dump_live_image.py --pid 1234 --process game.exe --freeze
python dump_live_image.py --pid 1234 --process game.exe --merge out/manifest.json
```

| Flag | Default | What it does |
|---|---|---|
| `--pid` | *(required)* | Target process id |
| `--process` | `main.exe` | Executable name, used to resolve the module base |
| `--out` | `./dump_<pid>` | Output directory |
| `--freeze` | off | Suspend all threads during the copy for a coherent, non-torn snapshot (the target will not respond while frozen) |
| `--merge MANIFEST_OR_BIN` | — | Accumulate on top of a previous dump (a `manifest.json`, or a raw `.bin` paired with `--merge-base`) |
| `--merge-base` | — | Base address for a raw `.bin` passed to `--merge` (accepts `0x`-prefixed hex) |
| `--no-extra-modules` | off | Skip dumping executable allocations outside the main image |
| `--include-system` | off | Also dump modules under `%SystemRoot%` (skipped by default) |
| `--max-extra-mb` | see `--help` | Cap per extra allocation, in MiB |

## Output

- `<pid>_image.bin` — the dumped image, trimmed of its trailing all-zero tail
- `manifest.json` — every dumped region with its real base/size/protection
  (`R-X`, `RW-`, ...) and type, plus any extra out-of-image modules dumped
- `mod_<base>_<name>.bin` — one file per executable allocation found outside
  the main image (manually mapped code, injected modules, anything with no
  normal module entry)

## Loading the result into Ghidra

1. `File > Import File > <pid>_image.bin`
   Format: `Raw Binary`
   Options... > Base Address: the `image.lo` value from `manifest.json`
2. Use `manifest.json`'s `regions` list to split the imported blob into
   memory blocks with real R/W/X permissions — a single flat block makes the
   decompiler treat data as code and vice versa.

## Requirements

Windows only (uses `kernel32` Toolhelp32, `VirtualQueryEx`,
`ReadProcessMemory`). Python 3.9+, standard library only.

## Tests

```
python -m pytest test_dump_live_image.py -q
```
