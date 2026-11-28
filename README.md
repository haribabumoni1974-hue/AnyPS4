# AnyPS4

**Read-only ELF64 metadata inspector for PlayStation 4 executable images.**

AnyPS4 decodes the ELF64 metadata of a PS4 executable payload and reports it as
human-readable text or JSON. It never modifies its input, never maps input bytes
as code, and never executes anything it inspects.

> **Scope.** AnyPS4 is **not** an emulator, a game loader, a compatibility layer,
> or an executable converter. It does not run PS4 games. It does not decrypt SELF
> containers, bypass DRM, link or relocate modules, or modify game files. It reads
> an ELF64 file and prints what the structures contain.

| | |
| --- | --- |
| Version | 0.2.0 |
| License | MIT (`LICENSE`) |
| Platform | Windows 10/11 x64 |
| Language | C++23 |
| Build | CMake 3.24+, Visual Studio 2022, optional Qt 6 Widgets |
| Status | Research tool. Verified against synthetic fixtures only — see [Limitations](#limitations) |

![AnyPS4 GUI, overview tab](docs/images/gui-overview.png)

![AnyPS4 GUI, section headers](docs/images/gui-sections.png)

## What it does

- **ELF identification and header** — magic, class, byte order, ident version,
  `EI_OSABI`, `EI_ABIVERSION`, `e_type`, `e_machine`, `e_flags`, entry point, table
  geometry. Unsupported numbering is rejected explicitly, never guessed.
- **Program headers** — types, `PF_R/W/X` flags, file and memory ranges, alignment,
  and the `PT_INTERP` interpreter path.
- **Section headers** — resolved names, type names, decoded `SHF_*` flags,
  `sh_link`/`sh_info`, alignment and entry size.
- **Dynamic section** — `DT_*` tag names, raw values, and resolved strings for
  string-valued tags.
- **Dependencies** — `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, `DT_RUNPATH`,
  `DT_AUXILIARY`, `DT_FILTER`, resolved through two independent paths (the
  `SHT_DYNAMIC` `sh_link` string table, or `DT_STRTAB` mapped through `PT_LOAD`).
- **Symbols** — `SHT_SYMTAB` and `SHT_DYNSYM` entries with name, raw name bytes in
  hexadecimal, binding, type, visibility, defining section, value and size. A
  symbol whose name cannot be resolved is still reported, not dropped.
- **Relocations** — `SHT_RELA` and `SHT_REL` entries with symbol names and x86-64
  relocation type names.
- **Notes** — `SHT_NOTE` and `PT_NOTE` entries: owner, type and descriptor bytes,
  deduplicated across a section and a segment.
- **PS4/SCE identification** — documented `e_type`, `p_type`, `sh_type` and `d_tag`
  values from public community documentation, marked experimental and always
  printed next to the raw numeric value. See `docs/METADATA.md`.
- **Explicit warnings** — every structure that is malformed, out of range, or not
  decoded is named in a `warnings` list instead of being silently skipped.
- **Three front ends** — a CLI, an optional Qt 6 GUI with one tab per metadata
  class, and a library entry point (`anyps4_core`) that both link against.

## Supported-feature matrix

| Feature | Status | Notes |
| --- | --- | --- |
| ELF magic / class / data / ident version | Supported | Non-ELF64 and big-endian input rejected |
| `EI_OSABI`, `EI_ABIVERSION` | Supported | Reported by name and number |
| ELF64 header fields and offsets | Supported | Header sizes below 64 bytes rejected |
| Extended ELF numbering | Rejected | Reported explicitly, never guessed |
| Program headers | Supported | Types, flags, file/memory ranges, alignment |
| `PT_INTERP` interpreter path | Supported | Non-terminated strings warned |
| Section headers, names, flags | Supported | `SHT_NOBITS` exempt from file-range checks |
| Dynamic section tags | Supported | `DT_*` names, raw values, resolved strings |
| Dependencies (`DT_NEEDED` and friends) | Supported | Two independent string-table resolution paths |
| Symbol tables | Supported | Every entry kept, including unnamed ones |
| Symbol raw name bytes (hex) | Supported | Exact bytes, valid UTF-8 or not |
| Symbol bind / type / visibility | Supported | `STB_*`, `STT_*`, `STV_*` |
| `SHN_XINDEX` symbol sections | Warned, not resolved | Count reported |
| Relocations `SHT_RELA` / `SHT_REL` | Supported | x86-64 type names 0-38, 41, 42 |
| ELF notes | Supported | Owner, type, descriptor bytes; contents not interpreted |
| SCE `e_type` / `p_type` / `sh_type` / `d_tag` names | Experimental | Public community documentation; raw value always printed |
| SCE dynamic-tag operands (`DT_SCE_NEEDED_MODULE`, …) | Not decoded | Warned, raw tag and value reported |
| `SHT_SCE_RELA` entries | Not decoded | Non-standard layout; warned |
| NID / export-library tables | Not implemented | No verified mapping available |
| Hash, version and `SHT_SYMTAB_SHNDX` tables | Not decoded | Named where relevant |
| SELF containers, encryption, signatures | Out of scope | Never decrypted |
| Relocation application, linking, execution | Never | Read-only inspector |

## Requirements

- Windows 10 or 11, x64
- CMake 3.24 or newer
- A C++23 compiler — Visual Studio 2022 with **Desktop development with C++**
  (MSVC 19.44 was used for the verified build)
- Optional: Qt 6 Widgets (6.3 or newer) for the GUI

CMake and CTest ship inside the Visual Studio installer but are not added to
`PATH`; call the bundled binaries directly or use a Developer PowerShell.

## Build

### Core CLI and tests

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 -DANYPS4_BUILD_QT=OFF -DANYPS4_BUILD_TESTS=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

### With the Qt GUI

Point `CMAKE_PREFIX_PATH` at the Qt kit that contains `lib\cmake\Qt6\Qt6Config.cmake`:

```powershell
cmake -S . -B build-qt -G "Visual Studio 17 2022" -A x64 `
  -DANYPS4_BUILD_QT=ON -DANYPS4_BUILD_TESTS=ON `
  -DCMAKE_PREFIX_PATH="C:\Qt\6.12.1\msvc2022_64"
cmake --build build-qt --config Release
ctest --test-dir build-qt -C Release --output-on-failure
```

Artifacts in `build-qt\Release\`: `anyps4-inspect.exe`, `anyps4-qt.exe`,
`anyps4-tests.exe`, `anyps4-gui-tests.exe`, `anyps4_core.lib`.

When Qt is missing, configuration still succeeds with the warning
`Qt 6 Widgets was not found. The CLI will still be built; install Qt 6 to enable
anyps4-qt.` and no GUI target is generated.

### Presets

```powershell
cmake --preset windows-msvc-release
cmake --build --preset release
ctest --preset release
```

### Fuzzing tools (optional, `ANYPS4_BUILD_FUZZERS=OFF` by default)

```powershell
cmake -S . -B build-fuzz -G "Visual Studio 17 2022" -A x64 `
  -DANYPS4_BUILD_QT=OFF -DANYPS4_BUILD_TESTS=ON -DANYPS4_BUILD_FUZZERS=ON
cmake --build build-fuzz --config Release

# Deterministic seed corpus (24 ELF64 images, one per metadata class)
.\build-fuzz\Release\anyps4-corpus.exe corpus

# Structure-aware mutation driver: no libFuzzer required
.\build-fuzz\Release\anyps4-mutate.exe corpus 5000

# Coverage-guided harness: needs Clang with libFuzzer
clang++ -std=c++23 -O1 -g -fsanitize=fuzzer,address -Iinclude `
  src/inspect.cpp src/elf/header.cpp src/elf/tables.cpp src/elf/names.cpp `
  src/inspect/symbols.cpp src/inspect/dynamic.cpp src/inspect/relocs.cpp `
  src/inspect/notes.cpp src/ps4/identify.cpp `
  src/report/text.cpp src/report/json.cpp tools/fuzz/fuzz_inspect.cpp -o anyps4-fuzz.exe
```

The MSVC-only build generates `anyps4-corpus` and `anyps4-mutate`; `anyps4-fuzz`
is skipped with a warning because libFuzzer ships with Clang.

## Usage

### Command line

```powershell
.\build-qt\Release\anyps4-inspect.exe <input-elf>
.\build-qt\Release\anyps4-inspect.exe <input-elf> --json
.\build-qt\Release\anyps4-inspect.exe --version
.\build-qt\Release\anyps4-inspect.exe --help
```

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Inspection succeeded and the report was written. Warnings may be present; they are part of the report |
| `1` | The input could not be inspected: missing file, not ELF64, truncated, unsupported numbering, out-of-range tables, or the report could not be written |
| `2` | Invalid command line |

Errors are one deterministic line on standard error. Exit code `0` never
accompanies an unreadable input.

Sample output (synthetic fixture from `anyps4-corpus`):

```text
ANYPS4 ELF64 INSPECTOR v0.2.0
File: valid
Size: 1208 bytes
Format: ELF64 (standard)
Architecture: AMD x86-64 (62), 64-bit, little-endian
OS ABI: System V (0), ABI version 0

ELF HEADER
Type: DYN (0x3)
...
SECTIONS (8)
[1] .text type=PROGBITS (0x1) flags=AX (0x6) addr=0x4000f0 offset=0xf0 size=16 link=0 info=0 align=0x10 entsize=0
...
DYNAMIC TABLE (10)
[0] DT_NEEDED (0x1) value=0x1d string=libanyps4.prx
```

### GUI

Qt's DLLs are not copied next to the executable, so add the kit's `bin`
directory to `PATH` for the session:

```powershell
$env:PATH = "C:\Qt\6.12.1\msvc2022_64\bin;$env:PATH"
.\build-qt\Release\anyps4-qt.exe
```

The window has ten tabs: **Overview**, **Program headers**, **Sections**,
**Dynamic**, **Symbols**, **Relocations**, **Notes**, **Dependencies**,
**Warnings** and **Text report**. Tables and report views are read-only;
`Save JSON report` writes the JSON report. No dialog, table or button can execute
inspected code. For a relocatable folder, run
`windeployqt.exe .\build-qt\Release\anyps4-qt.exe`.

![AnyPS4 GUI, symbols tab](docs/images/gui-symbols.png)

### Library

```cpp
#include "anyps4/elf64.hpp"
#include "anyps4/report.hpp"

anyps4::ElfReport report = anyps4::inspect_elf64("payload.elf");   // read-only file
// or, with bytes you already hold:
anyps4::ElfReport report2 = anyps4::inspect_elf64_bytes(bytes, "payload.elf");

std::string text = anyps4::to_text(report);
std::string json = anyps4::to_json(report);
```

Both entry points share one implementation, so an embedding caller and the CLI
cannot drift apart. A rejected input throws `anyps4::ElfError`; nothing else
should escape.

## Tests

`anyps4-tests` — **95 checks**. Every fixture is built byte-by-byte from the
public ELF64 layout: a complete valid image (header, program headers, sections,
dynamic tags, dependencies with two resolution paths, symbols with bind/type/
visibility and raw name bytes, relocations with symbol names, notes deduplicated
across a section and a segment), then one mutation per case for bad magic, ELF32,
big-endian, ident version, truncation, empty file, overflowing program/section
table offsets, oversized and undersized entry sizes, overflowing section ranges,
extended numbering (three forms), missing section table, out-of-range
section-name table, invalid symbol-table `sh_link`, `st_name` outside the string
table, `DT_NEEDED` outside the dynamic string table, undersized relocation
entries, relocation trailing bytes, out-of-range relocation symbol index, an
`SHT_SCE_RELA` section, truncated note name and descriptor, SCE `e_type`, an
unrecognised OS-specific `e_type`, an SCE program header, an SCE dynamic tag,
unusual symbol names (`0xFF`, quotes, backslashes, `0x01`, embedded newline), and
non-ASCII paths.

`anyps4-gui-tests` — **55 checks**. Instantiates the real `MainWindow` on Qt's
`offscreen` platform and drives it through the same methods the buttons call:
window and ten tabs, every table's contents and read-only state, report contents
including `name_hex`, cleared tables on failure, JSON export and re-read, refusal
to export with nothing inspected, and a non-ASCII directory path. CTest prepends
the Qt `bin` directory to `PATH` and sets `QT_QPA_PLATFORM=offscreen` itself.

```powershell
ctest --test-dir build-qt -C Release --output-on-failure
# 1/2 Test #1: anyps4-tests ......... Passed
# 2/2 Test #2: anyps4-gui-tests ..... Passed
# 100% tests passed, 0 tests failed out of 2
```

### Fuzzing

`tools/fuzz/` contains three harnesses:

| Tool | Needs | Purpose |
| --- | --- | --- |
| `anyps4-corpus` | any C++23 compiler | Writes 24 deterministic seed images, one per metadata class |
| `anyps4-mutate` | any C++23 compiler | Deterministic structure-aware mutation driver; PRNG state for iteration *N* depends only on `(seed, N)`, so any finding is reproducible with `--only-iteration N` |
| `anyps4-fuzz` | Clang + libFuzzer | Coverage-guided harness over the in-memory entry point, asserting only `ElfError` escapes and that reports stay well-formed |

The mutation driver was run on the seed corpus with MSVC 19.44 on 2026-11-28:
5 000 executions, 0 findings, seed `4705796862176919553`. This is a
deterministic mutation run, **not** coverage-guided fuzzing — no libFuzzer and no
AddressSanitizer run has been performed, because neither runtime is installed on
the build machine.

## Verified build

Recorded on 2026-11-28, Windows 11 x64:

| Component | Version |
| --- | --- |
| OS | Windows 11 Home 10.0.26300, x64 |
| Generator | `Visual Studio 17 2022`, architecture `x64` |
| Compiler | MSVC 19.44.35229.0 |
| CMake / CTest | 3.31.6-msvc6 |
| Windows SDK | 10.0.26100.0 |
| Qt 6 | 6.12.1, MSVC 2022 64-bit kit |

Configure exited `0`; the Release build exited `0` with no compiler warnings under
`/W4 /permissive-`; CTest reported `2/2` passed. The Qt-free configuration with
`ANYPS4_BUILD_FUZZERS=ON` also builds `anyps4-corpus` and `anyps4-mutate`.

## Project structure

```text
include/anyps4/   public model, naming helpers, inspect_elf64() / inspect_elf64_bytes()
src/elf/          bounded reader, ELF64 header/table decoding, name tables
src/inspect/      symbol, dynamic, relocation and note passes
src/ps4/          PS4/SCE identification
src/report/       text and JSON serialization
apps/cli/         command-line inspector
apps/qt/          optional Qt Widgets interface
tests/            core and offscreen GUI regression suites
tools/fuzz/       seed corpus generator, mutation driver, libFuzzer harness
docs/             METADATA.md, ARCHITECTURE.md, ROADMAP.md, SECURITY.md
```

`docs/ARCHITECTURE.md` describes the layers and parser invariants;
`docs/SECURITY.md` records the reviewed hazards, the read-only verification and the
untested areas; `docs/METADATA.md` is the research record for every non-standard
constant; `docs/ROADMAP.md` tracks milestones.

## Limitations

- **No real PS4 binary has been inspected.** All evidence comes from synthetic
  fixtures built from the public ELF64 layout. Nothing in this project is evidence
  of PS4 game compatibility.
- **No SELF support.** A PS4 SELF container may be encrypted or wrapped; AnyPS4
  expects an ELF payload that is already readable as ELF. It is not a decryptor.
- **SCE values are experimental.** Names come from public community documentation
  and are always printed with the raw value. Operands are not decoded.
- **Undecoded structures:** `SHT_SCE_RELA` entries, NIDs, export/import module
  tables, hash tables, version tables, `SHT_SYMTAB_SHNDX`, and extended ELF
  numbering are reported and warned about, not interpreted.
- **Memory use scales with input size** up to the 2 GiB cap; the file is read into
  memory once, not mapped or streamed.
- **No coverage-guided fuzzing, no sanitizer run, no static analysis.** The parser
  review in `docs/SECURITY.md` is a review supported by the test cases above, not a
  proof of absence of vulnerabilities.
- **Untested automatically:** the native file dialogs themselves, drag-and-drop
  (not implemented), high-DPI scaling, other font sizes, and `windeployqt` output.

## Contributing

Bug reports, fixture suggestions and pull requests are welcome. Read
[`CONTRIBUTING.md`](CONTRIBUTING.md) first — the short version: keep the inspector
read-only, add a test for every decoder change, and never claim PS4 compatibility
without evidence from real software.

## License

MIT — see [`LICENSE`](LICENSE). Third-party libraries, if added later, must be
reviewed and attributed individually.
