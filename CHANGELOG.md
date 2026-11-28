# Changelog

All notable changes to AnyPS4 are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Versions below 1.0 are research milestones: the report schema may still change.

## [Unreleased]

Nothing yet.

## [0.2.0] — 2026-11-28

Fuzzing infrastructure release. The inspection engine is unchanged from 0.1.0;
this milestone adds the harnesses needed to attack it.

### Added

- `anyps4::inspect_elf64_bytes()` — an in-memory entry point that inspects a byte
  buffer with no file I/O. `inspect_elf64()` now reads the file once and delegates
  to it, so a fuzz harness, an embedding caller, the CLI and the tests all run the
  same implementation.
- `tools/fuzz/fuzz_inspect.cpp` — libFuzzer harness over the in-memory entry point.
  It asserts that only `ElfError` escapes, that successful inspections produce
  non-empty text and JSON, that the JSON is an object terminated by a newline, and
  that the symbol count cannot exceed what the input can physically hold.
- `tools/fuzz/make_corpus.cpp` — deterministic seed generator. Writes 24 ELF64
  images built byte-by-byte from the public layout: one complete valid image plus
  one single-field mutation per metadata class (magic, class, endianness, ident
  version, table offsets and entry sizes, section ranges, extended numbering,
  string-table links, symbol names, dynamic tags, relocations, notes, SCE values,
  missing section table).
- `tools/fuzz/mutate_driver.cpp` — deterministic structure-aware mutation driver
  for machines without libFuzzer. PRNG state for iteration *N* depends only on
  `(seed, N)`, so any finding reproduces exactly with `--only-iteration N`.
- CMake option `ANYPS4_BUILD_FUZZERS` (default `OFF`) and the `anyps4-corpus`,
  `anyps4-mutate` and `anyps4-fuzz` targets. The first two build with any C++23
  compiler; `anyps4-fuzz` requires Clang.
- Repository documentation: rewritten `README.md`, new `CONTRIBUTING.md`, this
  changelog, a stack-specific `.gitignore`, GitHub issue forms and a Windows CI
  workflow that configures, builds and runs the test suite.
- GUI screenshots in `docs/images/`, captured from the real `anyps4-qt` window.

### Fixed

- `tools/fuzz/make_corpus.cpp` did not compile with MSVC: the little-endian field
  writers accepted only `std::vector<std::uint8_t>`, while the image is assembled
  partly in `std::string` buffers (string tables, symbol and relocation blobs). The
  writers are now generic over the byte container.
- `anyps4-mutate` was shipped in `tools/fuzz/` but was not part of the CMake build.
  It is now generated whenever `ANYPS4_BUILD_FUZZERS=ON`.

### Verified

- MSVC 19.44.35229.0, CMake 3.31.6, Windows SDK 10.0.26100.0, Qt 6.12.1.
- Release build: exit `0`, no warnings under `/W4 /permissive-`.
- `ctest`: `2/2` passed — `anyps4-tests` 95 checks, `anyps4-gui-tests` 55 checks.
- Qt-free configuration with `ANYPS4_BUILD_FUZZERS=ON`: `anyps4-corpus` and
  `anyps4-mutate` build; `anyps4-fuzz` is skipped with the documented warning.
- `anyps4-corpus`: 24 seeds written.
- `anyps4-mutate corpus 5000`: 5 000 executions, 19 578 exec/s, **0 findings**
  (seed `4705796862176919553`).
- CLI on the generated valid seed: exit `0`, 8 sections, 3 symbols, 2 relocations,
  1 note, 2 dependencies, 0 warnings; `--json` output re-parsed by an independent
  JSON reader.

### Not included

- No coverage-guided fuzzing and no AddressSanitizer run: neither Clang/libFuzzer
  nor the MSVC ASan x64 runtime is installed on the build machine. The mutation
  driver is a deterministic fallback, not a substitute for coverage.
- No SCE operand decoding, no `SHT_SCE_RELA` decoding, no SELF handling — these
  remain on the roadmap.
- No behaviour change in the parser, the reports, the CLI or the GUI.

## [0.1.0] — 2026-11-28

PS4 ELF metadata research and inspection release.

### Added

- Research record for every supported metadata class, with source and confidence
  level (`docs/METADATA.md`).
- Modular inspection layer: bounded reader, standard ELF64 decoding, metadata
  passes, PS4 identification, report writers (`docs/ARCHITECTURE.md`).
- Program headers with `PF_R/W/X` and `PT_INTERP`; section headers with names, type
  names and `SHF_*` flags; dynamic section with `DT_*` names and resolved strings.
- Symbol inspection with binding, type, visibility, defining section, value, size,
  and raw name bytes in hexadecimal so non-UTF-8 names survive a report.
- Relocation inspection for `SHT_RELA`/`SHT_REL` with symbol names and x86-64 type
  names.
- Dependency metadata from `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, `DT_RUNPATH`,
  `DT_AUXILIARY` and `DT_FILTER`, resolved through two independent paths.
- Generic note inspection (`SHT_NOTE`, `PT_NOTE`), deduplicated across a section
  and a segment.
- Experimental PS4/SCE identification of documented `e_type`, `p_type`, `sh_type`
  and `d_tag` values, always printed with the raw value.
- Explicit warnings for malformed and undecoded structures.
- Tabbed Qt GUI: overview, program headers, sections, dynamic, symbols,
  relocations, notes, dependencies, warnings and text report.
- Regression suite: 95 core checks and 55 offscreen GUI checks.

### Fixed

- Report generation encodes the input path as UTF-8; `path::string()` threw for
  paths outside the ANSI code page.
- The GUI builds the input path from UTF-16, so non-ASCII paths can be opened.
- JSON export checks the result of `QFile::write` instead of reporting success
  unconditionally.
- A symbol whose `st_name` lay outside the string table was silently dropped; it is
  now reported with `name_resolved = false` and counted in a warning.

## [0.0.1] — 2026-11-28

First working prototype.

### Added

- ELF64 identification and header parsing.
- Program and section header inspection.
- Basic symbol-table summary.
- Text and JSON reports.
- Command-line inspector.
- Optional Qt 6 GUI.
- Unit-test harness for the core library and the GUI.
