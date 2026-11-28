# AnyPS4 Roadmap

## v0.0.1 — ELF64 Inspector
- [x] ELF64 identification and header parser
- [x] Program and section header inspection
- [x] Basic symbol-table summary
- [x] Text and JSON reports
- [x] CLI
- [x] Optional Qt 6 GUI, launched and covered by an automated offscreen test
- [x] Unit-test harness for the core library and the GUI

## v0.1 — PS4 ELF metadata research and inspection
- [x] Research record for every supported metadata class, with source and
      confidence level (`docs/METADATA.md`)
- [x] Modular inspection layer: bounded reader, standard ELF64 decoding, metadata
      passes, PS4 identification, report writers (`docs/ARCHITECTURE.md`)
- [x] Architecture and ABI reporting: class, byte order, machine, `EI_OSABI`,
      `EI_ABIVERSION`, `e_flags`
- [x] Program headers with `PF_R/W/X` and `PT_INTERP`
- [x] Section headers with names, type names and `SHF_*` flags
- [x] Dynamic section inspection with `DT_*` names and resolved strings
- [x] Symbol inspection: bind, type, visibility, defining section, value, size
- [x] Raw symbol-name bytes in hexadecimal, so non-UTF-8 names survive a report
- [x] Relocation inspection for `SHT_RELA`/`SHT_REL` with symbol names and
      x86-64 type names
- [x] Dependency metadata from `DT_NEEDED`/`DT_SONAME`/`DT_RPATH`/`DT_RUNPATH`
- [x] Generic note inspection (`SHT_NOTE`, `PT_NOTE`)
- [x] Experimental PS4/SCE identification of documented `e_type`, `p_type`,
      `sh_type` and `d_tag` values, always printed with the raw value
- [x] Explicit warnings for malformed and undecoded structures
- [x] Tabbed Qt GUI: overview, program headers, sections, dynamic, symbols,
      relocations, notes, dependencies, warnings, text report
- [x] Fixture-driven regression suite (95 core checks) plus the GUI suite
      (55 checks) for valid metadata, missing sections, invalid offsets, invalid
      string-table references, truncation, overflow, unsupported features,
      malformed relocations, unusual symbol names and non-ASCII paths

**Verified baseline (2026-11-28, Windows 11 x64):** Release build configured and
compiled with MSVC 19.44 and CMake 3.31 with no warnings under `/W4`; CTest
`2/2` passed. The CLI reported a clean synthetic image (8 sections, 12 dynamic
entries, 3 symbols, 2 relocations, 1 note, 4 dependencies, 0 warnings) with exit
`0`, and rejected every malformed fixture with exit `1`. JSON output was parsed by
an independent JSON reader. Input SHA-256 was unchanged after inspection. A
256 MiB synthetic ELF was inspected by both front ends without a crash.

### Deliberately deferred in v0.1
- `SHT_SCE_RELA` entry decoding (non-standard layout; warned, not guessed)
- `DT_SCE_*` operand decoding (module/library indices are not verifiable here)
- NID hashes and SCE export/import module tables
- `SHT_SYMTAB_SHNDX` resolution and `DT_VERSYM`/`VERNEED`/`VERDEF` decoding
- SELF containers, decryption and signatures (out of scope by policy)
- Fuzz testing and sanitizer runs

## v0.2 - Fuzzing infrastructure (shipped)
- [x] In-memory entry point `inspect_elf64_bytes()`, so the parser can be driven
      without file I/O; `inspect_elf64()` delegates to it
- [x] Deterministic seed corpus generator (`anyps4-corpus`, 24 images, one per
      metadata class)
- [x] libFuzzer harness for the reader and every pass (`anyps4-fuzz`, needs Clang)
- [x] Deterministic structure-aware mutation driver (`anyps4-mutate`) for machines
      without libFuzzer, with a reproducible seed per iteration
- [x] `ANYPS4_BUILD_FUZZERS` build option (default `OFF`)
- [ ] Coverage-guided run and an AddressSanitizer run - blocked: no Clang,
      no libFuzzer and no MSVC x64 ASan runtime on the build machine

## v0.3 - SCE module metadata research
- [ ] Decide, from public documentation only, whether `DT_SCE_*` operand layouts
      can be decoded defensibly; if not, document why they stay raw
- [ ] `SHT_SCE_RELA` entry layout research, with synthetic fixtures before code
- [ ] Stub/import library metadata model, with no NID guessing
- [ ] Relocation table model that can be applied in memory without executing code

## Later milestones
- Guest memory model and ABI research
- Orbis API compatibility design
- GNM/PM4/GCN research and independently authored components
- Vulkan backend feasibility prototype
- Audio/input and host platform abstraction
- Carefully scoped execution experiments

Each milestone requires tests, a research record and documented limitations
before it is marked complete. No milestone may claim PS4 game compatibility
without evidence from running real software.
