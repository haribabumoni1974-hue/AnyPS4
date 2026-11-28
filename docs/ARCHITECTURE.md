# AnyPS4 Architecture — v0.1

## Release boundary

v0.1 is an offline, read-only ELF64 metadata inspector. It does not execute guest
code, does not link or relocate modules, does not unwrap SELF containers, and
does not claim compatibility with any PS4 software.

## Layers

The inspection layer is split so that standard ELF decoding, PS4 identification,
the metadata passes and report generation can change independently.

| Layer | Files | Responsibility |
| --- | --- | --- |
| Public model | `include/anyps4/elf64.hpp`, `include/anyps4/version.hpp` | Plain data structures (`ElfReport` and its parts), the error type, the naming helpers, and the single entry point `inspect_elf64()` |
| Bounded reader | `src/elf/reader.hpp` | Bounds-checked little-endian field reads, string-table reads, hex helpers |
| Standard ELF64 | `src/elf/header.cpp`, `src/elf/tables.cpp` | `e_ident`, ELF header validation, program headers, section headers, section names, vaddr→offset |
| Naming | `src/elf/names.cpp` | Name tables for types, machines, OS ABIs, section/dynamic tags, symbol bind/type/visibility, x86-64 relocation types |
| Metadata passes | `src/inspect/symbols.cpp`, `dynamic.cpp`, `relocs.cpp`, `notes.cpp` | One pass per metadata class, each with its own entry-size, link and validity checks |
| PS4 identification | `src/ps4/identify.cpp` | Classification (`standard`, `sce`, `os-specific`, `processor-specific`), SCE annotations, warnings for undecoded SCE operands |
| Orchestration | `src/inspect.cpp` | Reads the file once, runs the passes in order, returns an `ElfReport` |
| Report | `src/report/text.cpp`, `src/report/json.cpp`, `src/report/support.hpp` | Human-readable and JSON serialization, UTF-8 path rendering, JSON escaping |

Internal headers (`src/elf/reader.hpp`, `src/inspect/passes.hpp`,
`src/report/support.hpp`) are private: `anyps4_core` exposes only `include/`.
The CLI, the Qt GUI and both test binaries link the same core library, so no
front end can drift from the parser.

## Data flow

```
input path
  -> read-only open, size limit, single buffered read
  -> Reader (bounds-checked access)
  -> parse_ident_and_header
  -> parse_program_headers        (segments, PT_INTERP, load map)
  -> parse_section_headers        (sections, names)
  -> collect_symbols              (SHT_SYMTAB / SHT_DYNSYM + name table index)
  -> collect_dynamic              (SHT_DYNAMIC)
  -> collect_dependencies         (DT_NEEDED/SONAME/RPATH/RUNPATH/AUXILIARY/FILTER)
  -> collect_relocations          (SHT_RELA / SHT_REL, symbol names from the index)
  -> collect_notes                (SHT_NOTE and PT_NOTE, deduplicated by area)
  -> classify                     (PS4/SCE identification and residual warnings)
  -> ElfReport
  -> to_text() or to_json()
```

Passes only add to the report; none of them rewrites a value another pass
produced. `classify()` runs last because it summarises everything the other
passes found.

## Parser invariants

1. Validate ELF magic, class, data encoding and identification version before
   interpreting any other field.
2. Check every file range with subtraction-based arithmetic
   (`offset > size || length > size - offset`), so `offset + length` cannot wrap.
3. Treat `SHT_NOBITS` sections as having no file range, because they occupy
   memory only.
4. Cap repeated structures: one million symbols per table, one million
   relocations in total, 100 000 dynamic entries, 10 000 notes, 2 GiB input.
5. Never interpret a structure whose layout is not verified. Report it by name,
   keep its raw value, and warn that it was not decoded.
6. Do not execute, load, link, relocate or map guest-provided code.
7. Report unsupported *features* (extended numbering, SCE relocation entries,
   `SHN_XINDEX`) explicitly instead of guessing.

## Structure-level decisions

- **Symbols are kept, not filtered.** A symbol with an unresolved name is still
  reported (with `name_resolved = false` and an empty `name_hex`), because
  dropping it would hide data. The old behaviour — silently discarding names that
  did not resolve — is gone.
- **Raw name bytes are preserved.** `name` holds the exact string-table bytes and
  `name_hex` their hexadecimal form, so a name that is not valid UTF-8 survives
  both text and JSON reports. The text report escapes control characters so one
  symbol stays on one line.
- **Dependency resolution has two paths.** The dynamic string table is taken from
  the `SHT_DYNAMIC` section's `sh_link` when available, otherwise from
  `DT_STRTAB` mapped through `PT_LOAD`. Both are standard mechanisms; if neither
  works, the tags are reported unresolved with a warning rather than guessed.
- **Notes are generic.** Owner, type and descriptor bytes are reported; the
  descriptor is never interpreted. A `PT_NOTE` segment that covers the same bytes
  as a `SHT_NOTE` section is parsed once.
- **Relocations reference symbol names** through the symbol-name index built by
  the symbol pass, so a relocation can name the symbol it applies to without a
  second table walk.

## Extension points

The pass order in `src/inspect.cpp` is the extension seam. A future milestone
that adds, for example, SCE dynlib-data decoding or version tables adds a pass
and a report field rather than editing existing decoders.

Future subsystem boundaries remain as planned:

- `loader`: SELF/ELF containers and executable metadata.
- `relinker`: relocation *application*, imports, exports, module graph.
- `memory`: guest virtual address-space model.
- `cpu`: guest ABI and execution environment.
- `orbis`: guest-visible OS services.
- `graphics`: GNM/PM4/GCN to Vulkan translation.
- `platform`: Windows host services.
- `services`: saves, input, audio and optional network features.

## Provenance policy

Every non-standard constant lives in `src/elf/names.cpp` with a comment naming its
public source, and every use of it sets the report's
`experimental_interpretation` flag. The research record, including confidence
levels and the list of deliberately undecoded structures, is
`docs/METADATA.md`. No emulator source may be copied into this project.
