# PS4 ELF Metadata — Research Record

This document records what AnyPS4 v0.1 claims to understand, where each claim
comes from, and how confident that claim is. It is the source of truth for the
supported-feature matrix in `README.md`.

Two confidence levels are used:

- **Confirmed** — the structure or value is defined by a published format
  specification (System V gABI, x86-64 psABI, FreeBSD `elf_common.h`, Linux
  `elf(5)`). The names and layouts are normative.
- **Experimental** — the value is documented by public reverse-engineering
  material rather than by Sony. AnyPS4 reports the *name* and the raw value, and
  marks the interpretation as experimental in every report. No operand layout is
  decoded from such a source.

Nothing in this project was derived from AnyPS5, shadPS4, rpcs3 or any other
emulator source tree. Sources are listed per row.

## 1. ELF identification (`e_ident`)

| Field | What it represents | How it is identified | Standard or PS4 | Source | Confidence |
| --- | --- | --- | --- | --- | --- |
| `EI_MAG0..3` | File magic `\x7fELF` | Bytes 0-3 | Standard | gABI ch. 4 | Confirmed |
| `EI_CLASS` | 32/64-bit object class | Byte 4, must be `ELFCLASS64` (2) | Standard | gABI ch. 4 | Confirmed |
| `EI_DATA` | Byte order | Byte 5, must be `ELFDATA2LSB` (1) | Standard | gABI ch. 4 | Confirmed |
| `EI_VERSION` | Identification version | Byte 6, must be 1 | Standard | gABI ch. 4 | Confirmed |
| `EI_OSABI` | Target OS/ABI | Byte 7 | Standard field; PS4 value is described as `ELFOSABI_FREEBSD` (9) | gABI; OpenOrbis *PS4 ELF Specification* | Field confirmed, PS4 value experimental |
| `EI_ABIVERSION` | ABI version within that OS | Byte 8 | Standard | gABI ch. 4 | Confirmed |

PS4 executables are x86-64 ELF64 files. A decrypted PS4 module is therefore
readable with standard ELF64 decoding; that is the whole basis of this tool.
AnyPS4 never unwraps or decrypts a SELF container, so a SELF file is simply
rejected as "not an ELF file".

## 2. ELF header

| Field | Meaning | Notes | Source | Confidence |
| --- | --- | --- | --- | --- |
| `e_type` | Object type | `ET_NONE/REL/EXEC/DYN/CORE` are standard; SCE values in §7 | gABI ch. 4 | Confirmed |
| `e_machine` | Target ISA | PS4 is `EM_X86_64` (62) | gABI; psABI | Confirmed |
| `e_version` | Object version | Must be `EV_CURRENT` (1) | gABI | Confirmed |
| `e_entry` | Entry virtual address | Reported, never used to run anything | gABI | Confirmed |
| `e_phoff`/`e_shoff` | Table file offsets | Validated before any read | gABI | Confirmed |
| `e_flags` | Processor flags | No bits are defined for x86-64; a nonzero value is warned about | psABI | Confirmed |
| `e_ehsize` | ELF header size | Must be ≥ 64 | gABI | Confirmed |
| `e_phentsize`/`e_phnum` | Program-header entry size / count | `< 56` is rejected; `> 56` is warned about | gABI | Confirmed |
| `e_shentsize`/`e_shnum` | Section-header entry size / count | `< 64` is rejected; `> 64` is warned about | gABI | Confirmed |
| `e_shstrndx` | Section-name string table index | Out of range is warned about; `SHN_XINDEX` is rejected | gABI | Confirmed |

Extended numbering (`e_phnum`, `e_shnum` or `e_shstrndx` equal to `0xFFFF`, or
`e_shnum == 0` with a nonzero `e_shoff`) is **not** interpreted: the real counts
live in the first section header, and guessing there would mean reading a
structure whose location has not been validated. It is rejected or warned about
explicitly (§9).

## 3. Program headers

| Field | Meaning | Source | Confidence |
| --- | --- | --- | --- |
| `p_type` | Segment kind (`PT_NULL/LOAD/DYNAMIC/INTERP/NOTE/SHLIB/PHDR/TLS`, `PT_GNU_*`) | gABI ch. 7 | Confirmed |
| `p_flags` | `PF_R`/`PF_W`/`PF_X` permissions | gABI ch. 7 | Confirmed |
| `p_offset`/`p_filesz` | File range of the segment | Validated against the file size | Confirmed |
| `p_vaddr`/`p_paddr`/`p_memsz`/`p_align` | Load addresses, memory size, alignment | gABI ch. 7 | Confirmed |
| `PT_INTERP` payload | Program interpreter path | gABI ch. 7 | Confirmed |

The inspector also uses `PT_LOAD` to map a virtual address to a file offset, which
is how `DT_STRTAB` is resolved when a section table is absent or unlinked.

## 4. Section headers

| Field | Meaning | Source | Confidence |
| --- | --- | --- | --- |
| `sh_name` | Offset into the section-name string table | gABI ch. 4 | Confirmed |
| `sh_type` | Section kind | gABI ch. 4 | Confirmed |
| `sh_flags` | `SHF_WRITE/ALLOC/EXECINSTR/MERGE/STRINGS/INFO_LINK/LINK_ORDER/OS_NONCONFORMING/GROUP/TLS/COMPRESSED` | FreeBSD `elf_common.h`, gABI | Confirmed |
| `sh_addr`/`sh_offset`/`sh_size` | Address, file offset, size | `SHT_NOBITS` has no file range | Confirmed |
| `sh_link`/`sh_info` | Cross-references (string table, symbol table, first non-local symbol) | gABI ch. 4 | Confirmed |
| `sh_addralign`/`sh_entsize` | Alignment and entry size | `sh_entsize` of 0 means "not a table" | Confirmed |

## 5. Symbols

| Field | Meaning | Source | Confidence |
| --- | --- | --- | --- |
| `st_name` | Offset into the linked string table | gABI ch. 4 | Confirmed |
| `st_info` | `ELF64_ST_BIND` (high nibble) and `ELF64_ST_TYPE` (low nibble) | gABI; `elf(5)` | Confirmed |
| Binds | `STB_LOCAL/GLOBAL/WEAK`, OS range 10-12, processor range 13-15 | gABI; `elf(5)` | Confirmed |
| Types | `STT_NOTYPE/OBJECT/FUNC/SECTION/FILE/COMMON/TLS` | gABI; `elf(5)` | Confirmed |
| `st_other` | `ELF64_ST_VISIBILITY`: `STV_DEFAULT/INTERNAL/HIDDEN/PROTECTED` | gABI; `elf(5)` | Confirmed |
| `st_shndx` | Defining section; `SHN_UNDEF` means an imported/undefined symbol | gABI | Confirmed |
| `st_value`/`st_size` | Address and size | gABI | Confirmed |

AnyPS4 reports every entry of every `SHT_SYMTAB` and `SHT_DYNSYM` section,
including entries with no name, and includes the raw name bytes in hexadecimal so
a name that is not valid UTF-8 is still recoverable exactly.

`SHN_XINDEX` (extended section indices via `SHT_SYMTAB_SHNDX`) is named but not
resolved; the count of such symbols is reported as a warning.

## 6. Dynamic section, relocations and notes

| Structure | Fields reported | Source | Confidence |
| --- | --- | --- | --- |
| `Elf64_Dyn` | `d_tag` (named from `DT_*`), `d_un` as a raw value, resolved string for string-valued tags | gABI ch. 8; `elf(5)` | Confirmed |
| `Elf64_Rela` / `Elf64_Rel` | `r_offset`, `r_info` split into symbol index and type, `r_addend` for Rela | gABI; x86-64 psABI | Confirmed |
| x86-64 relocation types | `R_X86_64_*` names 0-38, 41, 42 | x86-64 psABI | Confirmed |
| `SHT_NOTE`/`PT_NOTE` | `namesz`, `descsz`, `n_type`, owner, descriptor bytes | gABI ch. 7.6 | Confirmed |

Notes are reported as raw metadata: owner, type, descriptor size, descriptor bytes
in hex and a lossy ASCII preview. The descriptor contents are deliberately **not**
interpreted, because the ABI places no constraint on them and no public
specification describes the PS4 note payloads that this project could verify.

Dependency metadata is taken from `DT_NEEDED`, `DT_SONAME`, `DT_RPATH`,
`DT_RUNPATH`, `DT_AUXILIARY` and `DT_FILTER`, which are standard.

## 7. Documented SCE / PS4-specific values

These are the only PS4-specific constants in the codebase. They are used for
*identification and naming*; no operand encoding is decoded.

| Item | Value | Reported name | Source | Confidence |
| --- | --- | --- | --- | --- |
| `e_type` | `0xFE00` | `ET_SCE_EXEC` | OpenOrbis *PS4 ELF Specification*; psdevwiki PS4 ELF page | Experimental |
| `e_type` | `0xFE01` | `ET_SCE_REPLAY_EXEC` | psdevwiki PS4 ELF page | Experimental |
| `e_type` | `0xFE04` | `ET_SCE_RELEXEC` | Public SCE ELF specification §2.1 | Experimental |
| `e_type` | `0xFE0C` | `ET_SCE_STUBLIB` | Public SCE ELF specification §2.1 | Experimental |
| `e_type` | `0xFE10` | `ET_SCE_DYNEXEC (EXEC_ASLR)` | OpenOrbis spec; psdevwiki | Experimental |
| `e_type` | `0xFE18` | `ET_SCE_DYNAMIC` | OpenOrbis spec; psdevwiki | Experimental |
| `p_type` | `0x61000000` | `SCE_DYNLIBDATA` | OpenOrbis spec | Experimental |
| `p_type` | `0x61000001` | `SCE_PROC_PARAM` | OpenOrbis spec | Experimental |
| `p_type` | `0x61000010` | `SCE_RELRO` | OpenOrbis spec | Experimental |
| `sh_type` | `0x60000000` | `SCE_RELA` | Public SCE ELF specification §2.2 | Experimental |
| `d_tag` | `0x61000007`-`0x6100003F` | `DT_SCE_*` (27 documented tags) | OpenOrbis spec | Experimental |

An `e_type` in `0xFE00`-`0xFEFF` that is not in the table above is reported as
"OS-specific" with its raw value, never guessed at.

The SCE header/section constants come from the public SCE ELF specification; the
PS4-specific naming (`ET_SCE_DYNEXEC`, the `PT_SCE_*` segments and the `DT_SCE_*`
tags) comes from public PS4 documentation. The specification notes that
`ET_SCE_DYNAMIC` (0xFE18) is unused on the Vita, while PS4 documentation uses it
for a dynamic library module; this project reports the PS4 reading and keeps the
raw value visible.

### Why the SCE identifiers are marked experimental

They come from public documentation produced by the homebrew and
reverse-engineering community, not from Sony. AnyPS4 therefore:

1. prints the raw numeric value next to every name;
2. sets `"experimental_interpretation": true` in JSON and prints
   `[experimental identification]` in the text report whenever an SCE name is used;
3. adds an explicit annotation saying the identification is not Sony-confirmed;
4. never decodes the SCE *operands* — for example the module-index encoding of
   `DT_SCE_NEEDED_MODULE`/`DT_SCE_IMPORT_LIB` or the short/long entry layout of
   `SHT_SCE_RELA` — and warns that they are undecoded.

## 8. What is deliberately not implemented

| Area | Status | Reason |
| --- | --- | --- |
| SELF container, encryption, signatures | Out of scope | Would require decryption; prohibited by project scope |
| `SHT_SCE_RELA` entry decoding | Not decoded, warned | Non-standard entry layout; only public reverse-engineering notes available |
| `DT_SCE_*` operand decoding | Not decoded, warned | Encoded module/library indices are not described by a verifiable specification |
| NID (name-ID) hashes and module export tables | Not implemented | Requires a symbol-NID mapping this project does not have |
| Symbol hash tables (`DT_HASH`, `DT_GNU_HASH`) | Not decoded | Not needed for metadata reporting |
| Version tables (`DT_VERSYM`/`VERNEED`/`VERDEF`) | Named only | Metadata is available from the symbol table |
| `SHT_SYMTAB_SHNDX` resolution | Warned | Rare; the count is reported instead of guessing |
| Relocation *application* | Never | AnyPS4 is read-only and does not link or load |
| Instruction decoding or execution | Never | Out of scope for this milestone |

## 9. Unsupported-feature diagnostics

Each of these is reported explicitly rather than guessed at:

- extended ELF numbering (`e_phnum`/`e_shnum`/`e_shstrndx` = `0xFFFF`, or
  `e_shnum == 0` with a nonzero `e_shoff`);
- program- or section-header entries larger than the ELF64 layout (only the
  standard prefix is read);
- `sh_link` pointing outside the section table, or to a section that is not a
  string table;
- `st_name` outside the linked string table (the entry is kept, its name marked
  unresolved, and the count is warned about);
- string tables that are not NUL-terminated;
- relocation sections whose entry size is too small, larger than the layout, or
  whose size is not a multiple of the entry size;
- note areas whose declared name or descriptor extends past the area;
- `DT_*` string tags that point outside the dynamic string table;
- SCE structures whose operands are not decoded.

## Sources

Accessed 2026-11-28.

1. System V gABI, *ELF Object File Format* — program loading, note sections,
   dynamic linking: <https://gabi.xinuos.com/v42/elf/07-pheader.html>,
   <https://gabi.xinuos.com/elf/09-dynamic.html>,
   <https://gabi.xinuos.com/elf.pdf>
2. Linux `elf(5)`: <https://man7.org/linux/man-pages/man5/elf.5.html>
3. Oracle *Linker and Libraries Guide*, symbol table (bind, type, visibility):
   <https://docs.oracle.com/en/operating-systems/solaris/oracle-solaris/11.4/linkers-libraries/symbol-table-section.html>
4. FreeBSD `sys/sys/elf_common.h` (`SHF_*` section flags, `SHN_*` values):
   <https://github.com/freebsd/freebsd-src/blob/main/sys/sys/elf_common.h>
5. OpenOrbis, *PS4 ELF Specification* (public PS4 ELF documentation):
   <https://github.com/OpenOrbis/OpenOrbis-PS4-Toolchain/blob/master/docs/MD/OELF%20Specification/PS4%20ELF%20Specification.md>
6. psdevwiki, *PS4 ELF* / *SELF - SPRX* pages:
   <https://www.psdevwiki.com/ps4/SELF_-_SPRX>
7. x86-64 psABI, relocation types (values 0-42 as listed in
   `src/elf/names.cpp`).
8. *PS Vita Open SDK Specification* (public SCE ELF documentation, §2.1 header
   types and §2.2 section types; it also describes the non-standard short/long
   `SHT_SCE_RELA` entries that this project does not decode):
   <https://yifan.lu/images/2015/05/specifications.pdf>

No value in this document was taken from AnyPS5, shadPS4, rpcs3, or any other
emulator implementation. Where a public PSP/PS Vita SDK specification is
relevant to the SCE relocation format it is named as such and the entries remain
undecoded.
