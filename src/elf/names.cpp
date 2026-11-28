#include "anyps4/elf64.hpp"

#include <string>

// Naming tables.
//
// Standard values: System V gABI, the x86-64 psABI, and elf(5). No third-party
// implementation was consulted for these; they are public format constants.
//
// Values marked "SCE" or "PS4" are documented by public material:
//   * ET_SCE_EXEC / ET_SCE_DYNEXEC / ET_SCE_DYNAMIC, the PT_SCE_* program
//     headers and the DT_SCE_* dynamic tags: the OpenOrbis project's public
//     "PS4 ELF Specification".
//   * ET_SCE_RELEXEC / ET_SCE_STUBLIB and SHT_SCE_RELA: the public SCE ELF
//     specification (PS Vita Open SDK Specification, sections 2.1 and 2.2).
//   * ET_SCE_REPLAY_EXEC: the PS4 section of psdevwiki's public ELF page.
//   * SHF_* flag names and SHN_* values: FreeBSD's public sys/sys/elf_common.h,
//     which agrees with the gABI.
// These identify structure *names*. Their encoded operands are not decoded, and
// every report marks them as an experimental interpretation rather than a
// confirmed Sony description. See docs/METADATA.md.

namespace anyps4 {
namespace {

std::string unknown_value(const char* what, std::uint64_t value) {
    return std::string(what) + " (" + std::to_string(value) + ")";
}

} // namespace

std::string elf_type_name(std::uint16_t type) {
    switch (type) {
        case 0: return "NONE";
        case 1: return "REL";
        case 2: return "EXEC";
        case 3: return "DYN";
        case 4: return "CORE";
        // SCE executable/module types (public PS4 documentation).
        case 0xfe00: return "ET_SCE_EXEC";
        case 0xfe01: return "ET_SCE_REPLAY_EXEC";
        case 0xfe04: return "ET_SCE_RELEXEC";   // public SCE ELF spec 2.1
        case 0xfe0c: return "ET_SCE_STUBLIB";   // public SCE ELF spec 2.1
        case 0xfe10: return "ET_SCE_DYNEXEC (EXEC_ASLR)";
        case 0xfe18: return "ET_SCE_DYNAMIC";
        default: break;
    }
    if (type >= 0xfe00 && type <= 0xfeff) return unknown_value("OS-specific", type);
    if (type >= 0xff00) return unknown_value("Processor-specific", type);
    return unknown_value("UNKNOWN", type);
}

bool elf_type_is_sce(std::uint16_t type) noexcept {
    switch (type) {
        case 0xfe00: case 0xfe01: case 0xfe04:
        case 0xfe0c: case 0xfe10: case 0xfe18:
            return true;
        default:
            return false;
    }
}

std::string machine_name(std::uint16_t machine) {
    switch (machine) {
        case 0: return "No machine";
        case 3: return "Intel 80386";
        case 8: return "MIPS";
        case 20: return "PowerPC";
        case 21: return "PowerPC64";
        case 22: return "IBM S/390";
        case 40: return "ARM";
        case 42: return "SuperH";
        case 50: return "Intel IA-64";
        case 62: return "AMD x86-64";
        case 183: return "AArch64";
        case 243: return "RISC-V";
        default: return unknown_value("Unknown", machine);
    }
}

std::string os_abi_name(std::uint8_t os_abi) {
    switch (os_abi) {
        case 0: return "System V";
        case 1: return "HP-UX";
        case 2: return "NetBSD";
        case 3: return "Linux";
        case 6: return "Solaris";
        case 7: return "AIX";
        case 8: return "IRIX";
        case 9: return "FreeBSD";
        case 10: return "Tru64";
        case 11: return "Novell Modesto";
        case 12: return "OpenBSD";
        case 13: return "OpenVMS";
        case 14: return "NonStop Kernel";
        case 15: return "AROS";
        case 16: return "FenixOS";
        case 17: return "CloudABI";
        case 18: return "OpenVOS";
        case 64: return "ARM EABI";
        case 97: return "ARM";
        case 255: return "Standalone";
        default: return unknown_value("Unknown", os_abi);
    }
}

bool os_abi_known(std::uint8_t os_abi) noexcept {
    switch (os_abi) {
        case 0: case 1: case 2: case 3: case 6: case 7: case 8: case 9: case 10:
        case 11: case 12: case 13: case 14: case 15: case 16: case 17: case 18:
        case 64: case 97: case 255:
            return true;
        default:
            return false;
    }
}

std::string program_type_name(std::uint32_t type) {
    switch (type) {
        case 0: return "NULL";
        case 1: return "LOAD";
        case 2: return "DYNAMIC";
        case 3: return "INTERP";
        case 4: return "NOTE";
        case 5: return "SHLIB";
        case 6: return "PHDR";
        case 7: return "TLS";
        case 0x6474e550: return "GNU_EH_FRAME";
        case 0x6474e551: return "GNU_STACK";
        case 0x6474e552: return "GNU_RELRO";
        case 0x6474e553: return "GNU_PROPERTY";
        // PS4/SCE program headers (public PS4 documentation).
        case 0x61000000: return "SCE_DYNLIBDATA";
        case 0x61000001: return "SCE_PROC_PARAM";
        case 0x61000010: return "SCE_RELRO";
        default: return unknown_value("OTHER", type);
    }
}

bool program_type_is_sce(std::uint32_t type) noexcept {
    return type == 0x61000000 || type == 0x61000001 || type == 0x61000010;
}

std::string program_flags_text(std::uint32_t flags) {
    std::string text;
    if ((flags & 0x4U) != 0) text += 'R';
    if ((flags & 0x2U) != 0) text += 'W';
    if ((flags & 0x1U) != 0) text += 'X';
    if (text.empty()) text = "-";
    return text;
}

std::string section_type_name(std::uint32_t type) {
    switch (type) {
        case 0: return "NULL";
        case 1: return "PROGBITS";
        case 2: return "SYMTAB";
        case 3: return "STRTAB";
        case 4: return "RELA";
        case 5: return "HASH";
        case 6: return "DYNAMIC";
        case 7: return "NOTE";
        case 8: return "NOBITS";
        case 9: return "REL";
        case 10: return "SHLIB";
        case 11: return "DYNSYM";
        case 14: return "INIT_ARRAY";
        case 15: return "FINI_ARRAY";
        case 16: return "PREINIT_ARRAY";
        case 17: return "GROUP";
        case 18: return "SYMTAB_SHNDX";
        case 19: return "RELR";
        case 0x6ffffff6: return "GNU_HASH";
        case 0x6ffffffd: return "VERDEF";
        case 0x6ffffffe: return "VERNEED";
        case 0x6fffffff: return "VERSYM";
        // SCE relocation section (public SCE ELF specification 2.2).
        case 0x60000000: return "SCE_RELA";
        default: return unknown_value("OTHER", type);
    }
}

bool section_type_is_sce(std::uint32_t type) noexcept { return type == 0x60000000; }

std::string section_flags_text(std::uint64_t flags) {
    std::string text;
    if ((flags & 0x1ULL) != 0) text += 'W';
    if ((flags & 0x2ULL) != 0) text += 'A';
    if ((flags & 0x4ULL) != 0) text += 'X';
    if ((flags & 0x10ULL) != 0) text += 'M';
    if ((flags & 0x20ULL) != 0) text += 'S';
    if ((flags & 0x40ULL) != 0) text += 'I';
    if ((flags & 0x80ULL) != 0) text += 'L';
    if ((flags & 0x100ULL) != 0) text += 'O';
    if ((flags & 0x200ULL) != 0) text += 'G';
    if ((flags & 0x400ULL) != 0) text += 'T';
    if ((flags & 0x800ULL) != 0) text += 'C';
    if ((flags & 0x0ff00000ULL) != 0) text += "+os";
    if ((flags & 0xf0000000ULL) != 0) text += "+proc";
    if (text.empty()) text = "-";
    return text;
}

std::string symbol_bind_name(std::uint8_t bind) {
    switch (bind) {
        case 0: return "LOCAL";
        case 1: return "GLOBAL";
        case 2: return "WEAK";
        case 10: return "LOOS";
        case 12: return "HIOS";
        case 13: return "LOPROC";
        case 15: return "HIPROC";
        default: return unknown_value("OTHER", bind);
    }
}

std::string symbol_type_name(std::uint8_t type) {
    switch (type) {
        case 0: return "NOTYPE";
        case 1: return "OBJECT";
        case 2: return "FUNC";
        case 3: return "SECTION";
        case 4: return "FILE";
        case 5: return "COMMON";
        case 6: return "TLS";
        case 10: return "GNU_IFUNC";
        case 15: return "HIPROC";
        default: return unknown_value("OTHER", type);
    }
}

std::string symbol_visibility_name(std::uint8_t visibility) {
    switch (visibility) {
        case 0: return "DEFAULT";
        case 1: return "INTERNAL";
        case 2: return "HIDDEN";
        case 3: return "PROTECTED";
        default: return unknown_value("UNKNOWN", visibility);
    }
}

std::string symbol_section_name(std::uint16_t section_index) {
    switch (section_index) {
        case 0: return "UNDEF";
        case 0xfff1: return "ABS";
        case 0xfff2: return "COMMON";
        case 0xffff: return "XINDEX";
        default: return std::to_string(section_index);
    }
}

std::string dynamic_tag_name(std::int64_t tag) {
    switch (tag) {
        case 0: return "DT_NULL";
        case 1: return "DT_NEEDED";
        case 2: return "DT_PLTRELSZ";
        case 3: return "DT_PLTGOT";
        case 4: return "DT_HASH";
        case 5: return "DT_STRTAB";
        case 6: return "DT_SYMTAB";
        case 7: return "DT_RELA";
        case 8: return "DT_RELASZ";
        case 9: return "DT_RELAENT";
        case 10: return "DT_STRSZ";
        case 11: return "DT_SYMENT";
        case 12: return "DT_INIT";
        case 13: return "DT_FINI";
        case 14: return "DT_SONAME";
        case 15: return "DT_RPATH";
        case 16: return "DT_SYMBOLIC";
        case 17: return "DT_REL";
        case 18: return "DT_RELSZ";
        case 19: return "DT_RELENT";
        case 20: return "DT_PLTREL";
        case 21: return "DT_DEBUG";
        case 22: return "DT_TEXTREL";
        case 23: return "DT_JMPREL";
        case 24: return "DT_BIND_NOW";
        case 25: return "DT_INIT_ARRAY";
        case 26: return "DT_FINI_ARRAY";
        case 27: return "DT_INIT_ARRAYSZ";
        case 28: return "DT_FINI_ARRAYSZ";
        case 29: return "DT_RUNPATH";
        case 30: return "DT_FLAGS";
        case 32: return "DT_PREINIT_ARRAY";
        case 33: return "DT_PREINIT_ARRAYSZ";
        case 34: return "DT_SYMTAB_SHNDX";
        case 35: return "DT_RELRSZ";
        case 36: return "DT_RELR";
        case 37: return "DT_RELRENT";
        case 0x6ffffef5: return "DT_GNU_HASH";
        case 0x6ffffff0: return "DT_VERSYM";
        case 0x6ffffffe: return "DT_VERNEED";
        case 0x6fffffff: return "DT_VERNEEDNUM";
        case 0x7ffffffd: return "DT_AUXILIARY";
        case 0x7fffffff: return "DT_FILTER";
        // PS4/SCE dynamic tags (public PS4 documentation).
        case 0x61000007: return "DT_SCE_FINGERPRINT";
        case 0x61000009: return "DT_SCE_FILENAME";
        case 0x6100000d: return "DT_SCE_MODULE_INFO";
        case 0x6100000f: return "DT_SCE_NEEDED_MODULE";
        case 0x61000011: return "DT_SCE_MODULE_ATTR";
        case 0x61000013: return "DT_SCE_EXPORT_LIB";
        case 0x61000015: return "DT_SCE_IMPORT_LIB";
        case 0x61000017: return "DT_SCE_EXPORT_LIB_ATTR";
        case 0x61000019: return "DT_SCE_IMPORT_LIB_ATTR";
        case 0x6100001d: return "DT_SCE_STUB_MODULE_NAME";
        case 0x6100001f: return "DT_SCE_STUB_MODULE_VER";
        case 0x61000021: return "DT_SCE_STUB_LIBRARY_NAME";
        case 0x61000023: return "DT_SCE_STUB_LIBRARY_VER";
        case 0x61000025: return "DT_SCE_HASH";
        case 0x61000027: return "DT_SCE_PLTGOT";
        case 0x61000029: return "DT_SCE_JMPREL";
        case 0x6100002b: return "DT_SCE_PLTREL";
        case 0x6100002d: return "DT_SCE_PLTRELSZ";
        case 0x6100002f: return "DT_SCE_RELA";
        case 0x61000031: return "DT_SCE_RELASZ";
        case 0x61000033: return "DT_SCE_RELAENT";
        case 0x61000035: return "DT_SCE_STRTAB";
        case 0x61000037: return "DT_SCE_STRSZ";
        case 0x61000039: return "DT_SCE_SYMTAB";
        case 0x6100003b: return "DT_SCE_SYMENT";
        case 0x6100003d: return "DT_SCE_HASHSZ";
        case 0x6100003f: return "DT_SCE_SYMTABSZ";
        default: return unknown_value("UNKNOWN", static_cast<std::uint64_t>(tag));
    }
}

bool dynamic_tag_is_sce(std::int64_t tag) noexcept { return tag >= 0x61000000 && tag <= 0x6100003f; }

std::string relocation_type_name(std::uint32_t type) {
    switch (type) {
        case 0: return "R_X86_64_NONE";
        case 1: return "R_X86_64_64";
        case 2: return "R_X86_64_PC32";
        case 3: return "R_X86_64_GOT32";
        case 4: return "R_X86_64_PLT32";
        case 5: return "R_X86_64_COPY";
        case 6: return "R_X86_64_GLOB_DAT";
        case 7: return "R_X86_64_JUMP_SLOT";
        case 8: return "R_X86_64_RELATIVE";
        case 9: return "R_X86_64_GOTPCREL";
        case 10: return "R_X86_64_32";
        case 11: return "R_X86_64_32S";
        case 12: return "R_X86_64_16";
        case 13: return "R_X86_64_PC16";
        case 14: return "R_X86_64_8";
        case 15: return "R_X86_64_PC8";
        case 16: return "R_X86_64_DTPMOD64";
        case 17: return "R_X86_64_DTPOFF64";
        case 18: return "R_X86_64_TPOFF64";
        case 19: return "R_X86_64_TLSGD";
        case 20: return "R_X86_64_TLSLD";
        case 21: return "R_X86_64_DTPOFF32";
        case 22: return "R_X86_64_GOTTPOFF";
        case 23: return "R_X86_64_TPOFF32";
        case 24: return "R_X86_64_PC64";
        case 25: return "R_X86_64_GOTOFF64";
        case 26: return "R_X86_64_GOTPC32";
        case 27: return "R_X86_64_GOT64";
        case 28: return "R_X86_64_GOTPCREL64";
        case 29: return "R_X86_64_GOTPC64";
        case 30: return "R_X86_64_GOTPLT64";
        case 31: return "R_X86_64_PLTOFF64";
        case 32: return "R_X86_64_SIZE32";
        case 33: return "R_X86_64_SIZE64";
        case 34: return "R_X86_64_GOTPC32_TLSDESC";
        case 35: return "R_X86_64_TLSDESC_CALL";
        case 36: return "R_X86_64_TLSDESC";
        case 37: return "R_X86_64_IRELATIVE";
        case 38: return "R_X86_64_RELATIVE64";
        case 41: return "R_X86_64_GOTPCRELX";
        case 42: return "R_X86_64_REX_GOTPCRELX";
        default: return unknown_value("R_X86_64_UNKNOWN", type);
    }
}

} // namespace anyps4
