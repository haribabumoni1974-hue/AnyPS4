#pragma once

#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>

namespace anyps4 {

// ---------------------------------------------------------------------------
// ELF structures. Field names follow the System V gABI (ELF64, little-endian).
// The inspector never maps or executes the input; every field is decoded from a
// bounded copy of the file.
// ---------------------------------------------------------------------------

struct ElfHeader {
    // e_ident
    std::uint8_t elf_class{};
    std::uint8_t data_encoding{};
    std::uint8_t ident_version{};
    std::uint8_t os_abi{};
    std::uint8_t abi_version{};
    // fixed part
    std::uint16_t type{};
    std::uint16_t machine{};
    std::uint32_t version{};
    std::uint64_t entry{};
    std::uint64_t program_header_offset{};
    std::uint64_t section_header_offset{};
    std::uint32_t flags{};
    std::uint16_t header_size{};
    std::uint16_t program_header_entry_size{};
    std::uint16_t program_header_count{};
    std::uint16_t section_header_entry_size{};
    std::uint16_t section_header_count{};
    std::uint16_t section_name_index{};
};

struct ProgramHeader {
    std::uint32_t type{};
    std::uint32_t flags{};
    std::uint64_t offset{};
    std::uint64_t virtual_address{};
    std::uint64_t physical_address{};
    std::uint64_t file_size{};
    std::uint64_t memory_size{};
    std::uint64_t alignment{};
};

struct SectionHeader {
    std::uint32_t name_offset{};
    std::uint32_t type{};
    std::uint64_t flags{};
    std::uint64_t address{};
    std::uint64_t offset{};
    std::uint64_t size{};
    std::uint32_t link{};
    std::uint32_t info{};
    std::uint64_t alignment{};
    std::uint64_t entry_size{};
    std::string name;
};

// One entry of an SHT_SYMTAB or SHT_DYNSYM table. `name` holds the raw bytes of
// the string-table entry; `name_hex` is the same byte sequence in hexadecimal so
// names that are not valid UTF-8 survive the trip through a report.
struct SymbolEntry {
    std::string name;
    std::string name_hex;
    std::uint32_t name_index{};
    bool name_resolved{};
    std::uint64_t value{};
    std::uint64_t size{};
    std::uint8_t info{};
    std::uint8_t other{};
    std::uint16_t section_index{};
    std::uint32_t table_section{};
    bool imported{};
};

struct DynamicEntry {
    std::int64_t tag{};
    std::uint64_t value{};
    std::uint32_t section_index{};
    std::string string_value; // resolved for string-valued tags only
    bool has_string{};
    bool string_resolved{};
};

struct Dependency {
    std::string kind; // NEEDED, SONAME, RPATH, RUNPATH, AUXILIARY, FILTER
    std::string value;
};

struct RelocationEntry {
    std::uint64_t offset{};
    std::uint64_t info{};
    std::int64_t addend{};
    bool has_addend{};
    std::uint32_t symbol{};
    std::uint32_t type{};
    std::uint32_t section_index{};
    std::string symbol_name;
    bool symbol_resolved{};
};

struct NoteEntry {
    std::string owner;
    std::uint32_t type{};
    std::uint64_t descriptor_size{};
    std::string descriptor_hex;
    std::string descriptor_ascii;
    bool descriptor_truncated{};
    bool from_program_header{};
    std::uint32_t section_index{};
    std::string source;
};

struct ElfReport {
    std::filesystem::path input_path;
    std::uint64_t file_size{};
    ElfHeader header;
    std::vector<ProgramHeader> program_headers;
    std::vector<SectionHeader> section_headers;
    std::vector<SymbolEntry> symbols;
    std::vector<DynamicEntry> dynamic_entries;
    std::vector<Dependency> dependencies;
    std::vector<RelocationEntry> relocations;
    std::vector<NoteEntry> notes;
    std::vector<std::string> warnings;

    // Classification produced by the PS4 identification pass. `variant` is one
    // of: standard, sce, os-specific, processor-specific. An SCE identification
    // is an experimental reading of public documentation, never a Sony
    // confirmation, which is what `experimental_interpretation` records.
    std::string variant{"standard"};
    std::string variant_detail;
    std::vector<std::string> annotations;
    bool experimental_interpretation{};

    std::string interpreter;
    bool has_interpreter{};
};

class ElfError final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Inspects an ELF64 image already held in memory. No file is opened, so the
// caller (a fuzz harness, an embedding application, a test) controls where the
// bytes came from. `display_path` is used only for the report text; it is never
// opened or resolved.
ElfReport inspect_elf64_bytes(const std::vector<std::uint8_t>& bytes,
                              const std::filesystem::path& display_path = {});

// Reads `path` read-only and inspects it. Equivalent to reading the file into a
// buffer and calling inspect_elf64_bytes().
ElfReport inspect_elf64(const std::filesystem::path& path);

// --- symbol field decoding (ELF64_ST_BIND / _TYPE / _VISIBILITY) ------------
inline std::uint8_t symbol_bind(std::uint8_t info) noexcept { return static_cast<std::uint8_t>(info >> 4); }
inline std::uint8_t symbol_type(std::uint8_t info) noexcept { return static_cast<std::uint8_t>(info & 0x0fU); }
inline std::uint8_t symbol_visibility(std::uint8_t other) noexcept { return static_cast<std::uint8_t>(other & 0x03U); }

// --- naming ---------------------------------------------------------------
// Standard names come from the System V gABI, the x86-64 psABI and elf(5).
// Names prefixed SCE_/DT_SCE_/ET_SCE_ are documented by public PS4/FreeBSD
// material (see docs/METADATA.md) and are reported as experimental.
std::string elf_type_name(std::uint16_t type);
std::string machine_name(std::uint16_t machine);
std::string os_abi_name(std::uint8_t os_abi);
bool os_abi_known(std::uint8_t os_abi) noexcept;
std::string program_type_name(std::uint32_t type);
std::string program_flags_text(std::uint32_t flags);
std::string section_type_name(std::uint32_t type);
std::string section_flags_text(std::uint64_t flags);
std::string symbol_bind_name(std::uint8_t bind);
std::string symbol_type_name(std::uint8_t type);
std::string symbol_visibility_name(std::uint8_t visibility);
std::string symbol_section_name(std::uint16_t section_index);
std::string dynamic_tag_name(std::int64_t tag);
std::string relocation_type_name(std::uint32_t type);

// Section label: its resolved name, or "section N" when the index is valid but
// unnamed, or "section ?" when the index is outside the section table.
std::string section_label(const ElfReport& report, std::uint32_t index);

bool elf_type_is_sce(std::uint16_t type) noexcept;
bool program_type_is_sce(std::uint32_t type) noexcept;
bool section_type_is_sce(std::uint32_t type) noexcept;
bool dynamic_tag_is_sce(std::int64_t tag) noexcept;

} // namespace anyps4
