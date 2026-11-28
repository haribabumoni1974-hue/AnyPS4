#include "inspect/passes.hpp"

#include <algorithm>
#include <string>

// Program-header and section-header tables (System V gABI, chapters 4 and 7).

namespace anyps4::detail {
namespace {

constexpr std::uint64_t kProgramHeaderSize = 56;
constexpr std::uint64_t kSectionHeaderSize = 64;
constexpr std::uint32_t kPtLoad = 1;
constexpr std::uint32_t kPtInterp = 3;
constexpr std::uint32_t kShtStrtab = 3;
constexpr std::uint32_t kShtNobits = 8;

} // namespace

void parse_program_headers(const Reader& reader, ElfReport& report) {
    const auto& header = report.header;
    if (header.program_header_count == 0) {
        if (header.program_header_offset != 0)
            report.warnings.emplace_back(
                "e_phoff is nonzero but e_phnum is zero; the program-header table is empty");
        return;
    }
    if (header.program_header_entry_size < kProgramHeaderSize)
        throw ElfError("Program-header entry size is too small");
    if (header.program_header_entry_size > kProgramHeaderSize)
        report.warnings.emplace_back(
            "Program-header entries are " + std::to_string(header.program_header_entry_size) +
            " bytes; only the 56-byte ELF64 layout is inspected");

    const std::uint64_t table_size =
        static_cast<std::uint64_t>(header.program_header_entry_size) * header.program_header_count;
    reader.require(header.program_header_offset, table_size, "program-header table");

    bool warned_size_relation = false;
    for (std::uint16_t index = 0; index < header.program_header_count; ++index) {
        const std::uint64_t offset = header.program_header_offset +
                                     static_cast<std::uint64_t>(index) *
                                         header.program_header_entry_size;
        ProgramHeader entry;
        entry.type = reader.le<std::uint32_t>(offset);
        entry.flags = reader.le<std::uint32_t>(offset + 4);
        entry.offset = reader.le<std::uint64_t>(offset + 8);
        entry.virtual_address = reader.le<std::uint64_t>(offset + 16);
        entry.physical_address = reader.le<std::uint64_t>(offset + 24);
        entry.file_size = reader.le<std::uint64_t>(offset + 32);
        entry.memory_size = reader.le<std::uint64_t>(offset + 40);
        entry.alignment = reader.le<std::uint64_t>(offset + 48);

        reader.require(entry.offset, entry.file_size, "program segment");

        if (entry.type == kPtLoad && entry.file_size > entry.memory_size && !warned_size_relation) {
            report.warnings.emplace_back("A PT_LOAD segment has p_filesz greater than p_memsz");
            warned_size_relation = true;
        }
        if (entry.type == kPtInterp && entry.file_size > 0) {
            const auto text = reader.string_at(entry.offset, entry.file_size, 0);
            if (text.found && !text.text.empty()) {
                report.interpreter = text.text;
                report.has_interpreter = true;
            }
            if (!text.terminated)
                report.warnings.emplace_back("PT_INTERP segment is not NUL-terminated");
        }
        report.program_headers.push_back(entry);
    }
}

void parse_section_headers(const Reader& reader, ElfReport& report) {
    const auto& header = report.header;
    if (header.section_header_count == 0) {
        if (header.section_header_offset != 0)
            report.warnings.emplace_back(
                "ELF uses extended section numbering (e_shnum is zero); the section-header "
                "table was not inspected");
        else
            report.warnings.emplace_back(
                "ELF has no section-header table; section, symbol, relocation, dynamic and "
                "note inspection is unavailable");
        return;
    }
    if (header.section_header_entry_size < kSectionHeaderSize)
        throw ElfError("Section-header entry size is too small");
    if (header.section_header_entry_size > kSectionHeaderSize)
        report.warnings.emplace_back(
            "Section-header entries are " + std::to_string(header.section_header_entry_size) +
            " bytes; only the 64-byte ELF64 layout is inspected");

    const std::uint64_t table_size =
        static_cast<std::uint64_t>(header.section_header_entry_size) * header.section_header_count;
    reader.require(header.section_header_offset, table_size, "section-header table");

    report.section_headers.reserve(header.section_header_count);
    for (std::uint16_t index = 0; index < header.section_header_count; ++index) {
        const std::uint64_t offset = header.section_header_offset +
                                     static_cast<std::uint64_t>(index) *
                                         header.section_header_entry_size;
        SectionHeader entry;
        entry.name_offset = reader.le<std::uint32_t>(offset);
        entry.type = reader.le<std::uint32_t>(offset + 4);
        entry.flags = reader.le<std::uint64_t>(offset + 8);
        entry.address = reader.le<std::uint64_t>(offset + 16);
        entry.offset = reader.le<std::uint64_t>(offset + 24);
        entry.size = reader.le<std::uint64_t>(offset + 32);
        entry.link = reader.le<std::uint32_t>(offset + 40);
        entry.info = reader.le<std::uint32_t>(offset + 44);
        entry.alignment = reader.le<std::uint64_t>(offset + 48);
        entry.entry_size = reader.le<std::uint64_t>(offset + 56);

        // SHT_NOBITS occupies memory but no file space, so it has no file range.
        if (entry.type != kShtNobits) reader.require(entry.offset, entry.size, "section");
        report.section_headers.push_back(std::move(entry));
    }

    if (header.section_name_index == 0) return; // SHN_UNDEF: the file carries no names

    if (header.section_name_index >= report.section_headers.size()) {
        report.warnings.emplace_back("Section-name string-table index is out of range");
        return;
    }
    const auto& names = report.section_headers[header.section_name_index];
    if (names.type != kShtStrtab) {
        report.warnings.emplace_back(
            "Section-name table (section " + std::to_string(header.section_name_index) +
            ") is not a string table (type " + section_type_name(names.type) + ")");
        return;
    }
    for (auto& section : report.section_headers) {
        section.name = reader.string_at(names.offset, names.size, section.name_offset).text;
    }
}

bool vaddr_to_offset(const ElfReport& report, std::uint64_t address, std::uint64_t length,
                     std::uint64_t& offset) {
    const std::uint64_t span = length == 0 ? 1 : length;
    for (const auto& segment : report.program_headers) {
        if (segment.type != kPtLoad) continue;
        if (address < segment.virtual_address) continue;
        const std::uint64_t delta = address - segment.virtual_address;
        if (delta >= segment.memory_size) continue;
        if (span > segment.memory_size - delta) continue;
        if (delta > segment.file_size) continue;    // the address falls in .bss
        if (span > segment.file_size - delta) continue;
        offset = segment.offset + delta;
        return true;
    }
    return false;
}

} // namespace anyps4::detail

namespace anyps4 {

std::string section_label(const ElfReport& report, std::uint32_t index) {
    if (index >= report.section_headers.size()) return "section ?";
    const auto& section = report.section_headers[index];
    if (!section.name.empty()) return section.name;
    return "section " + std::to_string(index);
}

} // namespace anyps4
