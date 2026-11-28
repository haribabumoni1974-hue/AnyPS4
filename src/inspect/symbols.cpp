#include "inspect/passes.hpp"

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

// Symbol-table inspection (SHT_SYMTAB / SHT_DYNSYM).

namespace anyps4::detail {
namespace {

constexpr std::uint32_t kShtSymtab = 2;
constexpr std::uint32_t kShtStrtab = 3;
constexpr std::uint32_t kShtDynsym = 11;
constexpr std::uint64_t kSymbolEntrySize = 24;
constexpr std::uint64_t kMaxSymbolsPerTable = 1000000;
constexpr std::uint16_t kShnUndef = 0;
constexpr std::uint16_t kShnXindex = 0xffff;
constexpr std::uint16_t kShnLoReserve = 0xff00;

} // namespace

void collect_symbols(const Reader& reader, ElfReport& report, SymbolNameTable& names) {
    const auto& sections = report.section_headers;
    std::size_t unresolved_names = 0;
    std::size_t unterminated_names = 0;
    std::size_t out_of_range_sections = 0;
    std::size_t xindex_symbols = 0;

    for (std::size_t index = 0; index < sections.size(); ++index) {
        const auto& section = sections[index];
        if (section.type != kShtSymtab && section.type != kShtDynsym) continue;

        const auto label = "section " + std::to_string(index);
        const std::uint64_t entry_size = section.entry_size;
        if (entry_size < kSymbolEntrySize) {
            report.warnings.emplace_back("Symbol table in " + label + " has an entry size of " +
                                         std::to_string(entry_size) +
                                         " bytes; the 24-byte ELF64 symbol layout is required");
            continue;
        }
        if (entry_size > kSymbolEntrySize)
            report.warnings.emplace_back(
                "Symbol table in " + label + " uses " + std::to_string(entry_size) +
                "-byte entries; only the first 24 bytes of each entry are inspected");

        const std::uint64_t count = section.size / entry_size;
        if (section.size % entry_size != 0)
            report.warnings.emplace_back(
                "Symbol table in " + label + " has " + std::to_string(section.size % entry_size) +
                " trailing bytes after the last complete entry");
        if (count > kMaxSymbolsPerTable) {
            report.warnings.emplace_back("Symbol table in " + label +
                                         " exceeds the one-million-entry inspection limit");
            continue;
        }

        // Names live in the string table named by sh_link.
        std::uint64_t strings_offset = 0;
        std::uint64_t strings_size = 0;
        bool have_strings = false;
        if (section.link >= sections.size()) {
            report.warnings.emplace_back(
                "Symbol table in " + label + " references an invalid string-table section " +
                "(sh_link = " + std::to_string(section.link) + ")");
        } else if (sections[section.link].type != kShtStrtab) {
            report.warnings.emplace_back(
                "Symbol table in " + label + " does not link to a string table (sh_link points to " +
                section_type_name(sections[section.link].type) + ")");
        } else {
            strings_offset = sections[section.link].offset;
            strings_size = sections[section.link].size;
            have_strings = true;
            if (strings_size > 0 && reader.contains(strings_offset, strings_size) &&
                reader.le<std::uint8_t>(strings_offset + strings_size - 1) != 0)
                report.warnings.emplace_back("String table in section " +
                                             std::to_string(section.link) + " is not NUL-terminated");
        }

        std::vector<std::string> table_names(static_cast<std::size_t>(count));
        for (std::uint64_t index_in_table = 0; index_in_table < count; ++index_in_table) {
            const std::uint64_t offset = section.offset + index_in_table * entry_size;
            SymbolEntry symbol;
            symbol.table_section = static_cast<std::uint32_t>(index);
            symbol.name_index = reader.le<std::uint32_t>(offset);
            symbol.info = reader.le<std::uint8_t>(offset + 4);
            symbol.other = reader.le<std::uint8_t>(offset + 5);
            symbol.section_index = reader.le<std::uint16_t>(offset + 6);
            symbol.value = reader.le<std::uint64_t>(offset + 8);
            symbol.size = reader.le<std::uint64_t>(offset + 16);

            if (have_strings) {
                const auto text = reader.string_at(strings_offset, strings_size, symbol.name_index);
                symbol.name_resolved = text.found && text.terminated;
                symbol.name = text.text;
                if (!text.found) ++unresolved_names;
                else if (!text.terminated) ++unterminated_names;
            }
            symbol.name_hex = hex_bytes(symbol.name);
            symbol.imported = symbol.section_index == kShnUndef;

            if (symbol.section_index == kShnXindex) ++xindex_symbols;
            else if (symbol.section_index >= kShnLoReserve) {
                // SHN_ABS, SHN_COMMON and similar reserved indices are not sections.
            } else if (static_cast<std::size_t>(symbol.section_index) >= sections.size()) {
                ++out_of_range_sections;
            }

            table_names[static_cast<std::size_t>(index_in_table)] = symbol.name;
            report.symbols.push_back(std::move(symbol));
        }
        names[static_cast<std::uint32_t>(index)] = std::move(table_names);
    }

    if (unresolved_names > 0)
        report.warnings.emplace_back(std::to_string(unresolved_names) +
                                     " symbol name(s) point outside the linked string table and "
                                     "could not be resolved");
    if (unterminated_names > 0)
        report.warnings.emplace_back(std::to_string(unterminated_names) +
                                     " symbol name(s) are not NUL-terminated inside the linked "
                                     "string table");
    if (xindex_symbols > 0)
        report.warnings.emplace_back(std::to_string(xindex_symbols) +
                                     " symbol(s) use SHN_XINDEX; extended section indices are not "
                                     "resolved in v0.1");
    if (out_of_range_sections > 0)
        report.warnings.emplace_back(std::to_string(out_of_range_sections) +
                                     " symbol(s) reference a section index outside the section table");
}

} // namespace anyps4::detail
