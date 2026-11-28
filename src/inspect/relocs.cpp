#include "inspect/passes.hpp"

#include <cstddef>
#include <string>

// Relocation inspection for the standard SHT_RELA / SHT_REL sections.
//
// The x86-64 ABI defines a Rela entry as r_offset (8), r_info (8) and
// r_addend (8), and a Rel entry as r_offset (8) and r_info (8). r_info packs the
// symbol index in the high 32 bits and the type in the low 32 bits.
//
// SHT_SCE_RELA (0x60000000) is a different, documented-as-experimental layout,
// so it is reported by name and skipped rather than guessed at.

namespace anyps4::detail {
namespace {

constexpr std::uint32_t kShtRela = 4;
constexpr std::uint32_t kShtRel = 9;
constexpr std::uint32_t kShtSceRela = 0x60000000;
constexpr std::uint64_t kRelaEntrySize = 24;
constexpr std::uint64_t kRelEntrySize = 16;
constexpr std::uint64_t kMaxRelocations = 1000000;

} // namespace

void collect_relocations(const Reader& reader, ElfReport& report, const SymbolNameTable& names) {
    const auto& sections = report.section_headers;
    std::size_t unresolved_symbols = 0;
    std::size_t sections_without_symbols = 0;
    std::uint64_t total = 0;
    bool warned_limit = false;
    bool warned_entry_size = false;

    for (std::size_t index = 0; index < sections.size(); ++index) {
        const auto& section = sections[index];
        const auto label = "section " + std::to_string(index);

        if (section.type == kShtSceRela) {
            report.warnings.emplace_back(
                "Relocation " + label + " uses the SCE relocation type (0x60000000); its entries "
                "have a non-standard layout and are not decoded in v0.1");
            continue;
        }
        const bool is_rela = section.type == kShtRela;
        const bool is_rel = section.type == kShtRel;
        if (!is_rela && !is_rel) continue;

        const std::uint64_t required = is_rela ? kRelaEntrySize : kRelEntrySize;
        const std::uint64_t entry_size = section.entry_size;
        if (entry_size < required) {
            report.warnings.emplace_back(
                "Relocation " + label + " has an entry size of " + std::to_string(entry_size) +
                " bytes; the " + std::to_string(required) + "-byte ELF64 layout is required");
            continue;
        }
        if (entry_size > required && !warned_entry_size) {
            report.warnings.emplace_back(
                "Relocation entries are " + std::to_string(entry_size) +
                " bytes; only the " + std::to_string(required) +
                "-byte ELF64 layout is inspected");
            warned_entry_size = true;
        }

        const std::uint64_t count = section.size / entry_size;
        if (section.size % entry_size != 0)
            report.warnings.emplace_back(
                "Relocation " + label + " has " + std::to_string(section.size % entry_size) +
                " trailing bytes after the last complete entry");

        const std::vector<std::string>* symbol_names = nullptr;
        const auto found = names.find(section.link);
        if (found == names.end()) ++sections_without_symbols;
        else symbol_names = &found->second;

        for (std::uint64_t entry_index = 0; entry_index < count; ++entry_index) {
            if (total >= kMaxRelocations) {
                if (!warned_limit) {
                    report.warnings.emplace_back(
                        "Relocation inspection stopped at the one-million-entry limit");
                    warned_limit = true;
                }
                return;
            }
            const std::uint64_t offset = section.offset + entry_index * entry_size;
            RelocationEntry entry;
            entry.section_index = static_cast<std::uint32_t>(index);
            entry.offset = reader.le<std::uint64_t>(offset);
            entry.info = reader.le<std::uint64_t>(offset + 8);
            entry.symbol = static_cast<std::uint32_t>(entry.info >> 32U);
            entry.type = static_cast<std::uint32_t>(entry.info & 0xffffffffULL);
            if (is_rela) {
                entry.has_addend = true;
                entry.addend = reader.sle64(offset + 16);
            }
            if (symbol_names != nullptr) {
                if (static_cast<std::size_t>(entry.symbol) < symbol_names->size()) {
                    entry.symbol_name = (*symbol_names)[entry.symbol];
                    entry.symbol_resolved = true;
                } else {
                    ++unresolved_symbols;
                }
            }
            report.relocations.push_back(entry);
            ++total;
        }
    }

    if (sections_without_symbols > 0)
        report.warnings.emplace_back(std::to_string(sections_without_symbols) +
                                     " relocation section(s) do not link to an inspected symbol "
                                     "table; their symbols are unnamed");
    if (unresolved_symbols > 0)
        report.warnings.emplace_back(std::to_string(unresolved_symbols) +
                                     " relocation(s) reference a symbol index outside the linked "
                                     "symbol table");
}

} // namespace anyps4::detail
