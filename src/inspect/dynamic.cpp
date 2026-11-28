#include "inspect/passes.hpp"

#include <cstddef>
#include <string>
#include <utility>

// Dynamic section inspection (SHT_DYNAMIC) and dependency metadata.

namespace anyps4::detail {
namespace {

constexpr std::uint32_t kShtStrtab = 3;
constexpr std::uint32_t kShtDynamic = 6;
constexpr std::uint32_t kPtDynamic = 2;
constexpr std::uint64_t kDynamicEntrySize = 16;
constexpr std::uint64_t kMaxDynamicEntries = 100000;

constexpr std::int64_t kDtNull = 0;
constexpr std::int64_t kDtNeeded = 1;
constexpr std::int64_t kDtStrtab = 5;
constexpr std::int64_t kDtStrsz = 10;
constexpr std::int64_t kDtSoname = 14;
constexpr std::int64_t kDtRpath = 15;
constexpr std::int64_t kDtRunpath = 29;
constexpr std::int64_t kDtAuxiliary = 0x7ffffffd;
constexpr std::int64_t kDtFilter = 0x7fffffff;

// Tags whose d_un is an index into the dynamic string table.
const char* string_tag_kind(std::int64_t tag) {
    switch (tag) {
        case kDtNeeded: return "NEEDED";
        case kDtSoname: return "SONAME";
        case kDtRpath: return "RPATH";
        case kDtRunpath: return "RUNPATH";
        case kDtAuxiliary: return "AUXILIARY";
        case kDtFilter: return "FILTER";
        default: return nullptr;
    }
}

} // namespace

void collect_dynamic(const Reader& reader, ElfReport& report) {
    const auto& sections = report.section_headers;
    bool inspected_section = false;
    bool warned_entry_size = false;

    for (std::size_t index = 0; index < sections.size(); ++index) {
        const auto& section = sections[index];
        if (section.type != kShtDynamic) continue;
        inspected_section = true;

        const auto label = "section " + std::to_string(index);
        const std::uint64_t entry_size = section.entry_size;
        if (entry_size == 0) {
            report.warnings.emplace_back("Dynamic section in " + label +
                                         " declares a zero entry size and was not inspected");
            continue;
        }
        if (entry_size < kDynamicEntrySize) {
            report.warnings.emplace_back(
                "Dynamic section in " + label + " has an entry size of " +
                std::to_string(entry_size) + " bytes; the 16-byte ELF64 layout is required");
            continue;
        }
        if (entry_size > kDynamicEntrySize && !warned_entry_size) {
            report.warnings.emplace_back(
                "Dynamic entries are " + std::to_string(entry_size) +
                " bytes; only the 16-byte ELF64 layout is inspected");
            warned_entry_size = true;
        }

        const std::uint64_t count = section.size / entry_size;
        if (section.size % entry_size != 0)
            report.warnings.emplace_back(
                "Dynamic section in " + label + " has " +
                std::to_string(section.size % entry_size) +
                " trailing bytes after the last complete entry");
        if (count > kMaxDynamicEntries) {
            report.warnings.emplace_back("Dynamic section in " + label +
                                         " exceeds the 100000-entry inspection limit");
            continue;
        }

        for (std::uint64_t entry_index = 0; entry_index < count; ++entry_index) {
            const std::uint64_t offset = section.offset + entry_index * entry_size;
            DynamicEntry entry;
            entry.tag = reader.sle64(offset);
            entry.value = reader.le<std::uint64_t>(offset + 8);
            entry.section_index = static_cast<std::uint32_t>(index);
            const bool terminator = entry.tag == kDtNull;
            report.dynamic_entries.push_back(std::move(entry));
            // DT_NULL terminates the array; entries after it are not part of it.
            if (terminator) break;
        }
    }

    if (!inspected_section && !report.section_headers.empty()) {
        for (const auto& segment : report.program_headers) {
            if (segment.type != kPtDynamic) continue;
            report.warnings.emplace_back(
                "A PT_DYNAMIC segment is present but no SHT_DYNAMIC section exists; the dynamic "
                "table was not inspected");
            break;
        }
    }
}

void collect_dependencies(const Reader& reader, ElfReport& report) {
    bool has_string_tag = false;
    for (const auto& entry : report.dynamic_entries)
        if (string_tag_kind(entry.tag) != nullptr) has_string_tag = true;
    if (!has_string_tag) return;

    // Prefer the string table named by the SHT_DYNAMIC section's sh_link; fall
    // back to DT_STRTAB mapped through the PT_LOAD segments.
    std::uint64_t table_offset = 0;
    std::uint64_t table_size = 0;
    bool have_table = false;

    for (const auto& section : report.section_headers) {
        if (section.type != kShtDynamic) continue;
        if (section.link >= report.section_headers.size()) continue;
        const auto& strings = report.section_headers[section.link];
        if (strings.type != kShtStrtab) continue;
        table_offset = strings.offset;
        table_size = strings.size;
        have_table = true;
        break;
    }

    if (!have_table) {
        std::uint64_t address = 0;
        std::uint64_t size = 0;
        bool have_address = false;
        for (const auto& entry : report.dynamic_entries) {
            if (entry.tag == kDtStrtab) {
                address = entry.value;
                have_address = true;
            } else if (entry.tag == kDtStrsz) {
                size = entry.value;
            }
        }
        std::uint64_t mapped = 0;
        if (have_address && vaddr_to_offset(report, address, size, mapped)) {
            table_offset = mapped;
            table_size = size;
            have_table = true;
        }
    }

    if (!have_table) {
        report.warnings.emplace_back(
            "The dynamic string table could not be located; string-valued dynamic tags "
            "(DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH) were not resolved");
        return;
    }

    std::size_t unresolved = 0;
    for (auto& entry : report.dynamic_entries) {
        const char* kind = string_tag_kind(entry.tag);
        if (kind == nullptr) continue;
        if (entry.value > 0xffffffffULL) {
            ++unresolved;
            continue;
        }
        const auto text = reader.string_at(table_offset, table_size,
                                           static_cast<std::uint32_t>(entry.value));
        entry.has_string = true;
        if (!text.found || !text.terminated || text.text.empty()) {
            ++unresolved;
            continue;
        }
        entry.string_value = text.text;
        entry.string_resolved = true;
        report.dependencies.push_back(Dependency{kind, text.text});
    }

    if (unresolved > 0)
        report.warnings.emplace_back(std::to_string(unresolved) +
                                     " string-valued dynamic tag(s) point outside the dynamic "
                                     "string table and could not be resolved");
}

} // namespace anyps4::detail
