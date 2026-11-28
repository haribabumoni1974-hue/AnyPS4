#include "anyps4/report.hpp"
#include "anyps4/version.hpp"
#include "elf/reader.hpp"
#include "inspect/passes.hpp"
#include "report/support.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace anyps4 {
namespace {

std::string quoted(const std::string& value) { return "\"" + detail::escape_json(value) + "\""; }
std::string number(std::uint64_t value) { return std::to_string(value); }
std::string boolean(bool value) { return value ? "true" : "false"; }
std::string hexed(std::uint64_t value) { return quoted(detail::hex_value(value)); }

template <typename Container, typename ToString>
std::string array_json(const Container& items, ToString convert) {
    if (items.empty()) return "[]";
    std::string text = "[\n";
    bool first = true;
    for (const auto& item : items) {
        if (!first) text += ",\n";
        text += "    " + convert(item);
        first = false;
    }
    text += "\n  ]";
    return text;
}

std::string string_array_json(const std::vector<std::string>& items) {
    if (items.empty()) return "[]";
    std::string text = "[\n";
    bool first = true;
    for (const auto& item : items) {
        if (!first) text += ",\n";
        text += "    " + quoted(item);
        first = false;
    }
    text += "\n  ]";
    return text;
}

} // namespace

std::string to_json(const ElfReport& report) {
    const auto& header = report.header;
    std::string out = "{\n";

    out += "  \"format\": \"ELF64\",\n";
    out += "  \"inspector_version\": " + quoted(kVersion) + ",\n";
    out += "  \"path\": " + quoted(detail::path_text(report.input_path)) + ",\n";
    out += "  \"file_size\": " + number(report.file_size) + ",\n";
    out += "  \"variant\": " + quoted(report.variant) + ",\n";
    out += "  \"variant_detail\": " + quoted(report.variant_detail) + ",\n";
    out += "  \"experimental_interpretation\": " +
           boolean(report.experimental_interpretation) + ",\n";

    out += "  \"architecture\": {\"elf_class\": \"ELF64\", \"data_encoding\": \"little-endian\", "
           "\"machine\": " +
           quoted(machine_name(header.machine)) + ", \"machine_id\": " +
           number(header.machine) + "},\n";
    out += "  \"abi\": {\"os_abi\": " + quoted(os_abi_name(header.os_abi)) +
           ", \"os_abi_id\": " + std::to_string(static_cast<int>(header.os_abi)) +
           ", \"abi_version\": " + std::to_string(static_cast<int>(header.abi_version)) + "},\n";

    out += "  \"header\": {\"type\": " + quoted(elf_type_name(header.type)) +
           ", \"type_id\": " + number(header.type) +
           ", \"machine\": " + quoted(machine_name(header.machine)) +
           ", \"machine_id\": " + number(header.machine) +
           ", \"entry\": " + hexed(header.entry) +
           ", \"flags\": " + hexed(header.flags) +
           ", \"program_header_count\": " + number(header.program_header_count) +
           ", \"section_header_count\": " + number(header.section_header_count) +
           ", \"program_header_offset\": " + hexed(header.program_header_offset) +
           ", \"section_header_offset\": " + hexed(header.section_header_offset) +
           ", \"header_size\": " + number(header.header_size) +
           ", \"program_header_entry_size\": " + number(header.program_header_entry_size) +
           ", \"section_header_entry_size\": " + number(header.section_header_entry_size) +
           ", \"section_name_index\": " + number(header.section_name_index) + "},\n";

    out += "  \"interpreter\": " +
           (report.has_interpreter ? quoted(report.interpreter) : std::string("null")) + ",\n";

    out += "  \"program_headers\": " +
           array_json(report.program_headers, [](const ProgramHeader& segment) {
               return "{\"type\": " + quoted(program_type_name(segment.type)) +
                      ", \"type_id\": " + hexed(segment.type) +
                      ", \"flags\": " + quoted(program_flags_text(segment.flags)) +
                      ", \"flags_id\": " + hexed(segment.flags) +
                      ", \"offset\": " + hexed(segment.offset) +
                      ", \"vaddr\": " + hexed(segment.virtual_address) +
                      ", \"paddr\": " + hexed(segment.physical_address) +
                      ", \"file_size\": " + number(segment.file_size) +
                      ", \"memory_size\": " + number(segment.memory_size) +
                      ", \"alignment\": " + hexed(segment.alignment) + "}";
           }) + ",\n";

    out += "  \"sections\": " +
           array_json(report.section_headers, [](const SectionHeader& section) {
               return "{\"name\": " + quoted(section.name) +
                      ", \"type\": " + quoted(section_type_name(section.type)) +
                      ", \"type_id\": " + hexed(section.type) +
                      ", \"flags\": " + quoted(section_flags_text(section.flags)) +
                      ", \"flags_id\": " + hexed(section.flags) +
                      ", \"address\": " + hexed(section.address) +
                      ", \"offset\": " + hexed(section.offset) +
                      ", \"size\": " + number(section.size) +
                      ", \"link\": " + number(section.link) +
                      ", \"info\": " + number(section.info) +
                      ", \"alignment\": " + hexed(section.alignment) +
                      ", \"entry_size\": " + number(section.entry_size) + "}";
           }) + ",\n";

    out += "  \"dynamic\": " +
           array_json(report.dynamic_entries, [](const DynamicEntry& entry) {
               std::string text = "{\"tag\": " + quoted(dynamic_tag_name(entry.tag)) +
                                  ", \"tag_id\": " +
                                  hexed(static_cast<std::uint64_t>(entry.tag)) +
                                  ", \"value\": " + hexed(entry.value);
               if (entry.string_resolved) text += ", \"string\": " + quoted(entry.string_value);
               else if (entry.has_string) text += ", \"string\": null";
               text += "}";
               return text;
           }) + ",\n";

    out += "  \"symbols\": " +
           array_json(report.symbols, [&report](const SymbolEntry& symbol) {
               return "{\"table\": " + quoted(section_label(report, symbol.table_section)) +
                      ", \"name\": " + quoted(symbol.name) +
                      ", \"name_hex\": " + quoted(symbol.name_hex) +
                      ", \"name_index\": " + number(symbol.name_index) +
                      ", \"name_resolved\": " + boolean(symbol.name_resolved) +
                      ", \"bind\": " + quoted(symbol_bind_name(symbol_bind(symbol.info))) +
                      ", \"type\": " + quoted(symbol_type_name(symbol_type(symbol.info))) +
                      ", \"visibility\": " +
                      quoted(symbol_visibility_name(symbol_visibility(symbol.other))) +
                      ", \"section_index\": " + quoted(symbol_section_name(symbol.section_index)) +
                      ", \"value\": " + hexed(symbol.value) +
                      ", \"size\": " + number(symbol.size) +
                      ", \"imported\": " + boolean(symbol.imported) + "}";
           }) + ",\n";

    out += "  \"relocations\": " +
           array_json(report.relocations, [&report](const RelocationEntry& relocation) {
               std::string text =
                   "{\"section\": " + quoted(section_label(report, relocation.section_index)) +
                   ", \"offset\": " + hexed(relocation.offset) +
                   ", \"type\": " + quoted(relocation_type_name(relocation.type)) +
                   ", \"type_id\": " + hexed(relocation.type) +
                   ", \"symbol_index\": " + number(relocation.symbol) +
                   ", \"symbol\": " +
                   (relocation.symbol_resolved ? quoted(relocation.symbol_name)
                                               : std::string("null"));
               if (relocation.has_addend)
                   text += ", \"addend\": " +
                           hexed(static_cast<std::uint64_t>(relocation.addend));
               text += "}";
               return text;
           }) + ",\n";

    out += "  \"notes\": " +
           array_json(report.notes, [](const NoteEntry& note) {
               return "{\"source\": " + quoted(note.source) +
                      ", \"owner\": " + quoted(note.owner) +
                      ", \"type\": " + hexed(note.type) +
                      ", \"descriptor_size\": " + number(note.descriptor_size) +
                      ", \"descriptor_hex\": " + quoted(note.descriptor_hex) +
                      ", \"descriptor_ascii\": " + quoted(note.descriptor_ascii) +
                      ", \"descriptor_truncated\": " + boolean(note.descriptor_truncated) +
                      ", \"from_program_header\": " + boolean(note.from_program_header) + "}";
           }) + ",\n";

    out += "  \"dependencies\": " +
           array_json(report.dependencies, [](const Dependency& dependency) {
               return "{\"kind\": " + quoted(dependency.kind) +
                      ", \"value\": " + quoted(dependency.value) + "}";
           }) + ",\n";

    out += "  \"annotations\": " + string_array_json(report.annotations) + ",\n";
    out += "  \"warnings\": " + string_array_json(report.warnings) + "\n";
    out += "}\n";
    return out;
}

} // namespace anyps4
