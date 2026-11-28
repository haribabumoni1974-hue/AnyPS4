#include "anyps4/report.hpp"
#include "anyps4/version.hpp"
#include "elf/reader.hpp"
#include "inspect/passes.hpp"
#include "report/support.hpp"

#include <cstddef>
#include <sstream>
#include <string>

namespace anyps4 {

std::string to_text(const ElfReport& report) {
    const auto& header = report.header;
    std::ostringstream out;

    out << "ANYPS4 ELF64 INSPECTOR v" << kVersion << "\n"
        << "File: " << detail::path_text(report.input_path) << "\n"
        << "Size: " << report.file_size << " bytes\n";

    if (report.variant == "standard") {
        out << "Format: ELF64 (standard)\n";
    } else {
        out << "Format: ELF64 - " << report.variant_detail << " ["
            << (report.experimental_interpretation ? "experimental identification" : "identified")
            << "]\n";
    }
    out << "Architecture: " << machine_name(header.machine) << " (" << header.machine
        << "), 64-bit, little-endian\n"
        << "OS ABI: " << os_abi_name(header.os_abi) << " (" << static_cast<int>(header.os_abi)
        << "), ABI version " << static_cast<int>(header.abi_version) << "\n\n";

    out << "ELF HEADER\n"
        << "Type: " << elf_type_name(header.type) << " (" << detail::hex_value(header.type) << ")\n"
        << "Machine: " << machine_name(header.machine) << " (" << header.machine << ")\n"
        << "Entry: " << detail::hex_value(header.entry) << "\n"
        << "Flags: " << detail::hex_value(header.flags) << "\n"
        << "Program headers: " << header.program_header_count << "\n"
        << "Section headers: " << header.section_header_count << "\n"
        << "Program-header offset: " << detail::hex_value(header.program_header_offset)
        << ", entry size: " << header.program_header_entry_size << "\n"
        << "Section-header offset: " << detail::hex_value(header.section_header_offset)
        << ", entry size: " << header.section_header_entry_size << "\n"
        << "Section-name string-table index: " << header.section_name_index << "\n";
    if (report.has_interpreter)
        out << "Interpreter: " << detail::visible_text(report.interpreter) << "\n";

    out << "\nPROGRAM HEADERS (" << report.program_headers.size() << ")\n";
    if (report.program_headers.empty()) out << "(none)\n";
    for (std::size_t index = 0; index < report.program_headers.size(); ++index) {
        const auto& segment = report.program_headers[index];
        out << "[" << index << "] " << program_type_name(segment.type) << " "
            << detail::hex_value(segment.type) << " flags=" << program_flags_text(segment.flags)
            << " (" << detail::hex_value(segment.flags) << ") offset="
            << detail::hex_value(segment.offset) << " vaddr="
            << detail::hex_value(segment.virtual_address) << " paddr="
            << detail::hex_value(segment.physical_address) << " filesz=" << segment.file_size
            << " memsz=" << segment.memory_size << " align="
            << detail::hex_value(segment.alignment) << "\n";
    }

    out << "\nSECTIONS (" << report.section_headers.size() << ")\n";
    if (report.section_headers.empty()) out << "(none)\n";
    for (std::size_t index = 0; index < report.section_headers.size(); ++index) {
        const auto& section = report.section_headers[index];
        out << "[" << index << "] "
            << (section.name.empty() ? "<unnamed>" : detail::visible_text(section.name))
            << " type=" << section_type_name(section.type) << " ("
            << detail::hex_value(section.type) << ") flags=" << section_flags_text(section.flags)
            << " (" << detail::hex_value(section.flags) << ") addr="
            << detail::hex_value(section.address) << " offset=" << detail::hex_value(section.offset)
            << " size=" << section.size << " link=" << section.link << " info=" << section.info
            << " align=" << detail::hex_value(section.alignment)
            << " entsize=" << section.entry_size << "\n";
    }

    out << "\nDYNAMIC TABLE (" << report.dynamic_entries.size() << ")\n";
    if (report.dynamic_entries.empty()) out << "(none)\n";
    for (std::size_t index = 0; index < report.dynamic_entries.size(); ++index) {
        const auto& entry = report.dynamic_entries[index];
        out << "[" << index << "] " << dynamic_tag_name(entry.tag) << " ("
            << detail::hex_value(static_cast<std::uint64_t>(entry.tag)) << ") value="
            << detail::hex_value(entry.value);
        if (entry.string_resolved) out << " string=" << detail::visible_text(entry.string_value);
        else if (entry.has_string) out << " string=<unresolved>";
        out << "\n";
    }

    out << "\nSYMBOLS (" << report.symbols.size() << ")\n";
    if (report.symbols.empty()) out << "(none)\n";
    for (std::size_t index = 0; index < report.symbols.size(); ++index) {
        const auto& symbol = report.symbols[index];
        out << "[" << index << "] ";
        if (symbol.imported && !symbol.name.empty()) out << "IMPORT ";
        else if (!symbol.imported && !symbol.name.empty()) out << "EXPORT ";
        out << (symbol.name.empty()
                    ? (symbol.name_resolved ? "<unnamed>"
                                            : "<unresolved st_name " +
                                                  detail::hex_value(symbol.name_index) + ">")
                    : detail::visible_text(symbol.name))
            << " table=" << section_label(report, symbol.table_section)
            << " bind=" << symbol_bind_name(symbol_bind(symbol.info))
            << " type=" << symbol_type_name(symbol_type(symbol.info))
            << " vis=" << symbol_visibility_name(symbol_visibility(symbol.other))
            << " shndx=" << symbol_section_name(symbol.section_index)
            << " value=" << detail::hex_value(symbol.value) << " size=" << symbol.size
            << " name_hex=" << (symbol.name_hex.empty() ? "-" : symbol.name_hex) << "\n";
    }

    out << "\nRELOCATIONS (" << report.relocations.size() << ")\n";
    if (report.relocations.empty()) out << "(none)\n";
    for (std::size_t index = 0; index < report.relocations.size(); ++index) {
        const auto& relocation = report.relocations[index];
        out << "[" << index << "] " << section_label(report, relocation.section_index)
            << " offset=" << detail::hex_value(relocation.offset)
            << " type=" << relocation_type_name(relocation.type) << " ("
            << detail::hex_value(relocation.type) << ") symbol="
            << (relocation.symbol_resolved
                    ? (relocation.symbol_name.empty() ? "-"
                                                      : detail::visible_text(relocation.symbol_name))
                    : "<unresolved>")
            << " symbol_index=" << relocation.symbol;
        if (relocation.has_addend)
            out << " addend=" << detail::hex_value(static_cast<std::uint64_t>(relocation.addend));
        out << "\n";
    }

    out << "\nNOTES (" << report.notes.size() << ")\n";
    if (report.notes.empty()) out << "(none)\n";
    for (std::size_t index = 0; index < report.notes.size(); ++index) {
        const auto& note = report.notes[index];
        out << "[" << index << "] " << note.source
            << " owner=" << (note.owner.empty() ? "-" : detail::visible_text(note.owner))
            << " type=" << detail::hex_value(note.type) << " descsz=" << note.descriptor_size
            << " desc=" << (note.descriptor_hex.empty() ? "-" : note.descriptor_hex);
        if (!note.descriptor_ascii.empty()) out << " ascii=" << note.descriptor_ascii;
        if (note.descriptor_truncated) out << " (descriptor preview truncated)";
        out << "\n";
    }

    out << "\nDEPENDENCIES (" << report.dependencies.size() << ")\n";
    if (report.dependencies.empty()) out << "(none)\n";
    for (const auto& dependency : report.dependencies)
        out << dependency.kind << " " << detail::visible_text(dependency.value) << "\n";

    if (!report.annotations.empty()) {
        out << "\nPS4 / SCE METADATA\n";
        for (const auto& annotation : report.annotations)
            out << "- " << detail::visible_text(annotation) << "\n";
    }

    out << "\nWARNINGS (" << report.warnings.size() << ")\n";
    if (report.warnings.empty()) out << "(none)\n";
    for (const auto& warning : report.warnings)
        out << "- " << detail::visible_text(warning) << "\n";

    return out.str();
}

} // namespace anyps4
