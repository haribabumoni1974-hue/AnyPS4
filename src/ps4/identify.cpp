#include "inspect/passes.hpp"

#include <algorithm>
#include <cstddef>
#include <string>

// PS4 metadata identification.
//
// This pass only *classifies* what the standard decoders found. It renames
// documented SCE constants, records which SCE structures are present, and warns
// about anything that would require decoding a structure this release does not
// understand. Nothing here is treated as an authoritative Sony description:
// `experimental_interpretation` is set whenever an SCE name is used.

namespace anyps4::detail {
namespace {

constexpr std::uint16_t kEmX86_64 = 62;
constexpr std::uint8_t kElfOsAbiFreeBsd = 9;

} // namespace

void classify(ElfReport& report) {
    const auto type = report.header.type;

    if (elf_type_is_sce(type)) {
        report.variant = "sce";
        report.variant_detail = elf_type_name(type);
        report.experimental_interpretation = true;
    } else if (type >= 0xfe00 && type <= 0xfeff) {
        report.variant = "os-specific";
        report.variant_detail = "OS-specific e_type " + hex_value(type);
    } else if (type >= 0xff00) {
        report.variant = "processor-specific";
        report.variant_detail = "processor-specific e_type " + hex_value(type);
    } else {
        report.variant = "standard";
    }

    std::vector<std::string> sce_program_headers;
    for (const auto& segment : report.program_headers) {
        if (!program_type_is_sce(segment.type)) continue;
        const auto name = program_type_name(segment.type);
        if (std::find(sce_program_headers.begin(), sce_program_headers.end(), name) ==
            sce_program_headers.end())
            sce_program_headers.push_back(name);
    }

    std::vector<std::string> sce_sections;
    for (const auto& section : report.section_headers) {
        if (!section_type_is_sce(section.type)) continue;
        const auto name = section_type_name(section.type);
        if (std::find(sce_sections.begin(), sce_sections.end(), name) == sce_sections.end())
            sce_sections.push_back(name);
    }

    std::size_t sce_dynamic_tags = 0;
    for (const auto& entry : report.dynamic_entries)
        if (dynamic_tag_is_sce(entry.tag)) ++sce_dynamic_tags;

    if (!sce_program_headers.empty() || !sce_sections.empty() || sce_dynamic_tags > 0)
        report.experimental_interpretation = true;

    if (report.variant == "sce") {
        report.annotations.push_back(
            "e_type " + hex_value(type) + " is identified as " + report.variant_detail +
            " from public PS4 ELF documentation; this is an experimental identification, not a "
            "Sony-confirmed description of the module.");
        report.annotations.push_back(
            "PS4 executable modules are reported as x86-64 ELF64 files; no SELF container is "
            "unwrapped and no Sony data is decoded.");
    }

    if (!sce_program_headers.empty()) {
        std::string list;
        for (std::size_t index = 0; index < sce_program_headers.size(); ++index) {
            if (index != 0) list += ", ";
            list += sce_program_headers[index];
        }
        report.annotations.push_back("SCE program headers present: " + list);
    }
    if (!sce_sections.empty()) {
        std::string list;
        for (std::size_t index = 0; index < sce_sections.size(); ++index) {
            if (index != 0) list += ", ";
            list += sce_sections[index];
        }
        report.annotations.push_back("SCE section types present: " + list);
    }
    if (sce_dynamic_tags > 0) {
        report.annotations.push_back(
            std::to_string(sce_dynamic_tags) +
            " dynamic tag(s) use the documented SCE tag range (0x61000000-0x6100003f)");
        report.warnings.emplace_back(
            std::to_string(sce_dynamic_tags) +
            " SCE dynamic tag(s) are named from public documentation, but their encoded operands "
            "are not decoded in v0.1; the raw tag and value are reported unchanged");
    }

    if (report.variant == "sce" && report.header.os_abi != kElfOsAbiFreeBsd)
        report.annotations.push_back(
            "The OS ABI byte is " + os_abi_name(report.header.os_abi) + " (" +
            std::to_string(report.header.os_abi) +
            "); public PS4 documentation describes SCE executables as ELFOSABI_FREEBSD (9).");
    if (report.variant == "sce" && report.header.machine != kEmX86_64)
        report.warnings.emplace_back(
            "An SCE-type ELF is present but e_machine is not EM_X86_64; the file is classified "
            "only, not interpreted as a PS4 module");
}

} // namespace anyps4::detail
