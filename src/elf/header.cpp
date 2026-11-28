#include "inspect/passes.hpp"

#include <string>

// Standard ELF64 identification and header decoding (System V gABI, chapter 4).

namespace anyps4::detail {
namespace {

constexpr std::uint64_t kElf64HeaderSize = 64;
constexpr std::uint8_t kElfClassOffset = 4;
constexpr std::uint8_t kElfDataOffset = 5;
constexpr std::uint8_t kElfVersionOffset = 6;
constexpr std::uint8_t kElfOsAbiOffset = 7;
constexpr std::uint8_t kElfAbiVersionOffset = 8;
constexpr std::uint8_t kElfClass64 = 2;
constexpr std::uint8_t kElfData2Lsb = 1;
constexpr std::uint16_t kEmX86_64 = 62;
constexpr std::uint16_t kPnXnum = 0xffff; // PN_XNUM / SHN_XINDEX sentinel

} // namespace

void parse_ident_and_header(const Reader& reader, ElfReport& report) {
    if (reader.size() < kElf64HeaderSize)
        throw ElfError("File is too small to contain an ELF64 header");

    const auto magic = reader.raw(0, 4);
    if (magic.size() != 4 || magic[0] != '\x7f' || magic[1] != 'E' || magic[2] != 'L' ||
        magic[3] != 'F')
        throw ElfError("Not an ELF file (missing ELF magic)");

    auto& header = report.header;
    header.elf_class = reader.le<std::uint8_t>(kElfClassOffset);
    header.data_encoding = reader.le<std::uint8_t>(kElfDataOffset);
    header.ident_version = reader.le<std::uint8_t>(kElfVersionOffset);
    header.os_abi = reader.le<std::uint8_t>(kElfOsAbiOffset);
    header.abi_version = reader.le<std::uint8_t>(kElfAbiVersionOffset);

    if (header.elf_class != kElfClass64) throw ElfError("Only ELF64 is supported in v0.1");
    if (header.data_encoding != kElfData2Lsb)
        throw ElfError("Only little-endian ELF is supported");
    if (header.ident_version != 1) throw ElfError("Unsupported ELF identification version");

    header.type = reader.le<std::uint16_t>(16);
    header.machine = reader.le<std::uint16_t>(18);
    header.version = reader.le<std::uint32_t>(20);
    header.entry = reader.le<std::uint64_t>(24);
    header.program_header_offset = reader.le<std::uint64_t>(32);
    header.section_header_offset = reader.le<std::uint64_t>(40);
    header.flags = reader.le<std::uint32_t>(48);
    header.header_size = reader.le<std::uint16_t>(52);
    header.program_header_entry_size = reader.le<std::uint16_t>(54);
    header.program_header_count = reader.le<std::uint16_t>(56);
    header.section_header_entry_size = reader.le<std::uint16_t>(58);
    header.section_header_count = reader.le<std::uint16_t>(60);
    header.section_name_index = reader.le<std::uint16_t>(62);

    if (header.header_size < kElf64HeaderSize)
        throw ElfError("ELF header size is smaller than ELF64 header");

    // Extended numbering stores the real counts in the first section header.
    // Guessing there would mean interpreting a structure we have not validated.
    if (header.program_header_count == kPnXnum || header.section_header_count == kPnXnum ||
        header.section_name_index == kPnXnum)
        throw ElfError("Extended ELF numbering is not supported in v0.1");

    if (header.version != 1)
        report.warnings.emplace_back("ELF header version is not EV_CURRENT");
    if (header.header_size > kElf64HeaderSize)
        report.warnings.emplace_back("ELF header size is " + std::to_string(header.header_size) +
                                     " bytes; only the 64-byte ELF64 header is inspected");
    if (!os_abi_known(header.os_abi))
        report.warnings.emplace_back("Unrecognized ELF OS ABI value " +
                                     std::to_string(header.os_abi));
    if (header.machine != kEmX86_64)
        report.warnings.emplace_back("Machine is not x86-64 (EM_X86_64)");
    if (header.flags != 0)
        report.warnings.emplace_back("e_flags is " + hex_value(header.flags) +
                                     "; no e_flags bits are defined for x86-64 ELF");
}

} // namespace anyps4::detail
