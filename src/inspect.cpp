#include "anyps4/elf64.hpp"
#include "inspect/passes.hpp"

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <vector>

// Inspection entry points.
//
// The input is decoded once into an ElfReport; nothing is mapped as code, linked,
// relocated or executed. Two entry points share one implementation so a fuzz
// harness, an embedding caller and the CLI cannot drift apart:
//
//   inspect_elf64_bytes()  - bytes already in memory (no file I/O at all)
//   inspect_elf64()        - reads the file read-only, then calls the above

namespace anyps4 {
namespace {

constexpr std::uint64_t kMaxFileSize = 2ULL * 1024ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t kMinFileSize = 64; // a complete ELF64 header

ElfReport inspect_buffer(const std::vector<std::uint8_t>& bytes,
                         const std::filesystem::path& path) {
    namespace detail = anyps4::detail;

    const auto file_size = static_cast<std::uint64_t>(bytes.size());
    if (file_size > kMaxFileSize) throw ElfError("Input exceeds the 2 GiB safety limit");
    if (file_size < kMinFileSize) throw ElfError("File is too small to contain an ELF64 header");

    const detail::Reader reader(bytes);
    ElfReport report;
    report.input_path = path;
    report.file_size = file_size;

    detail::parse_ident_and_header(reader, report);
    detail::parse_program_headers(reader, report);
    detail::parse_section_headers(reader, report);

    detail::SymbolNameTable symbol_names;
    detail::collect_symbols(reader, report, symbol_names);
    detail::collect_dynamic(reader, report);
    detail::collect_dependencies(reader, report);
    detail::collect_relocations(reader, report, symbol_names);
    detail::collect_notes(reader, report);

    detail::classify(report);
    return report;
}

} // namespace

ElfReport inspect_elf64_bytes(const std::vector<std::uint8_t>& bytes,
                              const std::filesystem::path& display_path) {
    return inspect_buffer(bytes, display_path);
}

ElfReport inspect_elf64(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) throw ElfError("Unable to open input file");
    const auto end = file.tellg();
    if (end < 0) throw ElfError("Unable to determine input file size");
    const auto file_size = static_cast<std::uint64_t>(end);
    if (file_size > kMaxFileSize) throw ElfError("Input exceeds the 2 GiB safety limit");
    if (file_size < kMinFileSize) throw ElfError("File is too small to contain an ELF64 header");

    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(file_size));
    file.seekg(0, std::ios::beg);
    if (!file.read(reinterpret_cast<char*>(bytes.data()),
                   static_cast<std::streamsize>(bytes.size())))
        throw ElfError("Failed to read complete input file");

    return inspect_buffer(bytes, path);
}

} // namespace anyps4
