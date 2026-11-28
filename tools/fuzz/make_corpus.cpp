// Writes a deterministic seed corpus for the AnyPS4 fuzz harness.
//
//   anyps4-corpus <output-directory>
//
// Every image is built byte-by-byte from the public ELF64 layout (System V
// gABI). One structurally complete image anchors the fuzzer; the other seeds are
// single-field mutations of it, one per metadata class, so the mutator starts
// from inputs that already reach each decoder.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;

// The image is assembled partly in `Bytes` and partly in `std::string` buffers
// (string tables, symbol and relocation blobs), so every writer is generic over
// the byte container. Both provide data() and a mutable operator[].
template <typename Container>
void put16(Container& bytes, std::size_t offset, std::uint16_t value) {
    for (std::size_t index = 0; index < 2; ++index)
        bytes[offset + index] = static_cast<std::uint8_t>((value >> (index * 8U)) & 0xffU);
}

template <typename Container>
void put32(Container& bytes, std::size_t offset, std::uint32_t value) {
    for (std::size_t index = 0; index < 4; ++index)
        bytes[offset + index] = static_cast<std::uint8_t>((value >> (index * 8U)) & 0xffU);
}

template <typename Container>
void put64(Container& bytes, std::size_t offset, std::uint64_t value) {
    for (std::size_t index = 0; index < 8; ++index)
        bytes[offset + index] = static_cast<std::uint8_t>((value >> (index * 8U)) & 0xffU);
}

struct Image {
    Bytes bytes;
    std::size_t shoff{};
    std::size_t dynsym_offset{};
    std::size_t rela_offset{};
    std::size_t dynamic_offset{};
    std::size_t note_offset{};
};

Image build_image() {
    constexpr std::size_t kProgramHeaders = 3;
    constexpr std::uint64_t kBase = 0x400000;

    Image image;
    image.bytes.assign(64 + kProgramHeaders * 56, 0);

    const auto append = [&image](const std::string& data, std::size_t alignment) -> std::size_t {
        while (image.bytes.size() % alignment != 0) image.bytes.push_back(0);
        const auto offset = image.bytes.size();
        image.bytes.insert(image.bytes.end(), data.begin(), data.end());
        return offset;
    };

    std::string dynstr(1, '\0');
    const auto add_name = [&dynstr](const std::string& name) {
        const auto offset = static_cast<std::uint32_t>(dynstr.size());
        dynstr += name;
        dynstr.push_back('\0');
        return offset;
    };
    const auto import_name = add_name("anyps4_import");
    const auto export_name = add_name("anyps4_export");
    const auto library = add_name("libanyps4.prx");
    const auto soname = add_name("anyps4.prx");

    std::string text(16, '\0');
    text[0] = static_cast<char>(0xc3);
    const auto text_offset = append(text, 16);

    std::string symbols(3 * 24, '\0');
    put32(symbols, 24, import_name);
    symbols[28] = 0x12;          // GLOBAL | FUNC
    put16(symbols, 30, 0);       // SHN_UNDEF -> imported
    put32(symbols, 48, export_name);
    symbols[52] = 0x11;          // GLOBAL | OBJECT
    symbols[53] = 0x03;          // PROTECTED
    put16(symbols, 54, 1);       // .text
    put64(symbols, 56, kBase);
    put64(symbols, 64, 8);
    image.dynsym_offset = append(symbols, 8);

    std::string rela(2 * 24, '\0');
    put64(rela, 0, 0x400010);
    put64(rela, 8, (static_cast<std::uint64_t>(1) << 32U) | 6U); // GLOB_DAT -> symbol 1
    put64(rela, 24, 0x400018);
    put64(rela, 32, 8U);                                         // RELATIVE
    put64(rela, 40, kBase);
    image.rela_offset = append(rela, 8);

    const auto dynstr_offset = append(dynstr, 1);

    std::string dynamic;
    const auto add_dynamic = [&dynamic](std::int64_t tag, std::uint64_t value) {
        const auto offset = dynamic.size();
        dynamic.resize(offset + 16, '\0');
        put64(dynamic, offset, static_cast<std::uint64_t>(tag));
        put64(dynamic, offset + 8, value);
    };
    add_dynamic(1, library);                       // DT_NEEDED
    add_dynamic(14, soname);                       // DT_SONAME
    add_dynamic(5, kBase + dynstr_offset);         // DT_STRTAB
    add_dynamic(10, dynstr.size());                // DT_STRSZ
    add_dynamic(6, kBase + image.dynsym_offset);   // DT_SYMTAB
    add_dynamic(11, 24);                           // DT_SYMENT
    add_dynamic(7, kBase + image.rela_offset);     // DT_RELA
    add_dynamic(8, rela.size());                   // DT_RELASZ
    add_dynamic(9, 24);                            // DT_RELAENT
    add_dynamic(0, 0);                             // DT_NULL
    const auto dynamic_size = dynamic.size();
    image.dynamic_offset = append(dynamic, 8);

    std::string note(32, '\0');
    put32(note, 0, 7); // namesz including the NUL
    put32(note, 4, 4); // descsz
    put32(note, 8, 1); // type
    std::memcpy(note.data() + 12, "AnyPS4", 6);
    put32(note, 24, 1);
    const auto note_size = note.size();
    image.note_offset = append(note, 8);

    std::string names(1, '\0');
    const auto add_section_name = [&names](const std::string& name) {
        const auto offset = static_cast<std::uint32_t>(names.size());
        names += name;
        names.push_back('\0');
        return offset;
    };
    const auto n_text = add_section_name(".text");
    const auto n_dynstr = add_section_name(".dynstr");
    const auto n_dynsym = add_section_name(".dynsym");
    const auto n_rela = add_section_name(".rela.dyn");
    const auto n_dynamic = add_section_name(".dynamic");
    const auto n_note = add_section_name(".note.anyps4");
    const auto n_shstr = add_section_name(".shstrtab");
    const auto names_offset = append(names, 1);

    while (image.bytes.size() % 8 != 0) image.bytes.push_back(0);
    image.shoff = image.bytes.size();
    image.bytes.resize(image.shoff + 8 * 64, 0);

    const auto section = [&image](std::size_t index, std::uint32_t name, std::uint32_t type,
                                  std::uint64_t flags, std::uint64_t address, std::uint64_t offset,
                                  std::uint64_t size, std::uint32_t link, std::uint32_t info,
                                  std::uint64_t alignment, std::uint64_t entry_size) {
        const auto at = image.shoff + index * 64;
        put32(image.bytes, at, name);
        put32(image.bytes, at + 4, type);
        put64(image.bytes, at + 8, flags);
        put64(image.bytes, at + 16, address);
        put64(image.bytes, at + 24, offset);
        put64(image.bytes, at + 32, size);
        put32(image.bytes, at + 40, link);
        put32(image.bytes, at + 44, info);
        put64(image.bytes, at + 48, alignment);
        put64(image.bytes, at + 56, entry_size);
    };

    section(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    section(1, n_text, 1, 0x6, kBase + text_offset, text_offset, text.size(), 0, 0, 16, 0);
    section(2, n_dynstr, 3, 0x2, kBase + dynstr_offset, dynstr_offset, dynstr.size(), 0, 0, 1, 0);
    section(3, n_dynsym, 11, 0x2, kBase + image.dynsym_offset, image.dynsym_offset,
            symbols.size(), 2, 1, 8, 24);
    section(4, n_rela, 4, 0x2, kBase + image.rela_offset, image.rela_offset, rela.size(), 3, 1, 8,
            24);
    section(5, n_dynamic, 6, 0x3, kBase + image.dynamic_offset, image.dynamic_offset, dynamic_size,
            2, 0, 8, 16);
    section(6, n_note, 7, 0x2, kBase + image.note_offset, image.note_offset, note_size, 0, 0, 8, 0);
    section(7, n_shstr, 3, 0, 0, names_offset, names.size(), 0, 0, 1, 0);

    auto& bytes = image.bytes;
    bytes[0] = 0x7f;
    bytes[1] = 'E';
    bytes[2] = 'L';
    bytes[3] = 'F';
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // ELFDATA2LSB
    bytes[6] = 1; // EV_CURRENT
    put16(bytes, 16, 3);  // ET_DYN
    put16(bytes, 18, 62); // EM_X86_64
    put32(bytes, 20, 1);
    put64(bytes, 24, kBase + text_offset);
    put64(bytes, 32, 64);
    put64(bytes, 40, image.shoff);
    put32(bytes, 48, 0);
    put16(bytes, 52, 64);
    put16(bytes, 54, 56);
    put16(bytes, 56, static_cast<std::uint16_t>(kProgramHeaders));
    put16(bytes, 58, 64);
    put16(bytes, 60, 8);
    put16(bytes, 62, 7);

    const auto segment = [&bytes](std::size_t index, std::uint32_t type, std::uint32_t flags,
                                  std::uint64_t offset, std::uint64_t size,
                                  std::uint64_t alignment) {
        const auto at = 64 + index * 56;
        put32(bytes, at, type);
        put32(bytes, at + 4, flags);
        put64(bytes, at + 8, offset);
        put64(bytes, at + 16, kBase + offset);
        put64(bytes, at + 24, kBase + offset);
        put64(bytes, at + 32, size);
        put64(bytes, at + 40, size);
        put64(bytes, at + 48, alignment);
    };
    segment(0, 1, 5, 0, bytes.size(), 0x1000); // PT_LOAD
    segment(1, 2, 6, image.dynamic_offset, dynamic_size, 8);
    segment(2, 4, 4, image.note_offset, note_size, 8);

    return image;
}

void write_seed(const std::filesystem::path& directory, const std::string& name,
                const Bytes& bytes) {
    std::ofstream file(directory / name, std::ios::binary);
    file.write(reinterpret_cast<const char*>(bytes.data()),
               static_cast<std::streamsize>(bytes.size()));
    if (!file) std::cerr << "failed to write " << name << "\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: anyps4-corpus <output-directory>\n";
        return 2;
    }
    const std::filesystem::path directory = argv[1];
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    if (error) {
        std::cerr << "cannot create " << directory.string() << ": " << error.message() << "\n";
        return 1;
    }

    const auto image = build_image();
    const auto shdr = [&image](std::size_t index) { return image.shoff + index * 64; };

    std::size_t written = 0;
    const auto emit = [&](const std::string& name, const Bytes& bytes) {
        write_seed(directory, name, bytes);
        ++written;
    };

    emit("valid", image.bytes);

    auto mutation = image.bytes;
    mutation[0] = 0x00;
    emit("bad_magic", mutation);

    mutation = image.bytes;
    mutation[4] = 1;
    emit("elf32_class", mutation);

    mutation = image.bytes;
    mutation[5] = 2;
    emit("big_endian", mutation);

    mutation = image.bytes;
    mutation[6] = 9;
    emit("bad_ident_version", mutation);

    mutation = image.bytes;
    put64(mutation, 40, 0x7ffffffffffffff0ULL);
    emit("huge_section_offset", mutation);

    mutation = image.bytes;
    put64(mutation, 32, 0x7ffffffffffffff0ULL);
    emit("huge_program_offset", mutation);

    mutation = image.bytes;
    put16(mutation, 60, 0xffff);
    emit("extended_shnum", mutation);

    mutation = image.bytes;
    put16(mutation, 58, 0xffff);
    emit("huge_shentsize", mutation);

    mutation = image.bytes;
    put16(mutation, 54, 0xffff);
    put16(mutation, 56, 200);
    emit("huge_phentsize", mutation);

    mutation = image.bytes;
    put64(mutation, shdr(2) + 32, 0xfffffffffffffff0ULL);
    emit("huge_section_size", mutation);

    mutation = image.bytes;
    put16(mutation, 62, 900);
    emit("bad_shstrndx", mutation);

    mutation = image.bytes;
    put32(mutation, shdr(3) + 40, 5000);
    emit("bad_symbol_link", mutation);

    mutation = image.bytes;
    put32(mutation, image.dynsym_offset + 24, 0x00ffffffU);
    emit("bad_symbol_name", mutation);

    mutation = image.bytes;
    put64(mutation, shdr(3) + 56, 0);
    emit("zero_symbol_entsize", mutation);

    mutation = image.bytes;
    put64(mutation, shdr(4) + 32, 47);
    emit("rela_trailing_bytes", mutation);

    mutation = image.bytes;
    put64(mutation, shdr(4) + 56, 12);
    emit("rela_small_entry", mutation);

    mutation = image.bytes;
    put32(mutation, shdr(4) + 4, 0x60000000U);
    emit("sce_rela_section", mutation);

    mutation = image.bytes;
    put64(mutation, image.dynamic_offset + 8, 0x7ffffff0ULL);
    emit("bad_dt_needed", mutation);

    mutation = image.bytes;
    put64(mutation, shdr(5) + 56, 8);
    emit("small_dynamic_entries", mutation);

    mutation = image.bytes;
    put32(mutation, image.note_offset, 0xffff);
    emit("huge_note_name", mutation);

    mutation = image.bytes;
    put32(mutation, image.note_offset + 4, 0xffff);
    emit("huge_note_descriptor", mutation);

    mutation = image.bytes;
    put16(mutation, 16, 0xfe10);
    mutation[7] = 9;
    emit("sce_executable", mutation);

    mutation = image.bytes;
    put16(mutation, 60, 0);
    put16(mutation, 62, 0);
    put64(mutation, 40, 0);
    emit("no_section_table", mutation);

    std::cout << written << " seeds written to " << directory.string() << "\n";
    return 0;
}
