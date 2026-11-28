// Offscreen GUI test: drives the real MainWindow (no synthetic input, no
// desktop interaction) and checks the widgets it presents.
//
// Run through CTest, which sets QT_QPA_PLATFORM=offscreen. Set the environment
// variable ANYPS4_EXTRA_FILE to additionally inspect an arbitrary file, which
// is how the large-file resilience check is performed.

#include "main_window.hpp"

#include <QApplication>
#include <QDir>
#include <QFile>
#include <QLabel>
#include <QTabWidget>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QTextEdit>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check(bool condition, const std::string& what) {
    std::cout << (condition ? "  OK   " : "  FAIL ") << what << "\n";
    if (!condition) ++g_failures;
}

void put16(std::vector<unsigned char>& b, std::size_t o, std::uint16_t v) {
    b[o] = static_cast<unsigned char>(v & 0xffu);
    b[o + 1] = static_cast<unsigned char>((v >> 8) & 0xffu);
}
void put32(std::vector<unsigned char>& b, std::size_t o, std::uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b[o + static_cast<std::size_t>(i)] = static_cast<unsigned char>((v >> (i * 8)) & 0xffu);
}
void put64(std::vector<unsigned char>& b, std::size_t o, std::uint64_t v) {
    for (int i = 0; i < 8; ++i)
        b[o + static_cast<std::size_t>(i)] = static_cast<unsigned char>((v >> (i * 8)) & 0xffu);
}

// Minimal valid ELF64 built from the public ELF layout: one PT_LOAD program
// header, .dynstr/.dynsym/.shstrtab and one imported symbol. Contains no
// third-party or commercial data.
std::vector<unsigned char> make_valid_elf() {
    constexpr std::size_t kOffShdr = 216;
    constexpr std::size_t kTotal = kOffShdr + 4 * 64;
    std::vector<unsigned char> b(kTotal, 0);

    b[0] = 0x7f; b[1] = 'E'; b[2] = 'L'; b[3] = 'F';
    b[4] = 2;  // ELFCLASS64
    b[5] = 1;  // little-endian
    b[6] = 1;  // EV_CURRENT
    put16(b, 16, 3);        // ET_DYN
    put16(b, 18, 62);       // EM_X86_64
    put32(b, 20, 1);
    put64(b, 24, 0x8000);   // entry
    put64(b, 32, 64);       // program header offset
    put64(b, 40, kOffShdr); // section header offset
    put32(b, 48, 0);
    put16(b, 52, 64);       // e_ehsize
    put16(b, 54, 56);       // e_phentsize
    put16(b, 56, 1);        // e_phnum
    put16(b, 58, 64);       // e_shentsize
    put16(b, 60, 4);        // e_shnum
    put16(b, 62, 3);        // e_shstrndx

    put32(b, 64, 1);        // p_type = PT_LOAD
    put32(b, 68, 5);        // p_flags
    put64(b, 72, 0);        // p_offset
    put64(b, 80, 0x400000); // p_vaddr
    put64(b, 88, 0x400000); // p_paddr
    put64(b, 96, kTotal);   // p_filesz
    put64(b, 104, kTotal);  // p_memsz
    put64(b, 112, 0x1000);  // p_align

    const char dynstr[] = "\0anyps4_import\0";
    std::memcpy(&b[120], dynstr, sizeof(dynstr));
    put32(b, 136 + 24, 1);        // st_name -> offset 1 = "anyps4_import"
    b[136 + 24 + 4] = 0x12;       // st_info: GLOBAL FUNC
    put16(b, 136 + 24 + 6, 0);    // st_shndx = SHN_UNDEF -> imported

    const char shstr[] = "\0.dynstr\0.dynsym\0.shstrtab\0";
    std::memcpy(&b[184], shstr, sizeof(shstr));

    auto section = [&b](std::size_t index, std::uint32_t name, std::uint32_t type,
                        std::uint64_t offset, std::uint64_t size, std::uint32_t link,
                        std::uint64_t align, std::uint64_t entry_size) {
        const std::size_t o = kOffShdr + index * 64;
        put32(b, o, name);
        put32(b, o + 4, type);
        put64(b, o + 8, 0);        // flags
        put64(b, o + 16, 0);       // address
        put64(b, o + 24, offset);
        put64(b, o + 32, size);
        put32(b, o + 40, link);
        put32(b, o + 44, 1);       // info
        put64(b, o + 48, align);
        put64(b, o + 56, entry_size);
    };
    section(0, 0, 0, 0, 0, 0, 0, 0);
    section(1, 1, 3, 120, 15, 0, 1, 0);   // .dynstr
    section(2, 9, 11, 136, 48, 1, 8, 24); // .dynsym -> links .dynstr
    section(3, 17, 3, 184, 28, 0, 1, 0);  // .shstrtab
    return b;
}

void write_file(const std::filesystem::path& path, const std::vector<unsigned char>& bytes) {
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
}

void write_text(const std::filesystem::path& path, const char* text) {
    std::ofstream out(path, std::ios::binary);
    out << text;
}

std::filesystem::path native_path(const QString& p) {
    return std::filesystem::path(p.toStdWString());
}

QString cell(QTableWidget* table, int row, int column) {
    if (table == nullptr) return {};
    const auto* item = table->item(row, column);
    return item ? item->text() : QString();
}

} // namespace

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName("AnyPS4");
    QApplication::setApplicationVersion("0.1.0");

    MainWindow window;
    window.show();

    std::cout << "== window ==\n";
    check(!window.windowTitle().isEmpty() && window.windowTitle().contains("AnyPS4"),
          "window title identifies the application");
    check(window.isVisible(), "window is shown");
    auto* output = window.findChild<QTextEdit*>("reportOutput");
    auto* status = window.findChild<QLabel*>("statusLabel");
    check(output != nullptr, "report view present");
    check(status != nullptr, "status label present");
    check(output && output->isReadOnly(), "report view is read-only");
    if (!output || !status) {
        std::cout << "GUI TEST FAILED: core widgets missing\n";
        return 1;
    }

    QTemporaryDir temp;
    check(temp.isValid(), "temporary directory available");
    if (!temp.isValid()) {
        std::cout << "GUI TEST FAILED: no temporary directory\n";
        return 1;
    }

    const auto elf_bytes = make_valid_elf();
    const auto elf_path = temp.filePath("fixture.elf");
    write_file(native_path(elf_path), elf_bytes);

    std::cout << "== valid ELF64 inspection ==\n";
    window.inspect_path(elf_path);
    const QString report = output->toPlainText();
    check(!report.isEmpty(), "report view populated");
    check(report.contains("ELF HEADER"), "ELF header block shown");
    check(report.contains("Type: DYN"), "header type shown");
    check(report.contains("Machine: AMD x86-64"), "machine shown");
    check(report.contains("Entry: 0x8000"), "entry point shown");
    check(report.contains("Program headers: 1"), "program header count shown");
    check(report.contains("Section headers: 4"), "section header count shown");
    check(report.contains("LOAD"), "program header row shown");
    check(report.contains(".dynsym"), "section name shown");
    check(report.contains("IMPORT anyps4_import"), "symbol table shown");
    check(report.contains("name_hex=616e797073345f696d706f7274"),
          "raw symbol name bytes shown in the text report");
    check(status->text().contains("Inspection complete"), "status reports success");
    check(status->text().contains("No code was executed"), "status states nothing ran");

    std::cout << "== tabbed metadata views ==\n";
    auto* tabs = window.findChild<QTabWidget*>("inspectorTabs");
    auto* overview = window.findChild<QTextEdit*>("overviewOutput");
    auto* program_table = window.findChild<QTableWidget*>("programTable");
    auto* section_table = window.findChild<QTableWidget*>("sectionTable");
    auto* dynamic_table = window.findChild<QTableWidget*>("dynamicTable");
    auto* symbol_table = window.findChild<QTableWidget*>("symbolTable");
    auto* relocation_table = window.findChild<QTableWidget*>("relocationTable");
    auto* note_table = window.findChild<QTableWidget*>("noteTable");
    auto* dependency_table = window.findChild<QTableWidget*>("dependencyTable");
    auto* warning_table = window.findChild<QTableWidget*>("warningTable");
    check(tabs != nullptr, "tab widget present");
    check(tabs && tabs->count() == 10, "ten metadata tabs present");
    check(overview != nullptr && overview->isReadOnly(), "overview view present and read-only");
    check(overview && overview->toPlainText().contains("Format: ELF64"),
          "overview shows the format");
    check(program_table && program_table->rowCount() == 1, "program header table lists one row");
    check(section_table && section_table->rowCount() == 4, "section table lists four sections");
    check(cell(section_table, 2, 1) == ".dynsym", "section table shows resolved names");
    check(symbol_table && symbol_table->rowCount() == 2, "symbol table lists both symbols");
    check(cell(symbol_table, 1, 2) == "IMPORT", "symbol table marks the import");
    check(cell(symbol_table, 1, 3) == "anyps4_import", "symbol table shows the name");
    check(cell(symbol_table, 1, 4) == "616e797073345f696d706f7274",
          "symbol table shows the raw name bytes as hex");
    check(cell(symbol_table, 1, 7) == "DEFAULT", "symbol table shows visibility");
    check(symbol_table && !symbol_table->editTriggers(), "symbol table is not editable");
    check(dynamic_table && dynamic_table->rowCount() == 0, "dynamic table empty without a section");
    check(relocation_table && relocation_table->rowCount() == 0, "relocation table empty");
    check(note_table && note_table->rowCount() == 0, "note table empty");
    check(dependency_table && dependency_table->rowCount() == 0, "dependency table empty");
    check(warning_table && warning_table->rowCount() == 0, "warning table empty for a clean file");

    std::cout << "== malformed and missing input ==\n";
    const auto bad_path = temp.filePath("bad.bin");
    write_text(native_path(bad_path),
               "this is definitely not an ELF64 file; it is plain text, long enough to pass "
               "the minimum-size gate so the magic check is what rejects it");
    window.inspect_path(bad_path);
    check(output->toPlainText().isEmpty(), "invalid input clears the report view");
    check(status->text().contains("Inspection failed"), "invalid input shows an error");
    check(status->text().contains("missing ELF magic"), "error explains the actual problem");
    check(section_table && section_table->rowCount() == 0, "metadata tables cleared on failure");
    check(symbol_table && symbol_table->rowCount() == 0, "symbol table cleared on failure");

    const auto truncated_path = temp.filePath("truncated.elf");
    write_file(native_path(truncated_path),
               std::vector<unsigned char>(elf_bytes.begin(), elf_bytes.begin() + 40));
    window.inspect_path(truncated_path);
    check(status->text().contains("too small"), "truncated input shows a clear error");

    window.inspect_path(temp.filePath("does_not_exist.elf"));
    check(status->text().contains("Unable to open input file"), "missing file reported");

    std::cout << "== JSON report export ==\n";
    window.inspect_path(elf_path);
    const auto json_path = temp.filePath("report.json");
    check(window.save_json_to(json_path), "export reports success");
    QFile json_file(json_path);
    check(json_file.open(QIODevice::ReadOnly), "exported file can be reopened");
    const auto json = QString::fromUtf8(json_file.readAll());
    check(json.contains("\"format\": \"ELF64\""), "exported JSON has the format field");
    check(json.contains("\"machine\": \"AMD x86-64\""), "exported JSON has the machine");
    check(json.contains("anyps4_import"), "exported JSON contains the symbol");
    check(json.contains("\"name_hex\": \"616e797073345f696d706f7274\""),
          "exported JSON contains the raw symbol name bytes");
    check(json.contains("\"variant\": \"standard\""), "exported JSON records the variant");
    check(status->text().contains("saved"), "status confirms the save");

    MainWindow empty_window;
    check(!empty_window.save_json_to(temp.filePath("empty.json")),
          "export without an inspection is refused");

    std::cout << "== non-ASCII path ==\n";
    // Written as explicit UTF-8 escapes so the test does not depend on the
    // compiler's execution character set.
    const QString unicode_dir = QString::fromUtf8("AnyPS4-\xD1\x82\xD0\xB5\xD1\x81\xD1\x82"
                                                  "-\xE6\xB8\xAC\xE8\xA9\xA6");
    QDir dir(temp.path());
    check(dir.mkdir(unicode_dir), "non-ASCII directory created");
    const auto unicode_path = dir.filePath(unicode_dir + "/fixture.elf");
    write_file(native_path(unicode_path), elf_bytes);
    window.inspect_path(unicode_path);
    const bool unicode_ok = output->toPlainText().contains("ELF HEADER");
    check(unicode_ok, "non-ASCII path inspected");
    if (!unicode_ok) {
        std::cout << "        file exists : " << QFile::exists(unicode_path) << "\n";
        std::cout << "        path        : " << unicode_path.toStdString() << "\n";
        std::cout << "        status      : " << status->text().toStdString() << "\n";
    }

    const auto extra = qEnvironmentVariable("ANYPS4_EXTRA_FILE");
    if (!extra.isEmpty()) {
        std::cout << "== extra file: " << extra.toStdString() << " ==\n";
        window.inspect_path(extra);
        check(!output->toPlainText().isEmpty(), "extra file produced a report without crashing");
        check(status->text().contains("Inspection complete"), "extra file inspected cleanly");
    }

    std::cout << "\n";
    if (g_failures != 0) {
        std::cout << "GUI TEST FAILED: " << g_failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "All AnyPS4 GUI checks passed.\n";
    return 0;
}
