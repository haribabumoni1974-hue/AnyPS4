#include "main_window.hpp"

#include "anyps4/report.hpp"
#include "anyps4/version.hpp"

#include <QAbstractItemView>
#include <QFile>
#include <QFileDialog>
#include <QFont>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QList>
#include <QPushButton>
#include <QStringList>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTextEdit>
#include <QVBoxLayout>
#include <QWidget>

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace {

QString hex_text(std::uint64_t value) {
    return QStringLiteral("0x%1").arg(static_cast<qulonglong>(value), 0, 16);
}

QString number_text(std::uint64_t value) {
    return QString::number(static_cast<qulonglong>(value));
}

QString from_utf8(const std::string& value) { return QString::fromStdString(value); }

QTableWidget* make_table(const QStringList& headers, const QString& object_name, QWidget* parent) {
    auto* table = new QTableWidget(0, static_cast<int>(headers.size()), parent);
    table->setObjectName(object_name);
    table->setHorizontalHeaderLabels(headers);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setAlternatingRowColors(true);
    table->verticalHeader()->setVisible(false);
    table->horizontalHeader()->setStretchLastSection(true);
    table->setWordWrap(false);
    return table;
}

void fill_table(QTableWidget* table, const std::vector<std::vector<QString>>& rows) {
    table->setRowCount(static_cast<int>(rows.size()));
    for (std::size_t row = 0; row < rows.size(); ++row) {
        const auto& cells = rows[row];
        for (std::size_t column = 0; column < cells.size(); ++column) {
            table->setItem(static_cast<int>(row), static_cast<int>(column),
                           new QTableWidgetItem(cells[column]));
        }
    }
}

QTextEdit* make_text_view(const QString& object_name, const QString& placeholder,
                          QWidget* parent) {
    auto* view = new QTextEdit(parent);
    view->setObjectName(object_name);
    view->setReadOnly(true);
    view->setPlaceholderText(placeholder);
    view->setLineWrapMode(QTextEdit::NoWrap);
    view->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    return view;
}

} // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle(QStringLiteral("AnyPS4 v%1 — ELF Inspector").arg(anyps4::kVersion));
    resize(1180, 780);

    auto* central = new QWidget(this);
    auto* layout = new QVBoxLayout(central);

    auto* header = new QLabel(
        QStringLiteral("<h2>ANYPS4 <span style='color:#4da3ff'>v%1</span></h2>"
                       "<p>Independent PS4 executable metadata inspection — read-only, "
                       "no code is executed</p>")
            .arg(anyps4::kVersion),
        central);

    auto* open = new QPushButton(QStringLiteral("Open ELF file"), central);
    auto* save = new QPushButton(QStringLiteral("Save JSON report"), central);
    open->setObjectName("openButton");
    save->setObjectName("saveButton");

    auto* buttons = new QHBoxLayout();
    buttons->addWidget(open);
    buttons->addWidget(save);
    buttons->addStretch();

    status_ = new QLabel(QStringLiteral("Ready — select a decrypted ELF64 file to inspect."),
                         central);
    status_->setObjectName("statusLabel");
    status_->setWordWrap(true);

    tabs_ = new QTabWidget(central);
    tabs_->setObjectName("inspectorTabs");

    overview_ = make_text_view("overviewOutput", "Inspect a file to see its overview.", central);
    program_table_ = make_table({"#", "Type", "Flags", "Offset", "Vaddr", "File size",
                                 "Memory size", "Align"},
                                "programTable", central);
    section_table_ = make_table({"#", "Name", "Type", "Flags", "Address", "Offset", "Size", "Link",
                                 "Info", "Align", "Entry size"},
                                "sectionTable", central);
    dynamic_table_ = make_table({"#", "Tag", "Value", "String"}, "dynamicTable", central);
    symbol_table_ = make_table({"#", "Table", "Kind", "Name", "Name bytes (hex)", "Binding", "Type",
                                "Visibility", "Section", "Value", "Size"},
                               "symbolTable", central);
    relocation_table_ = make_table({"#", "Section", "Offset", "Type", "Symbol", "Addend"},
                                   "relocationTable", central);
    note_table_ = make_table({"#", "Source", "Owner", "Type", "Descriptor size", "Descriptor (hex)",
                              "ASCII"},
                             "noteTable", central);
    dependency_table_ = make_table({"Kind", "Value"}, "dependencyTable", central);
    warning_table_ = make_table({"Warning"}, "warningTable", central);
    output_ = make_text_view("reportOutput", "Inspection results will appear here.", central);

    tabs_->addTab(overview_, QStringLiteral("Overview"));
    tabs_->addTab(program_table_, QStringLiteral("Program headers"));
    tabs_->addTab(section_table_, QStringLiteral("Sections"));
    tabs_->addTab(dynamic_table_, QStringLiteral("Dynamic"));
    tabs_->addTab(symbol_table_, QStringLiteral("Symbols"));
    tabs_->addTab(relocation_table_, QStringLiteral("Relocations"));
    tabs_->addTab(note_table_, QStringLiteral("Notes"));
    tabs_->addTab(dependency_table_, QStringLiteral("Dependencies"));
    tabs_->addTab(warning_table_, QStringLiteral("Warnings"));
    tabs_->addTab(output_, QStringLiteral("Text report"));

    layout->addWidget(header);
    layout->addLayout(buttons);
    layout->addWidget(status_);
    layout->addWidget(tabs_, 1);
    setCentralWidget(central);

    connect(open, &QPushButton::clicked, this, [this] { open_file(); });
    connect(save, &QPushButton::clicked, this, [this] { save_report(); });
}

void MainWindow::clear_view() {
    overview_->clear();
    output_->clear();
    for (auto* table : {program_table_, section_table_, dynamic_table_, symbol_table_,
                        relocation_table_, note_table_, dependency_table_, warning_table_}) {
        table->setRowCount(0);
    }
}

void MainWindow::present(const anyps4::ElfReport& report, const QString& path) {
    const auto& header = report.header;

    QStringList summary;
    summary << QStringLiteral("File: %1").arg(path)
            << QStringLiteral("Size: %1 bytes").arg(static_cast<qulonglong>(report.file_size))
            << QStringLiteral("Format: ELF64%1")
                   .arg(report.variant == "standard"
                            ? QStringLiteral(" (standard)")
                            : QStringLiteral(" — %1 [experimental identification]")
                                  .arg(from_utf8(report.variant_detail)))
            << QStringLiteral("Architecture: %1 (%2), 64-bit, little-endian")
                   .arg(from_utf8(anyps4::machine_name(header.machine)))
                   .arg(header.machine)
            << QStringLiteral("OS ABI: %1 (%2), ABI version %3")
                   .arg(from_utf8(anyps4::os_abi_name(header.os_abi)))
                   .arg(static_cast<int>(header.os_abi))
                   .arg(static_cast<int>(header.abi_version))
            << QStringLiteral("Type: %1 (%2)")
                   .arg(from_utf8(anyps4::elf_type_name(header.type)))
                   .arg(hex_text(header.type))
            << QStringLiteral("Entry: %1").arg(hex_text(header.entry))
            << QStringLiteral("Program headers: %1, section headers: %2")
                   .arg(header.program_header_count)
                   .arg(header.section_header_count)
            << QStringLiteral("Dynamic entries: %1, symbols: %2")
                   .arg(static_cast<qulonglong>(report.dynamic_entries.size()))
                   .arg(static_cast<qulonglong>(report.symbols.size()))
            << QStringLiteral("Relocations: %1, notes: %2, dependencies: %3")
                   .arg(static_cast<qulonglong>(report.relocations.size()))
                   .arg(static_cast<qulonglong>(report.notes.size()))
                   .arg(static_cast<qulonglong>(report.dependencies.size()))
            << QStringLiteral("Warnings: %1").arg(static_cast<qulonglong>(report.warnings.size()));
    if (report.has_interpreter)
        summary << QStringLiteral("Interpreter: %1").arg(from_utf8(report.interpreter));
    for (const auto& annotation : report.annotations)
        summary << QStringLiteral("Note: %1").arg(from_utf8(annotation));
    overview_->setPlainText(summary.join(QLatin1Char('\n')));

    std::vector<std::vector<QString>> programs;
    for (std::size_t index = 0; index < report.program_headers.size(); ++index) {
        const auto& segment = report.program_headers[index];
        programs.push_back({QString::number(static_cast<qulonglong>(index)),
                            from_utf8(anyps4::program_type_name(segment.type)),
                            from_utf8(anyps4::program_flags_text(segment.flags)),
                            hex_text(segment.offset), hex_text(segment.virtual_address),
                            number_text(segment.file_size), number_text(segment.memory_size),
                            hex_text(segment.alignment)});
    }
    fill_table(program_table_, programs);

    std::vector<std::vector<QString>> sections;
    for (std::size_t index = 0; index < report.section_headers.size(); ++index) {
        const auto& section = report.section_headers[index];
        sections.push_back({QString::number(static_cast<qulonglong>(index)),
                            section.name.empty() ? QStringLiteral("<unnamed>")
                                                 : from_utf8(section.name),
                            from_utf8(anyps4::section_type_name(section.type)),
                            from_utf8(anyps4::section_flags_text(section.flags)),
                            hex_text(section.address), hex_text(section.offset),
                            number_text(section.size), number_text(section.link),
                            number_text(section.info), hex_text(section.alignment),
                            number_text(section.entry_size)});
    }
    fill_table(section_table_, sections);

    std::vector<std::vector<QString>> dynamic;
    for (std::size_t index = 0; index < report.dynamic_entries.size(); ++index) {
        const auto& entry = report.dynamic_entries[index];
        dynamic.push_back({QString::number(static_cast<qulonglong>(index)),
                           from_utf8(anyps4::dynamic_tag_name(entry.tag)),
                           hex_text(entry.value),
                           entry.string_resolved ? from_utf8(entry.string_value)
                                                 : (entry.has_string ? QStringLiteral("<unresolved>")
                                                                     : QString())});
    }
    fill_table(dynamic_table_, dynamic);

    std::vector<std::vector<QString>> symbols;
    for (std::size_t index = 0; index < report.symbols.size(); ++index) {
        const auto& symbol = report.symbols[index];
        const auto kind = symbol.imported ? QStringLiteral("IMPORT")
                                          : QStringLiteral("EXPORT");
        const auto name = symbol.name.empty()
                              ? (symbol.name_resolved
                                     ? QStringLiteral("<unnamed>")
                                     : QStringLiteral("<unresolved st_name %1>")
                                           .arg(hex_text(symbol.name_index)))
                              : from_utf8(symbol.name);
        symbols.push_back({QString::number(static_cast<qulonglong>(index)),
                           from_utf8(anyps4::section_label(report, symbol.table_section)),
                           kind,
                           name,
                           symbol.name_hex.empty() ? QStringLiteral("-")
                                                   : from_utf8(symbol.name_hex),
                           from_utf8(anyps4::symbol_bind_name(anyps4::symbol_bind(symbol.info))),
                           from_utf8(anyps4::symbol_type_name(anyps4::symbol_type(symbol.info))),
                           from_utf8(anyps4::symbol_visibility_name(
                               anyps4::symbol_visibility(symbol.other))),
                           from_utf8(anyps4::symbol_section_name(symbol.section_index)),
                           hex_text(symbol.value), number_text(symbol.size)});
    }
    fill_table(symbol_table_, symbols);

    std::vector<std::vector<QString>> relocations;
    for (std::size_t index = 0; index < report.relocations.size(); ++index) {
        const auto& relocation = report.relocations[index];
        relocations.push_back(
            {QString::number(static_cast<qulonglong>(index)),
             from_utf8(anyps4::section_label(report, relocation.section_index)),
             hex_text(relocation.offset),
             from_utf8(anyps4::relocation_type_name(relocation.type)),
             relocation.symbol_resolved
                 ? (relocation.symbol_name.empty() ? QStringLiteral("-")
                                                   : from_utf8(relocation.symbol_name))
                 : QStringLiteral("<unresolved>"),
             relocation.has_addend
                 ? hex_text(static_cast<std::uint64_t>(relocation.addend))
                 : QString()});
    }
    fill_table(relocation_table_, relocations);

    std::vector<std::vector<QString>> notes;
    for (std::size_t index = 0; index < report.notes.size(); ++index) {
        const auto& note = report.notes[index];
        notes.push_back({QString::number(static_cast<qulonglong>(index)),
                         from_utf8(note.source),
                         note.owner.empty() ? QStringLiteral("-") : from_utf8(note.owner),
                         hex_text(note.type), number_text(note.descriptor_size),
                         note.descriptor_hex.empty() ? QStringLiteral("-")
                                                     : from_utf8(note.descriptor_hex),
                         from_utf8(note.descriptor_ascii)});
    }
    fill_table(note_table_, notes);

    std::vector<std::vector<QString>> dependencies;
    for (const auto& dependency : report.dependencies) {
        dependencies.push_back({from_utf8(dependency.kind), from_utf8(dependency.value)});
    }
    fill_table(dependency_table_, dependencies);

    std::vector<std::vector<QString>> warnings;
    for (const auto& warning : report.warnings) {
        warnings.push_back({from_utf8(warning)});
    }
    fill_table(warning_table_, warnings);

    output_->setPlainText(from_utf8(anyps4::to_text(report)));
    last_json_ = anyps4::to_json(report);
}

void MainWindow::inspect_path(const QString& path) {
    try {
        // Build the path from UTF-16 so non-ASCII file names work on Windows;
        // std::string here would be interpreted in the ANSI code page.
        const std::filesystem::path native(path.toStdWString());
        const auto report = anyps4::inspect_elf64(native);
        present(report, path);
        status_->setText(
            QStringLiteral("Inspection complete. No code was executed. %1 sections, %2 symbols, "
                           "%3 relocations, %4 warnings.")
                .arg(static_cast<qulonglong>(report.section_headers.size()))
                .arg(static_cast<qulonglong>(report.symbols.size()))
                .arg(static_cast<qulonglong>(report.relocations.size()))
                .arg(static_cast<qulonglong>(report.warnings.size())));
    } catch (const std::exception& e) {
        clear_view();
        last_json_.clear();
        status_->setText(QStringLiteral("Inspection failed: %1").arg(QString::fromUtf8(e.what())));
    }
}

bool MainWindow::save_json_to(const QString& path) {
    if (last_json_.empty()) {
        status_->setText(QStringLiteral("No report to save — inspect a file first."));
        return false;
    }
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        status_->setText(QStringLiteral("Could not write report."));
        return false;
    }
    const auto expected = static_cast<qint64>(last_json_.size());
    const auto written = file.write(last_json_.c_str(), expected);
    if (written != expected || !file.flush()) {
        status_->setText(QStringLiteral("Could not write the complete report."));
        return false;
    }
    status_->setText(QStringLiteral("JSON report saved."));
    return true;
}

void MainWindow::open_file() {
    const auto path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Open PS4 ELF64 file"), QString(),
        QStringLiteral("Executable files (*.elf *.bin *.*);;All files (*)"));
    if (path.isEmpty()) return;
    inspect_path(path);
}

void MainWindow::save_report() {
    const auto path = QFileDialog::getSaveFileName(this, QStringLiteral("Save JSON report"),
                                                   QStringLiteral("anyps4-report.json"),
                                                   QStringLiteral("JSON (*.json)"));
    if (path.isEmpty()) return;
    save_json_to(path);
}
