#pragma once

#include "anyps4/elf64.hpp"

#include <QMainWindow>
#include <QString>

#include <string>

class QLabel;
class QTabWidget;
class QTableWidget;
class QTextEdit;

class MainWindow final : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);

    // Inspects path and presents the result. Used by the file dialog and by the
    // automated GUI test, so both exercise exactly the same code path.
    void inspect_path(const QString& path);

    // Writes the most recent JSON report to path. Returns false when no file has
    // been inspected yet or the report could not be written completely.
    bool save_json_to(const QString& path);

private:
    void open_file();
    void save_report();
    void clear_view();
    void present(const anyps4::ElfReport& report, const QString& path);

    QLabel* status_{};
    QTabWidget* tabs_{};
    QTextEdit* overview_{};
    QTableWidget* program_table_{};
    QTableWidget* section_table_{};
    QTableWidget* dynamic_table_{};
    QTableWidget* symbol_table_{};
    QTableWidget* relocation_table_{};
    QTableWidget* note_table_{};
    QTableWidget* dependency_table_{};
    QTableWidget* warning_table_{};
    QTextEdit* output_{};
    std::string last_json_;
};
