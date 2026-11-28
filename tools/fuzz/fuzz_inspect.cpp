// Standalone libFuzzer harness for the AnyPS4 ELF64 inspection engine.
//
// Build (Clang, MSVC ABI target) from the repository root:
//
//   clang++ -std=c++23 -O1 -g -fsanitize=fuzzer,address -Iinclude ^
//       src/inspect.cpp src/elf/header.cpp src/elf/tables.cpp src/elf/names.cpp ^
//       src/inspect/symbols.cpp src/inspect/dynamic.cpp src/inspect/relocs.cpp ^
//       src/inspect/notes.cpp src/ps4/identify.cpp ^
//       src/report/text.cpp src/report/json.cpp ^
//       tools/fuzz/fuzz_inspect.cpp -o anyps4-fuzz.exe
//
// It calls the in-memory entry point, so no file is opened per iteration and the
// fuzzer's throughput is not limited by disk I/O.
//
// Invariants asserted here (a violation aborts, which libFuzzer reports as a
// finding):
//   * only ElfError may escape the parser - any other exception is a defect;
//   * a successful inspection produces non-empty text and JSON reports;
//   * the JSON report is framed as an object and ends with a newline;
//   * the symbol table never reports more entries than the input can hold.

#include "anyps4/elf64.hpp"
#include "anyps4/report.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    std::vector<std::uint8_t> bytes(data, data + size);

    anyps4::ElfReport report;
    try {
        report = anyps4::inspect_elf64_bytes(bytes, "fuzz.elf");
    } catch (const anyps4::ElfError&) {
        return 0; // rejected input is a normal outcome
    } catch (const std::exception&) {
        std::abort(); // an unexpected exception type is a finding
    } catch (...) {
        std::abort();
    }

    const std::string text = anyps4::to_text(report);
    const std::string json = anyps4::to_json(report);

    if (text.empty()) std::abort();
    if (json.size() < 3 || json.front() != '{' || json.back() != '\n') std::abort();

    // A 24-byte symbol entry cannot exist more often than the input has bytes.
    if (report.symbols.size() > bytes.size() / 24 + 1) std::abort();
    return 0;
}
