#include "anyps4/elf64.hpp"
#include "anyps4/report.hpp"
#include "anyps4/version.hpp"

#include <iostream>
#include <string>
#include <vector>

namespace {

void usage(std::ostream& out) {
    out << "Usage: anyps4-inspect <input-elf> [--json|--text]\n"
           "       anyps4-inspect --version\n"
           "       anyps4-inspect --help\n"
           "\n"
           "Read-only ELF64 metadata inspection. The input is never modified and no\n"
           "code from it is executed. --text is the default output format.\n";
}

} // namespace

int main(int argc, char** argv) {
    std::vector<std::string> arguments(argv + 1, argv + argc);
    std::string input;
    bool json = false;

    for (const auto& argument : arguments) {
        if (argument == "--json") {
            json = true;
            continue;
        }
        if (argument == "--text") {
            json = false;
            continue;
        }
        if (argument == "--version") {
            std::cout << anyps4::kToolName << " " << anyps4::kVersion << "\n";
            return 0;
        }
        if (argument == "--help" || argument == "-h") {
            usage(std::cout);
            return 0;
        }
        if (!argument.empty() && argument.front() == '-') {
            std::cerr << "Unknown option: " << argument << "\n";
            return 2;
        }
        if (!input.empty()) {
            std::cerr << "Unexpected argument: " << argument << "\n";
            return 2;
        }
        input = argument;
    }

    if (input.empty()) {
        usage(std::cerr);
        return 2;
    }

    try {
        const auto report = anyps4::inspect_elf64(input);
        const auto output = json ? anyps4::to_json(report) : anyps4::to_text(report);
        std::cout << output;
        std::cout.flush();
        if (!std::cout) {
            std::cerr << "AnyPS4 inspection failed: unable to write the report to standard output\n";
            return 1;
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "AnyPS4 inspection failed: " << e.what() << "\n";
        return 1;
    }
}
