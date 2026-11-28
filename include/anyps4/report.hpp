#pragma once
#include "anyps4/elf64.hpp"
#include <string>

namespace anyps4 {
std::string to_json(const ElfReport& report);
std::string to_text(const ElfReport& report);
}
