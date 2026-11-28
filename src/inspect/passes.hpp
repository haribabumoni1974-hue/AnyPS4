#pragma once

#include "anyps4/elf64.hpp"
#include "elf/reader.hpp"

#include <map>
#include <string>
#include <vector>

namespace anyps4::detail {

// Symbol names per symbol-table section index, kept so relocation entries can
// name the symbol they reference. Unresolved entries are empty strings.
using SymbolNameTable = std::map<std::uint32_t, std::vector<std::string>>;

// Standard ELF64 decoding.
void parse_ident_and_header(const Reader& reader, ElfReport& report);
void parse_program_headers(const Reader& reader, ElfReport& report);
void parse_section_headers(const Reader& reader, ElfReport& report);

// Metadata inspection passes.
void collect_symbols(const Reader& reader, ElfReport& report, SymbolNameTable& names);
void collect_dynamic(const Reader& reader, ElfReport& report);
void collect_dependencies(const Reader& reader, ElfReport& report);
void collect_relocations(const Reader& reader, ElfReport& report, const SymbolNameTable& names);
void collect_notes(const Reader& reader, ElfReport& report);

// PS4/SCE identification. Runs last because it reads every parsed table.
void classify(ElfReport& report);

// Maps a virtual address to a file offset through the PT_LOAD program headers.
bool vaddr_to_offset(const ElfReport& report, std::uint64_t address, std::uint64_t length,
                     std::uint64_t& offset);

// Human label for a section index: its name when resolved, otherwise
// "section N" (and "section ?" when the index is outside the table).
// Implemented in src/elf/tables.cpp as anyps4::section_label.
using anyps4::section_label;

} // namespace anyps4::detail
