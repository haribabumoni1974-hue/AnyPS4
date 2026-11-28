#include "inspect/passes.hpp"

#include <algorithm>
#include <cstddef>
#include <string>
#include <utility>

// Note inspection (System V gABI, chapter 7.6).
//
// An ELF64 note entry is namesz (4), descsz (4), type (4), then name and
// descriptor, each padded to 8 bytes for the following entry. The ABI places no
// constraint on the descriptor contents, so it is reported as raw bytes only.

namespace anyps4::detail {
namespace {

constexpr std::uint32_t kShtNote = 7;
constexpr std::uint32_t kPtNote = 4;
constexpr std::uint64_t kNoteHeaderSize = 12;
constexpr std::uint64_t kNoteAlignment = 8;
constexpr std::uint64_t kNoteDescriptorPreview = 64;
constexpr std::uint64_t kMaxNotes = 10000;

std::string ascii_preview(const std::string& bytes) {
    std::string preview;
    preview.reserve(bytes.size());
    for (const char character : bytes) {
        const auto byte = static_cast<unsigned char>(character);
        preview.push_back(byte >= 0x20 && byte <= 0x7e ? character : '.');
    }
    return preview;
}

} // namespace

void collect_notes(const Reader& reader, ElfReport& report) {
    std::vector<std::pair<std::uint64_t, std::uint64_t>> parsed_areas;
    std::uint64_t emitted = 0;

    const auto already_parsed = [&parsed_areas](std::uint64_t offset, std::uint64_t size) {
        return std::find(parsed_areas.begin(), parsed_areas.end(),
                         std::make_pair(offset, size)) != parsed_areas.end();
    };

    // A note area that cannot be decoded stops at the first malformed entry: the
    // existing entries are kept and the rest of that area is reported as
    // truncated rather than guessed at.
    const auto parse_area = [&](std::uint64_t offset, std::uint64_t size,
                                std::uint32_t section_index, bool from_segment,
                                const std::string& source) {
        if (size == 0 || already_parsed(offset, size)) return;
        parsed_areas.emplace_back(offset, size);

        const std::uint64_t end = offset + size;
        std::uint64_t cursor = offset;
        while (end - cursor >= kNoteHeaderSize) {
            if (emitted >= kMaxNotes) {
                report.warnings.emplace_back("Note inspection stopped at the 10000-entry limit");
                return;
            }
            const std::uint64_t namesz = reader.le<std::uint32_t>(cursor);
            const std::uint64_t descsz = reader.le<std::uint32_t>(cursor + 4);
            const std::uint64_t type = reader.le<std::uint32_t>(cursor + 8);
            const std::uint64_t name_start = cursor + kNoteHeaderSize;

            if (namesz > end - name_start) {
                report.warnings.emplace_back("Note in " + source +
                                             " declares a name larger than the remaining bytes; "
                                             "the rest of the area was not inspected");
                return;
            }
            const std::uint64_t descriptor_start =
                align_up(name_start + namesz, kNoteAlignment);
            if (descriptor_start > end) {
                report.warnings.emplace_back("Note in " + source +
                                             " has missing alignment padding; the rest of the "
                                             "area was not inspected");
                return;
            }
            if (descsz > end - descriptor_start) {
                report.warnings.emplace_back("Note in " + source +
                                             " declares a descriptor larger than the remaining "
                                             "bytes; the rest of the area was not inspected");
                return;
            }

            NoteEntry note;
            note.owner = reader.raw(name_start, namesz);
            while (!note.owner.empty() && note.owner.back() == '\0') note.owner.pop_back();
            note.type = static_cast<std::uint32_t>(type);
            note.descriptor_size = descsz;
            note.descriptor_truncated = descsz > kNoteDescriptorPreview;
            const auto preview_size = std::min(descsz, kNoteDescriptorPreview);
            const auto descriptor = reader.raw(descriptor_start, preview_size);
            note.descriptor_hex = hex_bytes(descriptor);
            note.descriptor_ascii = ascii_preview(descriptor);
            note.section_index = section_index;
            note.from_program_header = from_segment;
            note.source = source;
            report.notes.push_back(std::move(note));
            ++emitted;

            const std::uint64_t next =
                align_up(descriptor_start + descsz, kNoteAlignment);
            if (next <= cursor || next > end) return; // no progress, or padding past the area
            cursor = next;
        }
    };

    for (std::size_t index = 0; index < report.section_headers.size(); ++index) {
        const auto& section = report.section_headers[index];
        if (section.type != kShtNote) continue;
        parse_area(section.offset, section.size, static_cast<std::uint32_t>(index), false,
                   section_label(report, static_cast<std::uint32_t>(index)));
    }
    for (std::size_t index = 0; index < report.program_headers.size(); ++index) {
        const auto& segment = report.program_headers[index];
        if (segment.type != kPtNote) continue;
        parse_area(segment.offset, segment.file_size, 0xffffffffU, true,
                   "PT_NOTE segment [" + std::to_string(index) + "]");
    }
}

} // namespace anyps4::detail
