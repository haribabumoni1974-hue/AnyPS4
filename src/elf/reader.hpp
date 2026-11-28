#pragma once

#include "anyps4/elf64.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <type_traits>
#include <vector>

namespace anyps4::detail {

// Read-only, bounds-checked view over the whole in-memory copy of the input.
// Every structure field read in the inspector goes through this class, so no
// decoding path can index past the buffer.
class Reader {
public:
    explicit Reader(const std::vector<std::uint8_t>& bytes) noexcept : bytes_(bytes) {}

    std::uint64_t size() const noexcept { return static_cast<std::uint64_t>(bytes_.size()); }

    // Subtraction-based range test, so offset + length can never wrap.
    bool contains(std::uint64_t offset, std::uint64_t length) const noexcept {
        return offset <= size() && length <= size() - offset;
    }

    void require(std::uint64_t offset, std::uint64_t length, const char* what) const {
        if (!contains(offset, length))
            throw ElfError(std::string("Invalid ") + what + ": range exceeds file size");
    }

    template <typename T>
    T le(std::uint64_t offset) const {
        static_assert(std::is_integral_v<T> && std::is_unsigned_v<T>,
                      "le<> is only defined for unsigned integral types");
        if (!contains(offset, sizeof(T)))
            throw ElfError("Truncated ELF: field extends beyond end of file");
        std::uint64_t value = 0;
        for (std::uint64_t i = 0; i < sizeof(T); ++i)
            value |= static_cast<std::uint64_t>(bytes_[static_cast<std::size_t>(offset + i)]) << (i * 8U);
        return static_cast<T>(value);
    }

    std::int64_t sle64(std::uint64_t offset) const {
        return static_cast<std::int64_t>(le<std::uint64_t>(offset));
    }

    std::string raw(std::uint64_t offset, std::uint64_t length) const {
        if (!contains(offset, length)) return {};
        const auto begin = bytes_.begin() + static_cast<std::ptrdiff_t>(offset);
        return std::string(begin, begin + static_cast<std::ptrdiff_t>(length));
    }

    struct StringRef {
        std::string text;
        bool found{};      // the index points inside the table
        bool terminated{}; // a NUL byte inside the table ends the string
    };

    // Reads the NUL-terminated string at `index` inside the table described by
    // [table_offset, table_offset + table_size). Reads never leave the table.
    StringRef string_at(std::uint64_t table_offset, std::uint64_t table_size, std::uint32_t index) const {
        StringRef ref;
        if (index >= table_size || !contains(table_offset, table_size)) return ref;
        ref.found = true;
        const std::uint64_t start = table_offset + index;
        const std::uint64_t end = table_offset + table_size;
        std::uint64_t stop = start;
        while (stop < end) {
            if (bytes_[static_cast<std::size_t>(stop)] == 0) {
                ref.terminated = true;
                break;
            }
            ++stop;
        }
        ref.text = raw(start, stop - start);
        return ref;
    }

private:
    const std::vector<std::uint8_t>& bytes_;
};

inline std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    if (alignment <= 1) return value;
    if (value > UINT64_MAX - (alignment - 1)) return value;
    return (value + alignment - 1) / alignment * alignment;
}

// "0x1f" for 31; "0x0" for zero.
inline std::string hex_value(std::uint64_t value) {
    static const char digits[] = "0123456789abcdef";
    if (value == 0) return "0x0";
    char buffer[19];
    std::size_t position = sizeof(buffer);
    buffer[--position] = '\0';
    std::uint64_t remaining = value;
    while (remaining != 0 && position > 0) {
        buffer[--position] = digits[remaining & 0x0fU];
        remaining >>= 4U;
    }
    return std::string("0x") + (buffer + position);
}

// Lower-case hex of a raw byte sequence, used for symbol names and note
// descriptors that may not be valid text.
inline std::string hex_bytes(const std::string& bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const char character : bytes) {
        const auto byte = static_cast<unsigned char>(character);
        out.push_back(digits[byte >> 4U]);
        out.push_back(digits[byte & 0x0fU]);
    }
    return out;
}

} // namespace anyps4::detail
