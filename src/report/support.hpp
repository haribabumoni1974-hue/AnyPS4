#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <sstream>
#include <string>

namespace anyps4::detail {

inline void write_unicode_escape(std::ostringstream& out, std::uint32_t code_unit) {
    out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << code_unit << std::dec;
}

// Length of a well-formed UTF-8 sequence starting at s[i], or 0 when those bytes
// are not a valid encoding. Overlong forms, surrogates and code points above
// U+10FFFF are rejected, so raw input bytes can never produce invalid JSON.
inline std::size_t utf8_sequence_length(const std::string& s, std::size_t index) {
    const auto lead = static_cast<unsigned char>(s[index]);
    std::size_t length = 0;
    std::uint32_t code_point = 0;
    if ((lead & 0xE0U) == 0xC0U) {
        length = 2;
        code_point = lead & 0x1FU;
    } else if ((lead & 0xF0U) == 0xE0U) {
        length = 3;
        code_point = lead & 0x0FU;
    } else if ((lead & 0xF8U) == 0xF0U) {
        length = 4;
        code_point = lead & 0x07U;
    } else {
        return 0;
    }
    if (s.size() - index < length) return 0;
    for (std::size_t offset = 1; offset < length; ++offset) {
        const auto continuation = static_cast<unsigned char>(s[index + offset]);
        if ((continuation & 0xC0U) != 0x80U) return 0;
        code_point = (code_point << 6U) | (continuation & 0x3FU);
    }
    if ((length == 2 && code_point < 0x80U) || (length == 3 && code_point < 0x800U) ||
        (length == 4 && code_point < 0x10000U))
        return 0;
    if (code_point > 0x10FFFFU) return 0;
    if (code_point >= 0xD800U && code_point <= 0xDFFFU) return 0;
    return length;
}

inline std::string escape_json(const std::string& s) {
    std::ostringstream out;
    for (std::size_t index = 0; index < s.size(); ++index) {
        const auto character = static_cast<unsigned char>(s[index]);
        switch (character) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (character < 0x20U) {
                    write_unicode_escape(out, character);
                    break;
                }
                if (character < 0x80U) {
                    out << static_cast<char>(character);
                    break;
                }
                // Non-ASCII input is emitted verbatim only when it is a complete
                // UTF-8 sequence; stray bytes are escaped as U+00XX.
                if (const auto length = utf8_sequence_length(s, index); length != 0) {
                    out.write(s.data() + index, static_cast<std::streamsize>(length));
                    index += length - 1;
                } else {
                    write_unicode_escape(out, character);
                }
        }
    }
    return out.str();
}

// path::string() converts through the ANSI code page and throws for paths that
// cannot be represented there (for example Cyrillic or CJK directories).
// Reports are always emitted as UTF-8 and must never throw while formatting.
inline std::string path_text(const std::filesystem::path& path) {
    try {
        const auto utf8 = path.u8string();
        return std::string(reinterpret_cast<const char*>(utf8.data()), utf8.size());
    } catch (const std::exception&) {
        return "<path could not be encoded as UTF-8>";
    }
}

// Text with control characters made visible, so a report stays one line per row
// even when a symbol name contains a newline or a tab.
inline std::string visible_text(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (const char character : s) {
        const auto byte = static_cast<unsigned char>(character);
        if (byte == '\n') out += "\\n";
        else if (byte == '\r') out += "\\r";
        else if (byte == '\t') out += "\\t";
        else if (byte < 0x20U || byte == 0x7fU) {
            static const char digits[] = "0123456789abcdef";
            out += "\\x";
            out.push_back(digits[byte >> 4U]);
            out.push_back(digits[byte & 0x0fU]);
        } else {
            out.push_back(character);
        }
    }
    return out;
}

} // namespace anyps4::detail
