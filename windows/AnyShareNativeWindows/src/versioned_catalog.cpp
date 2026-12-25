#include "versioned_catalog.h"

#include <algorithm>
#include <cctype>
#include <cwctype>
#include <iomanip>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace anyshare::native_windows {
namespace {

constexpr wchar_t kIdentityPrefix[] = L"anyShare|versioned|";
constexpr char kCatalogSchema[] = "anyshare-version-catalog-v1";

std::wstring Utf8ToWide(std::string_view input) {
    std::wstring result;
    result.reserve(input.size());
    std::size_t index = 0;
    while (index < input.size()) {
        const unsigned char first = static_cast<unsigned char>(input[index]);
        if (first < 0x80) {
            result.push_back(static_cast<wchar_t>(first));
            ++index;
        } else if ((first & 0xe0) == 0xc0) {
            if (index + 1 >= input.size()) {
                throw std::invalid_argument("invalid UTF-8 sequence");
            }
            const unsigned char second = static_cast<unsigned char>(input[index + 1]);
            if ((second & 0xc0) != 0x80) {
                throw std::invalid_argument("invalid UTF-8 sequence");
            }
            const std::uint32_t codepoint =
                ((first & 0x1f) << 6) | (second & 0x3f);
            if (codepoint < 0x80) {
                throw std::invalid_argument("overlong UTF-8 sequence");
            }
            result.push_back(static_cast<wchar_t>(codepoint));
            index += 2;
        } else if ((first & 0xf0) == 0xe0) {
            if (index + 2 >= input.size()) {
                throw std::invalid_argument("invalid UTF-8 sequence");
            }
            const unsigned char second = static_cast<unsigned char>(input[index + 1]);
            const unsigned char third = static_cast<unsigned char>(input[index + 2]);
            if ((second & 0xc0) != 0x80 || (third & 0xc0) != 0x80) {
                throw std::invalid_argument("invalid UTF-8 sequence");
            }
            const std::uint32_t codepoint =
                ((first & 0x0f) << 12) | ((second & 0x3f) << 6) | (third & 0x3f);
            if (codepoint < 0x800 || (codepoint >= 0xd800 && codepoint <= 0xdfff)) {
                throw std::invalid_argument("invalid UTF-8 code point");
            }
            result.push_back(static_cast<wchar_t>(codepoint));
            index += 3;
        } else if ((first & 0xf8) == 0xf0) {
            if (index + 3 >= input.size()) {
                throw std::invalid_argument("invalid UTF-8 sequence");
            }
            const unsigned char second = static_cast<unsigned char>(input[index + 1]);
            const unsigned char third = static_cast<unsigned char>(input[index + 2]);
            const unsigned char fourth = static_cast<unsigned char>(input[index + 3]);
            if ((second & 0xc0) != 0x80 || (third & 0xc0) != 0x80 ||
                (fourth & 0xc0) != 0x80) {
                throw std::invalid_argument("invalid UTF-8 sequence");
            }
            const std::uint32_t codepoint = ((first & 0x07) << 18) |
                                            ((second & 0x3f) << 12) |
                                            ((third & 0x3f) << 6) | (fourth & 0x3f);
            if (codepoint < 0x10000 || codepoint > 0x10ffff) {
                throw std::invalid_argument("invalid UTF-8 code point");
            }
            // Windows wchar_t is UTF-16; encode as a surrogate pair.
            const std::uint32_t adjusted = codepoint - 0x10000;
            result.push_back(static_cast<wchar_t>(0xd800 + (adjusted >> 10)));
            result.push_back(static_cast<wchar_t>(0xdc00 + (adjusted & 0x3ff)));
            index += 4;
        } else {
            throw std::invalid_argument("invalid UTF-8 sequence");
        }
    }
    return result;
}

std::string WideToUtf8(const std::wstring& input) {
    std::string result;
    result.reserve(input.size());
    for (std::size_t i = 0; i < input.size();) {
        const auto code_unit = static_cast<std::uint32_t>(input[i]);
        if (code_unit >= 0xd800 && code_unit <= 0xdbff) {
            if (i + 1 >= input.size()) {
                throw std::invalid_argument("invalid UTF-16 surrogate");
            }
            const auto low = static_cast<std::uint32_t>(input[i + 1]);
            if (low < 0xdc00 || low > 0xdfff) {
                throw std::invalid_argument("invalid UTF-16 surrogate");
            }
            const std::uint32_t codepoint =
                0x10000 + ((code_unit - 0xd800) << 10) + (low - 0xdc00);
            if (codepoint <= 0x7f) {
                result.push_back(static_cast<char>(codepoint));
            } else if (codepoint <= 0x7ff) {
                result.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
                result.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
            } else if (codepoint <= 0xffff) {
                result.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
                result.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
                result.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
            } else {
                result.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
                result.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
                result.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
                result.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
            }
            i += 2;
        } else if (code_unit >= 0xdc00 && code_unit <= 0xdfff) {
            throw std::invalid_argument("unpaired UTF-16 surrogate");
        } else {
            if (code_unit <= 0x7f) {
                result.push_back(static_cast<char>(code_unit));
            } else if (code_unit <= 0x7ff) {
                result.push_back(static_cast<char>(0xc0 | (code_unit >> 6)));
                result.push_back(static_cast<char>(0x80 | (code_unit & 0x3f)));
            } else {
                result.push_back(static_cast<char>(0xe0 | (code_unit >> 12)));
                result.push_back(static_cast<char>(0x80 | ((code_unit >> 6) & 0x3f)));
                result.push_back(static_cast<char>(0x80 | (code_unit & 0x3f)));
            }
            ++i;
        }
    }
    return result;
}

bool IsControlCodePoint(std::uint32_t codepoint) {
    return codepoint < 0x20 || codepoint == 0x7f ||
           (codepoint >= 0x80 && codepoint <= 0x9f);
}

std::set<std::wstring> WindowsReservedNames() {
    static const std::set<std::wstring> names = {
        L"CON", L"PRN", L"AUX", L"NUL", L"COM1", L"COM2", L"COM3", L"COM4",
        L"COM5", L"COM6", L"COM7", L"COM8", L"COM9", L"LPT1", L"LPT2",
        L"LPT3", L"LPT4", L"LPT5", L"LPT6", L"LPT7", L"LPT8", L"LPT9",
    };
    return names;
}

std::wstring ValidateRelativePath(const std::string& utf8_path) {
    if (utf8_path.empty()) {
        throw std::invalid_argument("relative path must be non-empty");
    }
    if (utf8_path[0] == '/') {
        throw std::invalid_argument("relative path must not start with a slash");
    }
    if (utf8_path.find('\\') != std::string::npos) {
        throw std::invalid_argument("relative path must not contain a backslash");
    }
    if (utf8_path.find('\0') != std::string::npos) {
        throw std::invalid_argument("relative path must not contain NUL");
    }
    const std::wstring path = Utf8ToWide(utf8_path);
    for (wchar_t ch : path) {
        const auto codepoint = static_cast<std::uint32_t>(ch);
        // Surrogate halves are not valid standalone scalar values in a path.
        if (codepoint >= 0xd800 && codepoint <= 0xdfff) {
            throw std::invalid_argument("relative path contains an invalid code point");
        }
        if (IsControlCodePoint(codepoint)) {
            throw std::invalid_argument("relative path contains a control character");
        }
        if (std::wstring(L"<>:\"|?*").find(ch) != std::wstring::npos) {
            throw std::invalid_argument("relative path contains an invalid character");
        }
    }
    std::vector<std::wstring> parts;
    std::wstring current;
    for (wchar_t ch : path) {
        if (ch == L'/') {
            parts.push_back(current);
            current.clear();
        } else {
            current.push_back(ch);
        }
    }
    parts.push_back(current);
    if (parts.empty()) {
        throw std::invalid_argument("relative path is empty");
    }
    for (const auto& part : parts) {
        if (part.empty() || part == L"." || part == L"..") {
            throw std::invalid_argument("relative path contains an empty or traversal component");
        }
        if (part.back() == L' ' || part.back() == L'.') {
            throw std::invalid_argument("relative path component ends in a space or dot");
        }
        std::wstring base = part;
        const auto dot = base.find(L'.');
        if (dot != std::wstring::npos) {
            base = base.substr(0, dot);
        }
        std::wstring upper = base;
        for (auto& ch : upper) {
            ch = static_cast<wchar_t>(std::towupper(ch));
        }
        if (WindowsReservedNames().count(upper) != 0) {
            throw std::invalid_argument("relative path contains a reserved device name");
        }
    }
    if (!parts.empty()) {
        std::wstring first = parts.front();
        std::wstring lowered = first;
        for (auto& ch : lowered) {
            ch = static_cast<wchar_t>(std::towlower(ch));
        }
        if (lowered == L".anyshare-sync-conflicts") {
            throw std::invalid_argument("relative path uses the reserved conflict namespace");
        }
    }
    return path;
}

bool IsLowerHex64(const std::string& value) {
    if (value.size() != 64) {
        return false;
    }
    for (char ch : value) {
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) {
            return false;
        }
    }
    return true;
}

std::vector<std::uint8_t> EncodeIdentity(const std::wstring& value) {
    std::vector<std::uint8_t> encoded;
    encoded.reserve((value.size() + 1) * sizeof(char16_t));
    for (wchar_t code_unit : value) {
        if (code_unit < 0 || code_unit > 0xffff) {
            // Encode supplementary characters as UTF-16 surrogate pairs.
            const std::uint32_t codepoint = static_cast<std::uint32_t>(code_unit);
            if (codepoint >= 0x10000 && codepoint <= 0x10ffff) {
                const std::uint32_t adjusted = codepoint - 0x10000;
                const auto high = static_cast<std::uint16_t>(0xd800 + (adjusted >> 10));
                const auto low = static_cast<std::uint16_t>(0xdc00 + (adjusted & 0x3ff));
                encoded.push_back(static_cast<std::uint8_t>(high & 0xff));
                encoded.push_back(static_cast<std::uint8_t>((high >> 8) & 0xff));
                encoded.push_back(static_cast<std::uint8_t>(low & 0xff));
                encoded.push_back(static_cast<std::uint8_t>((low >> 8) & 0xff));
                continue;
            }
            throw std::invalid_argument("versioned identities must contain valid scalar values");
        }
        const auto unit = static_cast<std::uint16_t>(code_unit);
        encoded.push_back(static_cast<std::uint8_t>(unit & 0xff));
        encoded.push_back(static_cast<std::uint8_t>((unit >> 8) & 0xff));
    }
    encoded.push_back(0);
    encoded.push_back(0);
    return encoded;
}

std::optional<std::wstring> DecodeIdentityBytes(
    const void* identity,
    std::size_t identity_length_bytes) {
    if (identity == nullptr || identity_length_bytes == 0 ||
        identity_length_bytes % sizeof(char16_t) != 0 ||
        identity_length_bytes > 4096) {
        return std::nullopt;
    }
    const auto* bytes = static_cast<const std::uint8_t*>(identity);
    const auto unit_count = identity_length_bytes / sizeof(char16_t);
    std::wstring decoded;
    decoded.reserve(unit_count);
    std::size_t content_units = unit_count;
    if (content_units >= 2 && bytes[(content_units - 1) * 2] == 0 &&
        bytes[(content_units - 1) * 2 + 1] == 0) {
        --content_units;
    }
    if (content_units == 0) {
        return std::nullopt;
    }
    for (std::size_t index = 0; index < content_units; ++index) {
        const auto code_unit = static_cast<std::uint16_t>(
            bytes[index * 2] | (static_cast<std::uint16_t>(bytes[index * 2 + 1]) << 8));
        if (code_unit == 0) {
            return std::nullopt;
        }
        decoded.push_back(static_cast<wchar_t>(code_unit));
    }
    // Convert UTF-16 surrogate pairs to single scalar wchar_t values on platforms
    // where wchar_t is 32 bits. On Windows wchar_t remains 16 bits, so leave
    // the pair encoded as two units.
#if WCHAR_MAX > 0xffff
    std::wstring scalar;
    for (std::size_t i = 0; i < decoded.size();) {
        const auto unit = static_cast<std::uint32_t>(decoded[i]);
        if (unit >= 0xd800 && unit <= 0xdbff && i + 1 < decoded.size()) {
            const auto low = static_cast<std::uint32_t>(decoded[i + 1]);
            if (low >= 0xdc00 && low <= 0xdfff) {
                scalar.push_back(static_cast<wchar_t>(
                    0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00)));
                i += 2;
                continue;
            }
        }
        scalar.push_back(decoded[i]);
        ++i;
    }
    return scalar;
#else
    return decoded;
#endif
}

std::wstring ParentPath(const std::wstring& path) {
    const auto slash = path.find_last_of(L'/');
    if (slash == std::wstring::npos) {
        return L"";
    }
    return path.substr(0, slash);
}

std::wstring JoinPath(const std::vector<std::wstring>& parts) {
    std::wstring result;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) {
            result += L"/";
        }
        result += parts[i];
    }
    return result;
}

// Minimal strict JSON parser.
struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;
    bool bool_value = false;
    bool number_is_integer = false;
    std::uint64_t number_unsigned = 0;
    bool number_negative = false;
    std::string string_value;
    std::vector<JsonValue> array_value;
    std::map<std::string, JsonValue> object_value;
};

class JsonParser {
public:
    explicit JsonParser(std::string_view text) : text_(text) {}

    JsonValue Parse() {
        SkipWhitespace();
        JsonValue value = ParseValue();
        SkipWhitespace();
        if (position_ != text_.size()) {
            throw std::invalid_argument("unexpected trailing JSON data");
        }
        return value;
    }

private:
    std::string_view text_;
    std::size_t position_ = 0;

    void SkipWhitespace() {
        while (position_ < text_.size() &&
               (text_[position_] == ' ' || text_[position_] == '\t' ||
                text_[position_] == '\n' || text_[position_] == '\r')) {
            ++position_;
        }
    }

    JsonValue ParseValue() {
        SkipWhitespace();
        if (position_ >= text_.size()) {
            throw std::invalid_argument("unexpected end of JSON");
        }
        const char ch = text_[position_];
        if (ch == '{') {
            return ParseObject();
        }
        if (ch == '[') {
            return ParseArray();
        }
        if (ch == '"') {
            return ParseString();
        }
        if (ch == 't' || ch == 'f') {
            return ParseBool();
        }
        if (ch == 'n') {
            return ParseNull();
        }
        if (ch == '-' || (ch >= '0' && ch <= '9')) {
            return ParseNumber();
        }
        throw std::invalid_argument("invalid JSON value");
    }

    JsonValue ParseObject() {
        JsonValue result;
        result.type = JsonValue::Type::Object;
        ++position_;
        SkipWhitespace();
        if (position_ < text_.size() && text_[position_] == '}') {
            ++position_;
            return result;
        }
        while (true) {
            SkipWhitespace();
            if (position_ >= text_.size() || text_[position_] != '"') {
                throw std::invalid_argument("expected JSON object key");
            }
            JsonValue key_value = ParseString();
            const std::string key = key_value.string_value;
            if (result.object_value.count(key) != 0) {
                throw std::invalid_argument("duplicate JSON object key");
            }
            SkipWhitespace();
            if (position_ >= text_.size() || text_[position_] != ':') {
                throw std::invalid_argument("expected colon after JSON object key");
            }
            ++position_;
            JsonValue value = ParseValue();
            result.object_value.emplace(key, std::move(value));
            SkipWhitespace();
            if (position_ >= text_.size()) {
                throw std::invalid_argument("unterminated JSON object");
            }
            if (text_[position_] == ',') {
                ++position_;
                continue;
            }
            if (text_[position_] == '}') {
                ++position_;
                break;
            }
            throw std::invalid_argument("expected comma or closing brace");
        }
        return result;
    }

    JsonValue ParseArray() {
        JsonValue result;
        result.type = JsonValue::Type::Array;
        ++position_;
        SkipWhitespace();
        if (position_ < text_.size() && text_[position_] == ']') {
            ++position_;
            return result;
        }
        while (true) {
            result.array_value.push_back(ParseValue());
            SkipWhitespace();
            if (position_ >= text_.size()) {
                throw std::invalid_argument("unterminated JSON array");
            }
            if (text_[position_] == ',') {
                ++position_;
                continue;
            }
            if (text_[position_] == ']') {
                ++position_;
                break;
            }
            throw std::invalid_argument("expected comma or closing bracket");
        }
        return result;
    }

    JsonValue ParseString() {
        JsonValue result;
        result.type = JsonValue::Type::String;
        if (position_ >= text_.size() || text_[position_] != '"') {
            throw std::invalid_argument("expected JSON string");
        }
        ++position_;
        std::string decoded;
        while (position_ < text_.size()) {
            const char ch = text_[position_++];
            if (ch == '"') {
                result.string_value = decoded;
                return result;
            }
            if (static_cast<unsigned char>(ch) < 0x20) {
                throw std::invalid_argument("unescaped control character in JSON string");
            }
            if (ch == '\\') {
                if (position_ >= text_.size()) {
                    throw std::invalid_argument("unterminated JSON escape");
                }
                const char escaped = text_[position_++];
                switch (escaped) {
                    case '"':
                        decoded.push_back('"');
                        break;
                    case '\\':
                        decoded.push_back('\\');
                        break;
                    case '/':
                        decoded.push_back('/');
                        break;
                    case 'b':
                        decoded.push_back('\b');
                        break;
                    case 'f':
                        decoded.push_back('\f');
                        break;
                    case 'n':
                        decoded.push_back('\n');
                        break;
                    case 'r':
                        decoded.push_back('\r');
                        break;
                    case 't':
                        decoded.push_back('\t');
                        break;
                    case 'u': {
                        if (position_ + 4 > text_.size()) {
                            throw std::invalid_argument("invalid unicode escape");
                        }
                        std::uint32_t codepoint = 0;
                        for (int i = 0; i < 4; ++i) {
                            const char hex = text_[position_ + i];
                            codepoint <<= 4;
                            if (hex >= '0' && hex <= '9') {
                                codepoint |= static_cast<std::uint32_t>(hex - '0');
                            } else if (hex >= 'a' && hex <= 'f') {
                                codepoint |= static_cast<std::uint32_t>(hex - 'a' + 10);
                            } else if (hex >= 'A' && hex <= 'F') {
                                codepoint |= static_cast<std::uint32_t>(hex - 'A' + 10);
                            } else {
                                throw std::invalid_argument("invalid unicode escape");
                            }
                        }
                        position_ += 4;
                        if (codepoint >= 0xd800 && codepoint <= 0xdbff) {
                            if (position_ + 6 > text_.size() || text_[position_] != '\\' ||
                                text_[position_ + 1] != 'u') {
                                throw std::invalid_argument("missing surrogate pair");
                            }
                            std::uint32_t low = 0;
                            for (int i = 0; i < 4; ++i) {
                                const char hex = text_[position_ + 2 + i];
                                low <<= 4;
                                if (hex >= '0' && hex <= '9') {
                                    low |= static_cast<std::uint32_t>(hex - '0');
                                } else if (hex >= 'a' && hex <= 'f') {
                                    low |= static_cast<std::uint32_t>(hex - 'a' + 10);
                                } else if (hex >= 'A' && hex <= 'F') {
                                    low |= static_cast<std::uint32_t>(hex - 'A' + 10);
                                } else {
                                    throw std::invalid_argument("invalid unicode escape");
                                }
                            }
                            if (low < 0xdc00 || low > 0xdfff) {
                                throw std::invalid_argument("invalid surrogate pair");
                            }
                            codepoint =
                                0x10000 + ((codepoint - 0xd800) << 10) + (low - 0xdc00);
                            position_ += 6;
                        } else if (codepoint >= 0xdc00 && codepoint <= 0xdfff) {
                            throw std::invalid_argument("unpaired surrogate");
                        }
                        if (codepoint <= 0x7f) {
                            decoded.push_back(static_cast<char>(codepoint));
                        } else if (codepoint <= 0x7ff) {
                            decoded.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
                            decoded.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
                        } else if (codepoint <= 0xffff) {
                            decoded.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
                            decoded.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
                            decoded.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
                        } else {
                            decoded.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
                            decoded.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
                            decoded.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
                            decoded.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
                        }
                        break;
                    }
                    default:
                        throw std::invalid_argument("invalid JSON escape");
                }
            } else {
                decoded.push_back(ch);
            }
        }
        throw std::invalid_argument("unterminated JSON string");
    }

    JsonValue ParseBool() {
        JsonValue result;
        result.type = JsonValue::Type::Bool;
        if (text_.compare(position_, 4, "true") == 0) {
            result.bool_value = true;
            position_ += 4;
            return result;
        }
        if (text_.compare(position_, 5, "false") == 0) {
            result.bool_value = false;
            position_ += 5;
            return result;
        }
        throw std::invalid_argument("invalid JSON boolean");
    }

    JsonValue ParseNull() {
        if (text_.compare(position_, 4, "null") != 0) {
            throw std::invalid_argument("invalid JSON null");
        }
        position_ += 4;
        JsonValue result;
        result.type = JsonValue::Type::Null;
        return result;
    }

    JsonValue ParseNumber() {
        const std::size_t start = position_;
        if (position_ < text_.size() && text_[position_] == '-') {
            ++position_;
        }
        if (position_ >= text_.size() || text_[position_] < '0' ||
            text_[position_] > '9') {
            throw std::invalid_argument("invalid JSON number");
        }
        // Reject leading zeros except for zero itself.
        if (text_[position_] == '0' && position_ + 1 < text_.size() &&
            text_[position_ + 1] >= '0' && text_[position_ + 1] <= '9') {
            throw std::invalid_argument("invalid JSON number");
        }
        std::uint64_t value = 0;
        while (position_ < text_.size() && text_[position_] >= '0' &&
               text_[position_] <= '9') {
            const int digit = text_[position_] - '0';
            if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
                throw std::invalid_argument("JSON number is out of range");
            }
            value = value * 10 + static_cast<std::uint64_t>(digit);
            ++position_;
        }
        // Strict integer only: no decimal point or exponent.
        if (position_ < text_.size() &&
            (text_[position_] == '.' || text_[position_] == 'e' ||
             text_[position_] == 'E')) {
            throw std::invalid_argument("JSON number must be an integer");
        }
        JsonValue result;
        result.type = JsonValue::Type::Number;
        result.number_is_integer = true;
        result.number_negative = (text_[start] == '-');
        result.number_unsigned = value;
        return result;
    }
};

const JsonValue& RequireObjectField(
    const JsonValue& object,
    const std::string& key) {
    const auto found = object.object_value.find(key);
    if (found == object.object_value.end()) {
        throw std::invalid_argument("missing JSON field: " + key);
    }
    return found->second;
}

void RequireExactKeys(
    const JsonValue& object,
    const std::vector<std::string>& keys) {
    if (object.type != JsonValue::Type::Object) {
        throw std::invalid_argument("expected JSON object");
    }
    if (object.object_value.size() != keys.size()) {
        throw std::invalid_argument("unexpected JSON object keys");
    }
    for (const auto& key : keys) {
        if (object.object_value.count(key) == 0) {
            throw std::invalid_argument("missing JSON field: " + key);
        }
    }
}

std::uint64_t RequireNonNegativeInteger(const JsonValue& value) {
    if (value.type != JsonValue::Type::Number || !value.number_is_integer) {
        throw std::invalid_argument("expected a non-negative integer");
    }
    if (value.number_negative) {
        throw std::invalid_argument("expected a non-negative integer");
    }
    return value.number_unsigned;
}

std::optional<std::string> RequireOptionalSha256(const JsonValue& value) {
    if (value.type == JsonValue::Type::Null) {
        return std::nullopt;
    }
    if (value.type != JsonValue::Type::String || !IsLowerHex64(value.string_value)) {
        throw std::invalid_argument("invalid SHA-256 value");
    }
    return value.string_value;
}

std::string RequireSha256(const JsonValue& value) {
    if (value.type != JsonValue::Type::String || !IsLowerHex64(value.string_value)) {
        throw std::invalid_argument("invalid SHA-256 value");
    }
    return value.string_value;
}

std::vector<std::string> RequireSha256Array(const JsonValue& value) {
    if (value.type != JsonValue::Type::Array) {
        throw std::invalid_argument("expected an array of SHA-256 values");
    }
    std::vector<std::string> result;
    std::set<std::string> seen;
    for (const auto& item : value.array_value) {
        const std::string digest = RequireSha256(item);
        if (!seen.insert(digest).second) {
            throw std::invalid_argument("duplicate SHA-256 value");
        }
        result.push_back(digest);
    }
    return result;
}

std::uint32_t Sha256Constants[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

std::uint32_t RotateRight(std::uint32_t value, std::uint32_t count) {
    return (value >> count) | (value << (32 - count));
}

std::string Sha256Hex(const std::vector<std::uint8_t>& data) {
    std::uint32_t h0 = 0x6a09e667;
    std::uint32_t h1 = 0xbb67ae85;
    std::uint32_t h2 = 0x3c6ef372;
    std::uint32_t h3 = 0xa54ff53a;
    std::uint32_t h4 = 0x510e527f;
    std::uint32_t h5 = 0x9b05688c;
    std::uint32_t h6 = 0x1f83d9ab;
    std::uint32_t h7 = 0x5be0cd19;

    std::vector<std::uint8_t> padded = data;
    padded.push_back(0x80);
    while (padded.size() % 64 != 56) {
        padded.push_back(0);
    }
    const std::uint64_t bit_length = static_cast<std::uint64_t>(data.size()) * 8;
    for (int i = 7; i >= 0; --i) {
        padded.push_back(static_cast<std::uint8_t>((bit_length >> (i * 8)) & 0xff));
    }

    for (std::size_t chunk = 0; chunk < padded.size(); chunk += 64) {
        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(padded[chunk + i * 4]) << 24) |
                   (static_cast<std::uint32_t>(padded[chunk + i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(padded[chunk + i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(padded[chunk + i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = RotateRight(w[i - 15], 7) ^
                                     RotateRight(w[i - 15], 18) ^
                                     (w[i - 15] >> 3);
            const std::uint32_t s1 = RotateRight(w[i - 2], 17) ^
                                     RotateRight(w[i - 2], 19) ^
                                     (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        std::uint32_t a = h0;
        std::uint32_t b = h1;
        std::uint32_t c = h2;
        std::uint32_t d = h3;
        std::uint32_t e = h4;
        std::uint32_t f = h5;
        std::uint32_t g = h6;
        std::uint32_t h = h7;

        for (int i = 0; i < 64; ++i) {
            const std::uint32_t s1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^
                                     RotateRight(e, 25);
            const std::uint32_t ch = (e & f) ^ (~e & g);
            const std::uint32_t temp1 = h + s1 + ch + Sha256Constants[i] + w[i];
            const std::uint32_t s0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^
                                     RotateRight(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = s0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
        h4 += e;
        h5 += f;
        h6 += g;
        h7 += h;
    }

    std::ostringstream stream;
    stream << std::hex << std::setfill('0');
    const std::uint32_t values[8] = {h0, h1, h2, h3, h4, h5, h6, h7};
    for (std::uint32_t value : values) {
        stream << std::setw(8) << value;
    }
    return stream.str();
}

std::vector<VersionCatalogNode> BuildNodesForEntries(
    const std::vector<VersionCatalogEntry>& entries) {
    std::map<std::wstring, bool> directory_set;
    for (const auto& entry : entries) {
        std::vector<std::wstring> parts;
        std::wstring current;
        for (wchar_t ch : entry.relative_path) {
            if (ch == L'/') {
                parts.push_back(current);
                current.clear();
            } else {
                current.push_back(ch);
            }
        }
        parts.push_back(current);
        std::wstring prefix;
        for (std::size_t i = 0; i + 1 < parts.size(); ++i) {
            if (i != 0) {
                prefix += L"/";
            }
            prefix += parts[i];
            directory_set[prefix] = true;
        }
    }

    std::vector<VersionCatalogNode> nodes;
    for (const auto& [directory, _] : directory_set) {
        (void)_;
        VersionCatalogNode node;
        node.kind = VersionCatalogNodeKind::Directory;
        node.relative_path = directory;
        node.identity = EncodeIdentity(
            std::wstring(kIdentityPrefix) + L"dir|" + directory);
        nodes.push_back(std::move(node));
    }
    for (const auto& entry : entries) {
        VersionCatalogNode node;
        node.kind = VersionCatalogNodeKind::File;
        node.relative_path = entry.relative_path;
        node.entry = entry;
        node.identity = EncodeIdentity(
            BuildVersionedFileIdentityText(entry.record_id, entry.relative_path));
        nodes.push_back(std::move(node));
    }

    std::sort(nodes.begin(), nodes.end(), [](const auto& left, const auto& right) {
        return left.relative_path < right.relative_path;
    });
    return nodes;
}

}  // namespace

bool IsTempSavePath(const std::wstring& relative_path) {
    std::wstring normalized;
    normalized.reserve(relative_path.size());
    for (wchar_t ch : relative_path) {
        normalized.push_back(ch == L'\\' ? L'/' : ch);
    }

    std::vector<std::wstring> parts;
    std::wstring current;
    for (wchar_t ch : normalized) {
        if (ch == L'/') {
            if (!current.empty()) {
                parts.push_back(std::move(current));
                current.clear();
            }
        } else {
            current.push_back(ch);
        }
    }
    if (!current.empty()) {
        parts.push_back(std::move(current));
    }
    if (parts.empty()) {
        return true;
    }

    static const std::set<std::wstring> kTempSegmentNames = {
        L".DS_Store", L".Spotlight-V100", L".fseventsd", L".Trashes",
        L"Thumbs.db", L"desktop.ini",
    };
    for (const auto& part : parts) {
        if (kTempSegmentNames.count(part) != 0) {
            return true;
        }
        if (part.rfind(L"._", 0) == 0 || part.rfind(L"~$", 0) == 0 ||
            part.rfind(L".as-", 0) == 0) {
            return true;
        }
        if (part.find(L".sb-") != std::wstring::npos) {
            return true;
        }
    }

    const std::wstring& name = parts.back();
    if (!name.empty() && name.back() == L'~') {
        return true;
    }
    std::wstring lowered = name;
    for (wchar_t& ch : lowered) {
        ch = static_cast<wchar_t>(std::towlower(ch));
    }
    static const std::vector<std::wstring> kTempSuffixes = {
        L".tmp", L".temp", L".part", L".partial", L".swp",
        L".swx", L".swpx", L".bak", L".crdownload",
    };
    for (const auto& suffix : kTempSuffixes) {
        if (lowered.size() >= suffix.size() &&
            lowered.compare(lowered.size() - suffix.size(), suffix.size(), suffix) == 0) {
            return true;
        }
    }
    if (lowered.rfind(L"~wrl", 0) == 0 &&
        lowered.size() >= 4 &&
        lowered.compare(lowered.size() - 4, 4, L".tmp") == 0) {
        return true;
    }
    return false;
}

VersionCatalogEntry ParsePublishedVersionRecord(std::string_view json_utf8) {
    JsonParser parser(json_utf8);
    const JsonValue root = parser.Parse();
    RequireExactKeys(
        root,
        {"record_id", "relative_path", "parent_record_id", "sha256", "size",
         "record_name", "content_name"});

    const std::string record_id =
        RequireSha256(RequireObjectField(root, "record_id"));
    const JsonValue& relative_path_json = RequireObjectField(root, "relative_path");
    if (relative_path_json.type != JsonValue::Type::String) {
        throw std::invalid_argument("relative_path must be a string");
    }
    const std::wstring relative_path = ValidateRelativePath(relative_path_json.string_value);
    const std::optional<std::string> parent_record_id =
        RequireOptionalSha256(RequireObjectField(root, "parent_record_id"));
    const std::string sha256 = RequireSha256(RequireObjectField(root, "sha256"));
    const std::uint64_t size =
        RequireNonNegativeInteger(RequireObjectField(root, "size"));

    const JsonValue& record_name_json = RequireObjectField(root, "record_name");
    if (record_name_json.type != JsonValue::Type::String) {
        throw std::invalid_argument("record_name must be a string");
    }
    const JsonValue& content_name_json = RequireObjectField(root, "content_name");
    if (content_name_json.type != JsonValue::Type::String) {
        throw std::invalid_argument("content_name must be a string");
    }
    const std::string& record_name = record_name_json.string_value;
    const std::string& content_name = content_name_json.string_value;
    if (record_name != record_id + ".json") {
        throw std::invalid_argument("version record_name does not match record_id");
    }
    if (content_name != record_id + ".data") {
        throw std::invalid_argument("version content_name does not match record_id");
    }

    return VersionCatalogEntry{
        record_id,
        relative_path,
        parent_record_id,
        sha256,
        size,
        record_name,
        content_name,
    };
}

VersionCatalog VersionCatalog::Parse(std::string_view json_utf8) {
    JsonParser parser(json_utf8);
    const JsonValue root = parser.Parse();
    RequireExactKeys(root, {"schema", "entries", "conflicts"});

    const JsonValue& schema = RequireObjectField(root, "schema");
    if (schema.type != JsonValue::Type::String ||
        schema.string_value != kCatalogSchema) {
        throw std::invalid_argument("unsupported version catalog schema");
    }

    const JsonValue& entries_json = RequireObjectField(root, "entries");
    if (entries_json.type != JsonValue::Type::Array) {
        throw std::invalid_argument("version catalog entries must be an array");
    }
    const JsonValue& conflicts_json = RequireObjectField(root, "conflicts");
    if (conflicts_json.type != JsonValue::Type::Array) {
        throw std::invalid_argument("version catalog conflicts must be an array");
    }

    VersionCatalog catalog;
    std::set<std::wstring> seen_paths;
    std::set<std::string> seen_record_ids;

    for (const auto& item : entries_json.array_value) {
        RequireExactKeys(
            item,
            {"record_id", "relative_path", "parent_record_id", "sha256", "size",
             "record_name", "content_name"});
        const std::string record_id = RequireSha256(RequireObjectField(item, "record_id"));
        const std::string relative_path_utf8 =
            RequireObjectField(item, "relative_path").string_value;
        if (RequireObjectField(item, "relative_path").type != JsonValue::Type::String) {
            throw std::invalid_argument("relative_path must be a string");
        }
        const std::wstring relative_path = ValidateRelativePath(relative_path_utf8);
        if (!seen_paths.insert(relative_path).second) {
            // Duplicate exact paths are invalid; case-insensitive collisions too.
            throw std::invalid_argument("duplicate version catalog path");
        }
        std::wstring lowered = relative_path;
        for (auto& ch : lowered) {
            ch = static_cast<wchar_t>(std::towlower(ch));
        }
        const std::optional<std::string> parent_record_id =
            RequireOptionalSha256(RequireObjectField(item, "parent_record_id"));
        const std::string sha256 = RequireSha256(RequireObjectField(item, "sha256"));
        const std::uint64_t size =
            RequireNonNegativeInteger(RequireObjectField(item, "size"));
        if (RequireObjectField(item, "record_name").type != JsonValue::Type::String) {
            throw std::invalid_argument("record_name must be a string");
        }
        if (RequireObjectField(item, "content_name").type != JsonValue::Type::String) {
            throw std::invalid_argument("content_name must be a string");
        }
        const std::string record_name =
            RequireObjectField(item, "record_name").string_value;
        const std::string content_name =
            RequireObjectField(item, "content_name").string_value;
        if (record_name != record_id + ".json") {
            throw std::invalid_argument("version record_name does not match record_id");
        }
        if (content_name != record_id + ".data") {
            throw std::invalid_argument("version content_name does not match record_id");
        }
        if (!seen_record_ids.insert(record_id).second) {
            throw std::invalid_argument("duplicate version record_id");
        }

        VersionCatalogEntry entry{
            record_id,
            relative_path,
            parent_record_id,
            sha256,
            size,
            record_name,
            content_name,
        };
        catalog.entries_.push_back(entry);
    }

    // Case-insensitive collision check across entries and conflicts.
    std::map<std::wstring, std::wstring> folded;
    for (const auto& entry : catalog.entries_) {
        std::wstring key = entry.relative_path;
        for (auto& ch : key) {
            ch = static_cast<wchar_t>(std::towlower(ch));
        }
        const auto found = folded.find(key);
        if (found != folded.end() && found->second != entry.relative_path) {
            throw std::invalid_argument("versioned paths collide case-insensitively");
        }
        folded[key] = entry.relative_path;
    }

    for (const auto& item : conflicts_json.array_value) {
        RequireExactKeys(item, {"relative_path", "head_record_ids"});
        if (RequireObjectField(item, "relative_path").type != JsonValue::Type::String) {
            throw std::invalid_argument("conflict relative_path must be a string");
        }
        const std::wstring conflict_path =
            ValidateRelativePath(RequireObjectField(item, "relative_path").string_value);
        const std::vector<std::string> heads =
            RequireSha256Array(RequireObjectField(item, "head_record_ids"));
        if (heads.empty()) {
            throw std::invalid_argument("conflict must contain at least one head");
        }
        std::wstring key = conflict_path;
        for (auto& ch : key) {
            ch = static_cast<wchar_t>(std::towlower(ch));
        }
        const auto found = folded.find(key);
        if (found != folded.end()) {
            throw std::invalid_argument("conflict path collides with a healthy entry");
        }
        folded[key] = conflict_path;

        catalog.conflicts_.push_back(VersionCatalogConflict{conflict_path, heads});
    }

    catalog.nodes_ = BuildNodesForEntries(catalog.entries_);
    return catalog;
}

void VersionCatalog::UpsertEntry(const VersionCatalogEntry& entry) {
    if (!IsLowerHex64(entry.record_id) || !IsLowerHex64(entry.sha256)) {
        throw std::invalid_argument("published version record ids must be 64-hex");
    }
    if (entry.record_name != entry.record_id + ".json" ||
        entry.content_name != entry.record_id + ".data") {
        throw std::invalid_argument("published version names do not match record_id");
    }
    if (entry.parent_record_id.has_value() &&
        !IsLowerHex64(*entry.parent_record_id)) {
        throw std::invalid_argument("published parent_record_id must be 64-hex");
    }
    ValidateRelativePath(WideToUtf8(entry.relative_path));

    bool replaced = false;
    for (auto& existing : entries_) {
        if (existing.relative_path == entry.relative_path) {
            existing = entry;
            replaced = true;
            break;
        }
    }
    if (!replaced) {
        entries_.push_back(entry);
    }
    nodes_ = BuildNodesForEntries(entries_);
}

const std::vector<VersionCatalogNode>& VersionCatalog::nodes() const noexcept {
    return nodes_;
}

std::vector<VersionCatalogNode> VersionCatalog::ChildrenOf(
    const std::wstring& parent_relative_path) const {
    std::vector<VersionCatalogNode> result;
    for (const auto& node : nodes_) {
        const std::wstring parent = ParentPath(node.relative_path);
        if (parent == parent_relative_path) {
            result.push_back(node);
        }
    }
    std::sort(result.begin(), result.end(), [](const auto& left, const auto& right) {
        return left.relative_path < right.relative_path;
    });
    return result;
}

const VersionCatalogNode* VersionCatalog::FindByIdentity(
    const std::wstring& identity) const {
    for (const auto& node : nodes_) {
        if (node.decode_identity() == identity) {
            return &node;
        }
    }
    return nullptr;
}

std::optional<std::wstring> VersionCatalog::DecodeIdentity(
    const void* identity,
    std::size_t identity_length_bytes) {
    return DecodeIdentityBytes(identity, identity_length_bytes);
}

std::vector<std::uint8_t> VersionCatalog::EncodeIdentity(const std::wstring& value) {
    return ::anyshare::native_windows::EncodeIdentity(value);
}

const std::vector<VersionCatalogEntry>& VersionCatalog::entries() const noexcept {
    return entries_;
}

const std::vector<VersionCatalogConflict>& VersionCatalog::conflicts() const noexcept {
    return conflicts_;
}

std::string ComputeSha256Hex(const std::vector<std::uint8_t>& bytes) {
    return Sha256Hex(bytes);
}

std::vector<std::uint8_t> VersionCatalog::VerifyAndReadRange(
    const VersionCatalogEntry& entry,
    const std::vector<std::uint8_t>& bytes,
    std::uint64_t offset,
    std::uint64_t length) {
    if (bytes.size() != entry.size) {
        throw std::invalid_argument("version content length does not match its catalog entry");
    }
    if (Sha256Hex(bytes) != entry.sha256) {
        throw std::invalid_argument("version content SHA-256 does not match its catalog entry");
    }
    if (offset > bytes.size()) {
        throw std::invalid_argument("version read offset is out of range");
    }
    const std::uint64_t available = bytes.size() - offset;
    const std::uint64_t count = std::min(length, available);
    const auto first = bytes.begin() + static_cast<std::ptrdiff_t>(offset);
    return {first, first + static_cast<std::ptrdiff_t>(count)};
}

std::wstring VersionCatalogNode::decode_identity() const {
    const auto decoded = VersionCatalog::DecodeIdentity(identity.data(), identity.size());
    return decoded.value_or(std::wstring{});
}

NTSTATUS NtStatusForVersionedFailure(const VersionedBridgeErrorKind kind) {
    switch (kind) {
        case VersionedBridgeErrorKind::IntegrityMismatch:
            return STATUS_FILE_CORRUPT_ERROR;
        case VersionedBridgeErrorKind::NetworkOrProcessFailure:
        case VersionedBridgeErrorKind::Timeout:
            return STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE;
    }
    return STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE;
}

NTSTATUS NtStatusForVersionedFailure(const std::string_view message) {
    std::string lower(message);
    for (char& character : lower) {
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    }
    if (lower.find("sha") != std::string::npos ||
        lower.find("hash") != std::string::npos ||
        lower.find("length") != std::string::npos ||
        lower.find("size") != std::string::npos ||
        lower.find("corrupt") != std::string::npos ||
        lower.find("integrity") != std::string::npos) {
        return NtStatusForVersionedFailure(VersionedBridgeErrorKind::IntegrityMismatch);
    }
    if (lower.find("timeout") != std::string::npos ||
        lower.find("timed out") != std::string::npos) {
        return NtStatusForVersionedFailure(VersionedBridgeErrorKind::Timeout);
    }
    return NtStatusForVersionedFailure(VersionedBridgeErrorKind::NetworkOrProcessFailure);
}

std::vector<VersionedPlaceholderNode> BuildVersionedPlaceholderNodes(const VersionCatalog& catalog) {
    std::vector<VersionedPlaceholderNode> directories;
    std::vector<VersionedPlaceholderNode> files;
    for (const auto& node : catalog.nodes()) {
        VersionedPlaceholderNode placeholder;
        placeholder.kind = node.kind;
        placeholder.relative_path = node.relative_path;
        placeholder.identity = node.identity;
        placeholder.entry = node.entry;
        placeholder.size = node.entry.has_value() ? node.entry->size : 0;

        if (node.kind == VersionCatalogNodeKind::Directory) {
            directories.push_back(std::move(placeholder));
        } else {
            files.push_back(std::move(placeholder));
        }
    }

    std::vector<VersionedPlaceholderNode> result;
    result.reserve(directories.size() + files.size());
    for (auto& placeholder : directories) {
        result.push_back(std::move(placeholder));
    }
    for (auto& placeholder : files) {
        result.push_back(std::move(placeholder));
    }
    return result;
}

std::wstring BuildVersionedFileIdentityText(
    const std::string& record_id,
    const std::wstring& relative_path) {
    return std::wstring(kIdentityPrefix) + L"file|" +
           std::wstring(record_id.begin(), record_id.end()) +
           L"|" + relative_path;
}

}  // namespace anyshare::native_windows
