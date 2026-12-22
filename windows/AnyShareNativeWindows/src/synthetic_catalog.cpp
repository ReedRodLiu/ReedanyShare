#include "synthetic_catalog.h"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace anyshare::native_windows {
namespace {

constexpr wchar_t kIdentityPrefix[] = L"anyShare|synthetic|";

std::vector<std::uint8_t> EncodeIdentity(const std::wstring& value) {
    std::vector<std::uint8_t> encoded;
    encoded.reserve((value.size() + 1) * sizeof(char16_t));
    for (const wchar_t code_unit : value) {
        if (code_unit < 0 || code_unit > 0xffff) {
            throw std::invalid_argument("synthetic identities must contain BMP characters");
        }
        const auto unit = static_cast<std::uint16_t>(code_unit);
        encoded.push_back(static_cast<std::uint8_t>(unit & 0xff));
        encoded.push_back(static_cast<std::uint8_t>((unit >> 8) & 0xff));
    }
    encoded.push_back(0);
    encoded.push_back(0);
    return encoded;
}

std::wstring IdentityForPath(const std::wstring& relative_path) {
    return std::wstring(kIdentityPrefix) + relative_path;
}

std::vector<std::uint8_t> Bytes(const char* text) {
    const auto* begin = reinterpret_cast<const std::uint8_t*>(text);
    const auto* end = begin + std::char_traits<char>::length(text);
    return {begin, end};
}

FixtureNode DirectoryNode(const std::wstring& relative_path) {
    return FixtureNode{
        relative_path,
        FixtureKind::Directory,
        {},
        EncodeIdentity(IdentityForPath(relative_path)),
    };
}

FixtureNode FileNode(const std::wstring& relative_path, const char* contents) {
    return FixtureNode{
        relative_path,
        FixtureKind::File,
        Bytes(contents),
        EncodeIdentity(IdentityForPath(relative_path)),
    };
}

}  // namespace

std::wstring FixtureNode::decode_identity() const {
    const auto decoded = DecodeFixtureIdentity(identity.data(), identity.size());
    return decoded.value_or(std::wstring{});
}

std::vector<FixtureNode> SyntheticFixtureCatalog() {
    return {
        DirectoryNode(L"Documents"),
        FileNode(
            L"Documents/welcome.txt",
            "Synthetic file from the native Windows Cloud Files prototype.\n"),
        DirectoryNode(L"Documents/Nested"),
        FileNode(
            L"Documents/Nested/sample.json",
            "{\"fixture\":\"nested-sample\",\"version\":1}\n"),
    };
}

std::optional<std::wstring> DecodeFixtureIdentity(
    const void* identity,
    const std::size_t identity_length_bytes) {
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
    return decoded;
}

const FixtureNode* FindFixtureByIdentity(const std::wstring& identity) {
    static const auto catalog = SyntheticFixtureCatalog();
    for (const auto& node : catalog) {
        if (node.decode_identity() == identity) {
            return &node;
        }
    }
    return nullptr;
}

std::vector<std::uint8_t> ReadFixtureRange(
    const FixtureNode& node,
    const std::uint64_t offset,
    const std::uint64_t length) {
    if (node.kind != FixtureKind::File || offset >= node.bytes.size() || length == 0) {
        return {};
    }

    const auto available = static_cast<std::uint64_t>(node.bytes.size() - offset);
    const auto count = std::min<std::uint64_t>(length, available);
    const auto first = node.bytes.begin() + static_cast<std::ptrdiff_t>(offset);
    return {first, first + static_cast<std::ptrdiff_t>(count)};
}

}  // namespace anyshare::native_windows
