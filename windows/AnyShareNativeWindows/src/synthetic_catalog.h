#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace anyshare::native_windows {

enum class FixtureKind {
    Directory,
    File,
};

struct FixtureNode {
    std::wstring relative_path;
    FixtureKind kind;
    std::vector<std::uint8_t> bytes;
    std::vector<std::uint8_t> identity;

    [[nodiscard]] std::wstring decode_identity() const;
};

[[nodiscard]] std::vector<FixtureNode> SyntheticFixtureCatalog();
[[nodiscard]] const FixtureNode* FindFixtureByIdentity(const std::wstring& identity);
[[nodiscard]] std::optional<std::wstring> DecodeFixtureIdentity(
    const void* identity,
    std::size_t identity_length_bytes);
[[nodiscard]] std::vector<std::uint8_t> ReadFixtureRange(
    const FixtureNode& node,
    std::uint64_t offset,
    std::uint64_t length);

}  // namespace anyshare::native_windows
