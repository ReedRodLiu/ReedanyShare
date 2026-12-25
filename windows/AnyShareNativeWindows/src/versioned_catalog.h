#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_NO_STATUS
#define WIN32_NO_STATUS
#endif
#include <Windows.h>
#include <winternl.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace anyshare::native_windows {

enum class VersionedBridgeErrorKind {
    IntegrityMismatch,
    NetworkOrProcessFailure,
    Timeout,
};

struct VersionCatalogEntry {
    std::string record_id;
    std::wstring relative_path;
    std::optional<std::string> parent_record_id;
    std::string sha256;
    std::uint64_t size = 0;
    std::string record_name;
    std::string content_name;
};

struct VersionCatalogConflict {
    std::wstring relative_path;
    std::vector<std::string> head_record_ids;
};

enum class VersionCatalogNodeKind {
    Directory,
    File,
};

struct VersionedPlaceholderNode {
    VersionCatalogNodeKind kind = VersionCatalogNodeKind::Directory;
    std::wstring relative_path;
    std::vector<std::uint8_t> identity;
    std::uint64_t size = 0;
    std::optional<VersionCatalogEntry> entry;
};

struct VersionCatalogNode {
    VersionCatalogNodeKind kind = VersionCatalogNodeKind::Directory;
    std::wstring relative_path;
    std::optional<VersionCatalogEntry> entry;
    std::vector<std::uint8_t> identity;

    [[nodiscard]] std::wstring decode_identity() const;
};

[[nodiscard]] bool IsTempSavePath(const std::wstring& relative_path);
[[nodiscard]] VersionCatalogEntry ParsePublishedVersionRecord(std::string_view json_utf8);
[[nodiscard]] std::string ComputeSha256Hex(const std::vector<std::uint8_t>& bytes);

class VersionCatalog {
public:
    [[nodiscard]] static VersionCatalog Parse(std::string_view json_utf8);

    void UpsertEntry(const VersionCatalogEntry& entry);

    [[nodiscard]] const std::vector<VersionCatalogNode>& nodes() const noexcept;
    [[nodiscard]] std::vector<VersionCatalogNode> ChildrenOf(
        const std::wstring& parent_relative_path) const;
    [[nodiscard]] const VersionCatalogNode* FindByIdentity(
        const std::wstring& identity) const;
    [[nodiscard]] static std::optional<std::wstring> DecodeIdentity(
        const void* identity,
        std::size_t identity_length_bytes);
    [[nodiscard]] static std::vector<std::uint8_t> EncodeIdentity(
        const std::wstring& value);

    [[nodiscard]] const std::vector<VersionCatalogEntry>& entries() const noexcept;
    [[nodiscard]] const std::vector<VersionCatalogConflict>& conflicts() const noexcept;

    [[nodiscard]] static std::vector<std::uint8_t> VerifyAndReadRange(
        const VersionCatalogEntry& entry,
        const std::vector<std::uint8_t>& bytes,
        std::uint64_t offset,
        std::uint64_t length);

private:
    std::vector<VersionCatalogNode> nodes_;
    std::vector<VersionCatalogEntry> entries_;
    std::vector<VersionCatalogConflict> conflicts_;
};

[[nodiscard]] std::wstring BuildVersionedFileIdentityText(
    const std::string& record_id,
    const std::wstring& relative_path);
[[nodiscard]] NTSTATUS NtStatusForVersionedFailure(VersionedBridgeErrorKind kind);
[[nodiscard]] NTSTATUS NtStatusForVersionedFailure(std::string_view message);

[[nodiscard]] std::vector<VersionedPlaceholderNode> BuildVersionedPlaceholderNodes(
    const VersionCatalog& catalog);

}  // namespace anyshare::native_windows
