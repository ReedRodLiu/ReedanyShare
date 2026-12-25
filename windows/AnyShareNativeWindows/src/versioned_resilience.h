#pragma once

#include "versioned_bridge.h"
#include "versioned_catalog.h"

#include <chrono>
#include <filesystem>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace anyshare::native_windows {

constexpr std::chrono::milliseconds kVersionedCatalogRefreshInterval{30000};

[[nodiscard]] bool IsCatalogRefreshDue(
    std::chrono::steady_clock::time_point now,
    std::chrono::steady_clock::time_point last_attempt);

struct CatalogCacheLoadResult {
    bool found = false;
    bool valid = false;
    std::string payload;
    std::string error;
};

[[nodiscard]] std::filesystem::path ResolveVersionedCatalogCachePath(
    const VersionedBridgeConfig& config);
[[nodiscard]] std::filesystem::path ResolveVersionedUnsyncedStatePath(
    const VersionedBridgeConfig& config);
[[nodiscard]] std::filesystem::path ResolveVersionedConflictStatePath(
    const VersionedBridgeConfig& config);

[[nodiscard]] CatalogCacheLoadResult LoadCatalogCache(
    const std::filesystem::path& path);
[[nodiscard]] bool SaveCatalogCacheAtomic(
    const std::filesystem::path& path,
    std::string_view payload,
    std::string* error);

[[nodiscard]] std::string SerializeUnsyncedPaths(
    const std::set<std::wstring>& paths);
[[nodiscard]] std::set<std::wstring> ParseUnsyncedPaths(std::string_view json_utf8);
[[nodiscard]] bool SaveUnsyncedPathsAtomic(
    const std::filesystem::path& path,
    const std::set<std::wstring>& paths,
    std::string* error);
[[nodiscard]] std::set<std::wstring> LoadUnsyncedPaths(
    const std::filesystem::path& path);

void MergeRemoteCatalogPreservingLocal(
    VersionCatalog& remote,
    const VersionCatalog& current,
    const std::set<std::wstring>& protected_paths);

[[nodiscard]] std::wstring ConflictCopyRelativePath(
    const std::wstring& relative_path,
    std::string_view record_id);
[[nodiscard]] std::wstring ConflictNoticeRelativePath(
    const std::wstring& relative_path);
[[nodiscard]] bool IsReservedConflictPath(const std::wstring& relative_path);

[[nodiscard]] std::string BuildVersionedConflictNoticeText(
    const std::wstring& relative_path,
    const std::vector<std::string>& head_record_ids);

struct VersionedConflictCopy {
    std::string record_id;
    std::wstring relative_path;
    std::string sha256;
};

struct VersionedConflictRecord {
    std::wstring relative_path;
    std::vector<std::string> head_record_ids;
    std::vector<VersionedConflictCopy> copies;
    std::wstring notice_relative_path;
    std::string notice_sha256;
};

struct VersionedConflictState {
    std::vector<VersionedConflictRecord> conflicts;
};

[[nodiscard]] std::string SerializeVersionedConflictState(
    const VersionedConflictState& state);
[[nodiscard]] VersionedConflictState ParseVersionedConflictState(
    std::string_view json_utf8);
[[nodiscard]] bool SaveVersionedConflictStateAtomic(
    const std::filesystem::path& path,
    const VersionedConflictState& state,
    std::string* error);
[[nodiscard]] VersionedConflictState LoadVersionedConflictState(
    const std::filesystem::path& path);

enum class DehydrationAcknowledgement {
    Allow,
    DisallowMissingIdentity,
    DisallowProtectedPath,
};

[[nodiscard]] DehydrationAcknowledgement DecideDehydrationAcknowledgement(
    bool identity_present,
    bool protected_path);

enum class ExistingPlaceholderAction {
    Create,
    KeepExisting,
    IsolateIdentityMismatch,
};

[[nodiscard]] ExistingPlaceholderAction ClassifyExistingVersionedPlaceholder(
    bool path_exists,
    bool identity_matches);

[[nodiscard]] bool IsRetryableVersionedFetchFailure(
    std::string_view error,
    int attempt);

struct VersionedUninstallBlocker {
    std::wstring relative_path;
    std::wstring reason;
};

struct VersionedUninstallSafety {
    std::vector<VersionedUninstallBlocker> blockers;

    [[nodiscard]] bool safe() const noexcept {
        return blockers.empty();
    }
};

[[nodiscard]] VersionedUninstallSafety InspectVersionedUninstallSafety(
    const VersionedBridgeConfig& config,
    const std::filesystem::path& sync_root);
[[nodiscard]] std::string FormatVersionedUninstallSafety(
    const VersionedUninstallSafety& safety);

}  // namespace anyshare::native_windows
