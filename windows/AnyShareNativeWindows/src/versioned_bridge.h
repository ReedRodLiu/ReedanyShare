#pragma once

#include "versioned_catalog.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace anyshare::native_windows {

struct VersionedBridgeConfig {
    std::filesystem::path python_executable = L"python.exe";
    std::filesystem::path working_directory;
    std::filesystem::path local_version_root;
    std::filesystem::path config_path;
    std::chrono::milliseconds timeout{30000};
};

struct VersionedBridgeProcessResult {
    std::uint32_t exit_code = 0;
    std::string stdout_utf8;
    std::string stderr_utf8;
    bool timed_out = false;
};

class VersionedBridge {
public:
    explicit VersionedBridge(VersionedBridgeConfig config = {});

    [[nodiscard]] const VersionedBridgeConfig& config() const noexcept;

    [[nodiscard]] VersionCatalog FetchCatalog(std::string* raw_payload = nullptr) const;
    [[nodiscard]] std::vector<std::uint8_t> FetchVerifiedBytes(
        const VersionCatalogEntry& entry,
        const std::filesystem::path& temp_directory) const;
    [[nodiscard]] std::vector<std::uint8_t> FetchVerifiedRecord(
        const std::string& record_id,
        const std::filesystem::path& temp_directory) const;
    [[nodiscard]] VersionCatalogEntry PublishFile(
        const std::wstring& relative_path,
        const std::filesystem::path& input_path,
        const std::optional<std::string>& parent_record_id) const;

    [[nodiscard]] static VersionedBridgeProcessResult RunProcess(
        const std::filesystem::path& executable,
        const std::vector<std::wstring>& arguments,
        const std::filesystem::path& working_directory,
        std::chrono::milliseconds timeout);

private:
    static std::vector<std::uint8_t> ReadFile(const std::filesystem::path& path);
    static std::wstring QuoteArgument(const std::wstring& argument);

    VersionedBridgeConfig config_;
};

}  // namespace anyshare::native_windows
