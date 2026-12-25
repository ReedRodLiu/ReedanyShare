#pragma once

#include "versioned_bridge.h"
#include "versioned_catalog.h"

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

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace anyshare::native_windows {

[[nodiscard]] std::filesystem::path SyntheticMasterPath();
[[nodiscard]] std::filesystem::path SyntheticSyncRootPath();

int RunSyntheticProvider();
int UnregisterSyntheticProvider();
int RunVersionedProvider(
    const VersionedBridgeConfig& config,
    const std::filesystem::path& sync_root);
int UnregisterVersionedProvider(
    const VersionedBridgeConfig& config,
    const std::filesystem::path& sync_root,
    bool preflight_only);

}  // namespace anyshare::native_windows
