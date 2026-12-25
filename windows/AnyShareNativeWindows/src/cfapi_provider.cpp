#include "cfapi_provider.h"

#include "pin_operation_policy.h"
#include "synthetic_catalog.h"
#include "versioned_bridge.h"
#include "versioned_catalog.h"
#include "versioned_resilience.h"

#define WIN32_NO_STATUS
#include <Windows.h>
#undef WIN32_NO_STATUS
#include <winternl.h>
#include <ntstatus.h>
#include <appmodel.h>
#include <cfapi.h>
#include <knownfolders.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>

#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Storage.Provider.h>
#include <winrt/Windows.Storage.h>

#include <algorithm>
#include <cctype>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace anyshare::native_windows {
namespace {

constexpr wchar_t kProviderName[] = L"AnyShare Native Windows Synthetic";
constexpr wchar_t kProviderVersion[] = L"0.1.0";
constexpr wchar_t kSyntheticRootIdentity[] = L"anyShare-native-windows-synthetic-v1";
constexpr wchar_t kSyncRootIdPrefix[] = L"AnyShareNativeWindowsSynthetic";
constexpr wchar_t kSyncRootIdAccount[] = L"CloudRoot";
constexpr wchar_t kAppDirectoryName[] = L"AnyShareNativeWindowsSynthetic";
constexpr wchar_t kSyncRootDirectoryName[] = L"CloudRoot";
constexpr wchar_t kPackageName[] = L"AnyShareNativeWindowsSynthetic";
constexpr wchar_t kPackagePublisher[] = L"CN=AnyShareNativeWindowsSynthetic";
constexpr winrt::guid kProviderId = {
    0xbc1f26f8,
    0x9be4,
    0x4c65,
    {0x9f, 0x91, 0xd2, 0x29, 0x8a, 0x5d, 0x3f, 0x75},
};
constexpr LONGLONG kEndOfFile = -1;
constexpr DWORD kPinPollMilliseconds = 250;
constexpr DWORD kPinReapMilliseconds = 5000;
constexpr int kPinOperationMaxAttempts = 3;
constexpr DWORD kPublishPollMilliseconds = 250;

#define ASNW_FIELD_SIZE(type, field) (sizeof((static_cast<type*>(nullptr))->field))
#define ASNW_SIZE_OF_OP_PARAM(field) \
    (FIELD_OFFSET(CF_OPERATION_PARAMETERS, field) + ASNW_FIELD_SIZE(CF_OPERATION_PARAMETERS, field))

class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE handle) : handle_(handle) {}
    ~UniqueHandle() {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = INVALID_HANDLE_VALUE;
    }

    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
                CloseHandle(handle_);
            }
            handle_ = other.handle_;
            other.handle_ = INVALID_HANDLE_VALUE;
        }
        return *this;
    }

    [[nodiscard]] HANDLE get() const { return handle_; }
    [[nodiscard]] bool valid() const { return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE; }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

class UniqueCfHandle {
public:
    UniqueCfHandle() = default;
    explicit UniqueCfHandle(HANDLE handle) : handle_(handle) {}
    ~UniqueCfHandle() {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            CfCloseHandle(handle_);
        }
    }

    UniqueCfHandle(const UniqueCfHandle&) = delete;
    UniqueCfHandle& operator=(const UniqueCfHandle&) = delete;

    UniqueCfHandle(UniqueCfHandle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = INVALID_HANDLE_VALUE;
    }

    UniqueCfHandle& operator=(UniqueCfHandle&& other) noexcept {
        if (this != &other) {
            if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
                CfCloseHandle(handle_);
            }
            handle_ = other.handle_;
            other.handle_ = INVALID_HANDLE_VALUE;
        }
        return *this;
    }

    [[nodiscard]] HANDLE get() const { return handle_; }
    [[nodiscard]] bool valid() const { return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE; }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

class ReferencedWin32Handle {
public:
    explicit ReferencedWin32Handle(const HANDLE protected_handle)
        : protected_handle_(protected_handle) {
        if (protected_handle_ != nullptr && protected_handle_ != INVALID_HANDLE_VALUE &&
            CfReferenceProtectedHandle(protected_handle_)) {
            referenced_ = true;
            win32_handle_ = CfGetWin32HandleFromProtectedHandle(protected_handle_);
        }
    }

    ~ReferencedWin32Handle() {
        if (referenced_) {
            CfReleaseProtectedHandle(protected_handle_);
        }
    }

    ReferencedWin32Handle(const ReferencedWin32Handle&) = delete;
    ReferencedWin32Handle& operator=(const ReferencedWin32Handle&) = delete;

    [[nodiscard]] HANDLE get() const { return valid() ? win32_handle_ : INVALID_HANDLE_VALUE; }
    [[nodiscard]] bool valid() const {
        return referenced_ && win32_handle_ != nullptr && win32_handle_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE protected_handle_ = INVALID_HANDLE_VALUE;
    HANDLE win32_handle_ = INVALID_HANDLE_VALUE;
    bool referenced_ = false;
};

std::wstring CurrentUserSid() {
    HANDLE raw_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
        throw std::runtime_error("Could not open the current process token");
    }
    UniqueHandle token(raw_token);

    DWORD required = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &required);
    if (required == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        throw std::runtime_error("Could not size the current user token information");
    }
    std::vector<std::uint8_t> buffer(required);
    if (!GetTokenInformation(token.get(), TokenUser, buffer.data(), required, &required)) {
        throw std::runtime_error("Could not read the current user token information");
    }

    const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
    LPWSTR raw_sid = nullptr;
    if (!ConvertSidToStringSidW(user->User.Sid, &raw_sid)) {
        throw std::runtime_error("Could not format the current user security identifier");
    }
    std::wstring sid(raw_sid);
    LocalFree(raw_sid);
    return sid;
}

std::wstring GetSyncRootId() {
    return std::wstring(kSyncRootIdPrefix) + L"!" + CurrentUserSid() + L"!" +
           kSyncRootIdAccount;
}

std::wstring CurrentPackageFamilyName() {
    UINT32 length = 0;
    LONG result = GetCurrentPackageFamilyName(&length, nullptr);
    if (result != ERROR_INSUFFICIENT_BUFFER || length == 0) {
        throw std::runtime_error("Could not size the provider's Windows package family name");
    }

    std::vector<wchar_t> buffer(length);
    result = GetCurrentPackageFamilyName(&length, buffer.data());
    if (result != ERROR_SUCCESS) {
        throw std::runtime_error("Could not read the provider's Windows package family name");
    }
    return std::wstring(buffer.data());
}

std::wstring ExpectedPackageFamilyName() {
    PACKAGE_ID package_id{};
    package_id.name = const_cast<PWSTR>(kPackageName);
    package_id.publisher = const_cast<PWSTR>(kPackagePublisher);

    UINT32 length = 0;
    LONG result = PackageFamilyNameFromId(&package_id, &length, nullptr);
    if (result != ERROR_INSUFFICIENT_BUFFER || length == 0) {
        throw std::runtime_error("Could not size the expected Windows package family name");
    }

    std::vector<wchar_t> buffer(length);
    result = PackageFamilyNameFromId(&package_id, &length, buffer.data());
    if (result != ERROR_SUCCESS) {
        throw std::runtime_error("Could not compute the expected Windows package family name");
    }
    return std::wstring(buffer.data());
}

void RequirePackageIdentity() {
    UINT32 package_full_name_length = 0;
    const LONG result = GetCurrentPackageFullName(&package_full_name_length, nullptr);
    if (result == APPMODEL_ERROR_NO_PACKAGE) {
        throw std::runtime_error(
            "The provider must be launched from the registered development package so Windows Shell can identify it");
    }
    if (result != ERROR_INSUFFICIENT_BUFFER) {
        throw std::runtime_error("Could not query the provider's Windows package identity");
    }

    const auto current_family = CurrentPackageFamilyName();
    const auto expected_family = ExpectedPackageFamilyName();
    if (_wcsicmp(current_family.c_str(), expected_family.c_str()) != 0) {
        throw std::runtime_error(
            "The provider is running under an unexpected Windows package family");
    }
}

std::wstring HResultText(const HRESULT result) {
    wchar_t* message = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                        FORMAT_MESSAGE_IGNORE_INSERTS;
    const DWORD length = FormatMessageW(
        flags,
        nullptr,
        static_cast<DWORD>(result),
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPWSTR>(&message),
        0,
        nullptr);
    std::wstring text = length == 0 ? L"unknown error" : std::wstring(message, length);
    if (message != nullptr) {
        LocalFree(message);
    }
    while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n' || text.back() == L' ')) {
        text.pop_back();
    }

    wchar_t code[16]{};
    swprintf_s(code, L"0x%08X", static_cast<unsigned int>(result));
    return std::wstring(code) + L" (" + text + L")";
}

LARGE_INTEGER LargeInteger(const LONGLONG value) {
    LARGE_INTEGER result{};
    result.QuadPart = value;
    return result;
}

LARGE_INTEGER SyntheticFileTime() {
    SYSTEMTIME system_time{};
    system_time.wYear = 2026;
    system_time.wMonth = 1;
    system_time.wDay = 1;
    system_time.wHour = 0;
    system_time.wMinute = 0;
    system_time.wSecond = 0;
    FILETIME file_time{};
    if (!SystemTimeToFileTime(&system_time, &file_time)) {
        throw std::runtime_error("Could not create synthetic fixture timestamp");
    }
    LARGE_INTEGER result{};
    result.LowPart = file_time.dwLowDateTime;
    result.HighPart = static_cast<LONG>(file_time.dwHighDateTime);
    return result;
}

std::wstring ReplaceRelativeSeparators(std::wstring value) {
    std::replace(value.begin(), value.end(), L'/', L'\\');
    return value;
}

bool PathExists(const std::filesystem::path& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

UniqueHandle OpenMetadataHandle(const std::filesystem::path& path) {
    return UniqueHandle(CreateFileW(
        path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr));
}

bool PlaceholderIdentityMatches(
    const std::filesystem::path& path,
    const std::vector<std::uint8_t>& expected_identity) {
    UniqueHandle handle = OpenMetadataHandle(path);
    if (!handle.valid()) {
        return false;
    }

    std::vector<std::uint8_t> buffer(
        sizeof(CF_PLACEHOLDER_BASIC_INFO) + CF_PLACEHOLDER_MAX_FILE_IDENTITY_LENGTH);
    DWORD returned = 0;
    const HRESULT result = CfGetPlaceholderInfo(
        handle.get(),
        CF_PLACEHOLDER_INFO_BASIC,
        buffer.data(),
        static_cast<DWORD>(buffer.size()),
        &returned);
    if (FAILED(result) || returned < offsetof(CF_PLACEHOLDER_BASIC_INFO, FileIdentity)) {
        return false;
    }

    const auto* info = reinterpret_cast<const CF_PLACEHOLDER_BASIC_INFO*>(buffer.data());
    if (info->FileIdentityLength != expected_identity.size() ||
        info->FileIdentityLength > CF_PLACEHOLDER_MAX_FILE_IDENTITY_LENGTH) {
        return false;
    }
    return std::equal(
        expected_identity.begin(),
        expected_identity.end(),
        info->FileIdentity);
}

void AssertExpectedChildren(
    const std::filesystem::path& directory,
    std::vector<std::wstring> expected_names) {
    std::vector<std::wstring> actual_names;
    std::error_code error;
    for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
        actual_names.push_back(entry.path().filename().wstring());
    }
    if (error) {
        throw std::runtime_error("Could not enumerate the fixed synthetic directory");
    }

    std::sort(actual_names.begin(), actual_names.end());
    std::sort(expected_names.begin(), expected_names.end());
    if (actual_names != expected_names) {
        throw std::runtime_error(
            "The fixed synthetic root contains unexpected entries; refusing to register or modify it");
    }
}

void ValidateExistingSyntheticNames(const std::filesystem::path& root) {
    AssertExpectedChildren(root, {L"Documents"});
    AssertExpectedChildren(root / L"Documents", {L"Nested", L"welcome.txt"});
    AssertExpectedChildren(root / L"Documents" / L"Nested", {L"sample.json"});
}

void ValidateExistingSyntheticTree(const std::filesystem::path& root) {
    ValidateExistingSyntheticNames(root);

    for (const auto& node : SyntheticFixtureCatalog()) {
        const auto path = root / ReplaceRelativeSeparators(node.relative_path);
        if (!PlaceholderIdentityMatches(path, node.identity)) {
            throw std::runtime_error(
                "The fixed synthetic root contains a non-placeholder or mismatched file; refusing to modify it");
        }
    }
}

bool DirectoryIsEmpty(const std::filesystem::path& directory) {
    std::error_code error;
    const auto iterator = std::filesystem::directory_iterator(directory, error);
    if (error) {
        throw std::runtime_error("Could not inspect the fixed synthetic root");
    }
    return iterator == std::filesystem::directory_iterator{};
}

void RequireNtfs(const std::filesystem::path& root) {
    wchar_t volume_root[MAX_PATH + 1]{};
    if (!GetVolumePathNameW(root.c_str(), volume_root, MAX_PATH + 1)) {
        throw std::runtime_error("Could not resolve the fixed synthetic root volume");
    }

    wchar_t file_system[32]{};
    if (!GetVolumeInformationW(
            volume_root,
            nullptr,
            0,
            nullptr,
            nullptr,
            nullptr,
            file_system,
            static_cast<DWORD>(std::size(file_system)))) {
        throw std::runtime_error("Could not query the fixed synthetic root file system");
    }
    if (_wcsicmp(file_system, L"NTFS") != 0) {
        throw std::runtime_error("Cloud Files placeholders require an NTFS volume");
    }
}

std::filesystem::path EnsureSafeSyntheticRoot() {
    const auto master = SyntheticMasterPath();
    const auto root = SyntheticSyncRootPath();

    if (std::filesystem::exists(master) && std::filesystem::is_symlink(master)) {
        throw std::runtime_error("Refusing to use a symlinked synthetic application directory");
    }
    std::filesystem::create_directories(master);
    if (std::filesystem::exists(root) && std::filesystem::is_symlink(root)) {
        throw std::runtime_error("Refusing to use a symlinked synthetic sync root");
    }
    std::filesystem::create_directories(root);

    const auto canonical_master = std::filesystem::weakly_canonical(master);
    const auto canonical_root = std::filesystem::weakly_canonical(root);
    if (canonical_root != canonical_master / L"CloudRoot") {
        throw std::runtime_error("The synthetic sync root resolved outside its fixed location");
    }
    RequireNtfs(canonical_root);
    return canonical_root;
}

void ApplyPlaceholder(
    const std::filesystem::path& root,
    const FixtureNode& node) {
    const std::wstring normalized = ReplaceRelativeSeparators(node.relative_path);
    const auto separator = normalized.find_last_of(L'\\');
    const std::wstring parent_relative =
        separator == std::wstring::npos ? std::wstring{} : normalized.substr(0, separator);
    const std::wstring file_name =
        separator == std::wstring::npos ? normalized : normalized.substr(separator + 1);
    const auto parent = root / parent_relative;
    const auto full_path = root / normalized;

    if (PathExists(full_path)) {
        if (!PlaceholderIdentityMatches(full_path, node.identity)) {
            throw std::runtime_error("An existing synthetic fixture is not the expected placeholder");
        }
        return;
    }

    const LARGE_INTEGER timestamp = SyntheticFileTime();
    CF_PLACEHOLDER_CREATE_INFO entry{};
    entry.RelativeFileName = file_name.c_str();
    entry.FsMetadata.BasicInfo.FileAttributes =
        node.kind == FixtureKind::Directory
            ? FILE_ATTRIBUTE_DIRECTORY
            : FILE_ATTRIBUTE_ARCHIVE;
    entry.FsMetadata.BasicInfo.CreationTime = timestamp;
    entry.FsMetadata.BasicInfo.LastAccessTime = timestamp;
    entry.FsMetadata.BasicInfo.LastWriteTime = timestamp;
    entry.FsMetadata.BasicInfo.ChangeTime = timestamp;
    entry.FsMetadata.FileSize = LargeInteger(
        node.kind == FixtureKind::Directory ? 0 : static_cast<LONGLONG>(node.bytes.size()));
    entry.FileIdentity = const_cast<std::uint8_t*>(node.identity.data());
    entry.FileIdentityLength = static_cast<DWORD>(node.identity.size());
    entry.Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
    if (node.kind == FixtureKind::Directory) {
        entry.Flags = static_cast<CF_PLACEHOLDER_CREATE_FLAGS>(
            entry.Flags | CF_PLACEHOLDER_CREATE_FLAG_DISABLE_ON_DEMAND_POPULATION);
    }

    DWORD processed = 0;
    const HRESULT result = CfCreatePlaceholders(
        parent.c_str(),
        &entry,
        1,
        CF_CREATE_FLAG_STOP_ON_ERROR,
        &processed);
    if (FAILED(result) || processed != 1 || FAILED(entry.Result)) {
        throw std::runtime_error("Could not create a synthetic Cloud Files placeholder");
    }
    if (!PlaceholderIdentityMatches(full_path, node.identity)) {
        throw std::runtime_error("A newly created placeholder could not be verified");
    }
}

bool RunPinStateMonitorPaths(
    const std::filesystem::path& root,
    const std::vector<std::wstring>& file_relative_paths,
    const std::atomic_bool& stopping,
    const HANDLE stop_event,
    const std::function<bool(const std::wstring&)>& can_dehydrate = {},
    const std::function<std::vector<std::wstring>()>& refresh_paths = {}) {
    enum class PinAction {
        None,
        Hydrate,
        Dehydrate,
    };
    struct PinRequestState {
        PinAction action = PinAction::None;
        int failed_attempts = 0;
        bool completed = false;
    };
    struct PinOverlappedOperation {
        UniqueCfHandle handle;
        UniqueHandle completion_event;
        OVERLAPPED overlapped{};
    };
    std::map<std::wstring, PinRequestState> request_states;

    const auto cancel_pending_operation = [](PinOverlappedOperation& operation) {
        ReferencedWin32Handle win32_handle(operation.handle.get());
        if (!win32_handle.valid()) {
            std::wcerr << L"Could not reference the protected pin handle for cancellation.\n";
            return false;
        }
        if (!CancelIoEx(win32_handle.get(), &operation.overlapped)) {
            const DWORD cancel_error = GetLastError();
            if (cancel_error != ERROR_NOT_FOUND) {
                std::wcerr << L"Could not cancel the pin operation: "
                           << HResultText(HRESULT_FROM_WIN32(cancel_error)) << L'\n';
            }
        }
        return true;
    };

    const auto reap_operation =
        [](PinOverlappedOperation& operation) -> std::optional<HRESULT> {
        ReferencedWin32Handle win32_handle(operation.handle.get());
        if (!win32_handle.valid()) {
            std::wcerr << L"Could not reference the protected pin handle for completion.\n";
            return std::nullopt;
        }
        DWORD bytes_transferred = 0;
        if (!GetOverlappedResult(
                win32_handle.get(),
                &operation.overlapped,
                &bytes_transferred,
                FALSE)) {
            const DWORD completion_error = GetLastError();
            if (completion_error == ERROR_IO_PENDING ||
                completion_error == ERROR_IO_INCOMPLETE) {
                return std::nullopt;
            }
            return HRESULT_FROM_WIN32(completion_error);
        }
        return S_OK;
    };

    while (!stopping.load()) {
        const DWORD stop_result = WaitForSingleObject(stop_event, 0);
        if (stop_result == WAIT_OBJECT_0) {
            break;
        }
        if (stop_result == WAIT_FAILED) {
            std::wcerr << L"Could not inspect the pin stop event: "
                       << HResultText(HRESULT_FROM_WIN32(GetLastError())) << L'\n';
            return false;
        }

        const std::vector<std::wstring> active_paths =
            refresh_paths ? refresh_paths() : file_relative_paths;
        for (const auto& relative_path : active_paths) {
            const auto path = root / ReplaceRelativeSeparators(relative_path);
            const DWORD attributes = GetFileAttributesW(path.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES) {
                continue;
            }

            const bool hydrated = (attributes & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) == 0;
            const bool pinned = (attributes & FILE_ATTRIBUTE_PINNED) != 0;
            const bool unpinned = (attributes & FILE_ATTRIBUTE_UNPINNED) != 0;

            const PinAction desired_action =
                pinned && !hydrated
                    ? PinAction::Hydrate
                    : unpinned && hydrated ? PinAction::Dehydrate : PinAction::None;
            if (desired_action == PinAction::None) {
                request_states.erase(path.wstring());
                continue;
            }

            if (desired_action == PinAction::Dehydrate && can_dehydrate &&
                !can_dehydrate(relative_path)) {
                request_states.erase(path.wstring());
                std::wcout << L"Skipped dehydration (unsynced/protected): "
                           << relative_path << L'\n' << std::flush;
                continue;
            }

            auto& request = request_states[path.wstring()];
            if (request.action != desired_action) {
                request = PinRequestState{desired_action, 0, false};
            }
            if (request.completed || request.failed_attempts >= kPinOperationMaxAttempts) {
                continue;
            }

            auto operation = std::make_unique<PinOverlappedOperation>();
            const CF_OPEN_FILE_FLAGS open_flags =
                PinOpenModeFor(desired_action == PinAction::Dehydrate) ==
                        PinOpenMode::ExclusiveOplock
                    ? CF_OPEN_FILE_FLAG_EXCLUSIVE
                    : CF_OPEN_FILE_FLAG_NONE;
            HANDLE protected_handle = INVALID_HANDLE_VALUE;
            const HRESULT open_result =
                CfOpenFileWithOplock(path.c_str(), open_flags, &protected_handle);
            operation->handle = UniqueCfHandle(protected_handle);
            if (!operation->handle.valid()) {
                ++request.failed_attempts;
                std::wcerr << L"Could not open " << path.wstring() << L" for a pin operation ("
                           << request.failed_attempts << L'/' << kPinOperationMaxAttempts
                           << L"): " << HResultText(open_result) << L'\n';
                continue;
            }

            operation->completion_event = UniqueHandle(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            if (!operation->completion_event.valid()) {
                ++request.failed_attempts;
                const HRESULT result = HRESULT_FROM_WIN32(GetLastError());
                std::wcerr << L"Could not create a pin completion event for " << path.wstring()
                           << L" (" << request.failed_attempts << L'/'
                           << kPinOperationMaxAttempts << L"): " << HResultText(result) << L'\n';
                continue;
            }

            operation->overlapped.hEvent = operation->completion_event.get();
            HRESULT pin_result = E_FAIL;
            if (desired_action == PinAction::Hydrate) {
                pin_result = CfHydratePlaceholder(
                    operation->handle.get(),
                    LargeInteger(0),
                    LargeInteger(kEndOfFile),
                    CF_HYDRATE_FLAG_NONE,
                    &operation->overlapped);
            } else {
                pin_result = CfDehydratePlaceholder(
                    operation->handle.get(),
                    LargeInteger(0),
                    LargeInteger(kEndOfFile),
                    CF_DEHYDRATE_FLAG_NONE,
                    &operation->overlapped);
            }

            if (pin_result == HRESULT_FROM_WIN32(ERROR_IO_PENDING)) {
                DWORD wait_result = WAIT_TIMEOUT;
                while (wait_result == WAIT_TIMEOUT && !stopping.load()) {
                    const HANDLE wait_handles[] = {operation->completion_event.get(), stop_event};
                    wait_result = WaitForMultipleObjects(
                        static_cast<DWORD>(std::size(wait_handles)),
                        wait_handles,
                        FALSE,
                        kPinPollMilliseconds);
                }

                const bool stop_requested =
                    stopping.load() || wait_result == WAIT_OBJECT_0 + 1;
                const PinWaitEvent wait_event =
                    wait_result == WAIT_OBJECT_0
                        ? PinWaitEvent::Completion
                        : stop_requested ? PinWaitEvent::StopRequested
                                         : PinWaitEvent::SystemError;
                std::optional<HRESULT> settled_result;
                if (wait_event == PinWaitEvent::Completion) {
                    settled_result = reap_operation(*operation);
                } else {
                    if (wait_result == WAIT_FAILED) {
                        std::wcerr << L"Could not wait for the pin operation for "
                                   << path.wstring() << L": "
                                   << HResultText(HRESULT_FROM_WIN32(GetLastError())) << L'\n';
                    }
                    cancel_pending_operation(*operation);
                    const DWORD cancel_wait = WaitForSingleObject(
                        operation->completion_event.get(),
                        kPinReapMilliseconds);
                    if (cancel_wait == WAIT_FAILED) {
                        std::wcerr << L"Could not wait for cancellation of the pin operation for "
                                   << path.wstring() << L": "
                                   << HResultText(HRESULT_FROM_WIN32(GetLastError())) << L'\n';
                    }
                    settled_result = reap_operation(*operation);
                }

                const PinWaitOutcome outcome = DecidePinWaitOutcome(
                    wait_event,
                    settled_result.has_value(),
                    stop_requested);
                if (outcome == PinWaitOutcome::StopWithPendingResources) {
                    std::wcerr << L"Could not reap the pin operation for " << path.wstring()
                               << L". Refusing to free pending OVERLAPPED resources.\n";
                    operation.release();
                    return false;
                }
                if (outcome == PinWaitOutcome::StopAfterError) {
                    return false;
                }
                if (outcome == PinWaitOutcome::StopCleanly) {
                    return true;
                }
                if (outcome == PinWaitOutcome::Continue) {
                    pin_result = *settled_result;
                }
            }

            if (SUCCEEDED(pin_result)) {
                request.completed = true;
                if (desired_action == PinAction::Hydrate) {
                    std::wcout << L"Kept on device: " << path.wstring() << L'\n' << std::flush;
                } else {
                    std::wcout << L"Released local content: " << path.wstring() << L'\n' << std::flush;
                }
                continue;
            }

            ++request.failed_attempts;
            if (desired_action == PinAction::Hydrate) {
                std::wcerr << L"Could not honor keep-on-device for " << path.wstring()
                           << L" (" << request.failed_attempts << L'/'
                           << kPinOperationMaxAttempts << L"): " << HResultText(pin_result) << L'\n';
            } else {
                std::wcerr << L"Could not release local content for " << path.wstring()
                           << L" (" << request.failed_attempts << L'/'
                           << kPinOperationMaxAttempts << L"): " << HResultText(pin_result) << L'\n';
            }
        }
        const DWORD poll_result = WaitForSingleObject(stop_event, kPinPollMilliseconds);
        if (poll_result == WAIT_OBJECT_0) {
            break;
        }
        if (poll_result == WAIT_FAILED) {
            std::wcerr << L"Could not wait on the pin stop event: "
                       << HResultText(HRESULT_FROM_WIN32(GetLastError())) << L'\n';
            return false;
        }
    }
    return true;
}

bool RunPinStateMonitor(
    const std::filesystem::path& root,
    const std::atomic_bool& stopping,
    const HANDLE stop_event) {
    std::vector<std::wstring> file_relative_paths;
    for (const auto& node : SyntheticFixtureCatalog()) {
        if (node.kind == FixtureKind::File) {
            file_relative_paths.push_back(node.relative_path);
        }
    }
    return RunPinStateMonitorPaths(root, file_relative_paths, stopping, stop_event);
}

class ProviderRuntime {
public:
    ProviderRuntime() = default;
    ~ProviderRuntime() = default;

    int Run() {
        active_ = this;
        SetConsoleCtrlHandler(&ProviderRuntime::ConsoleControlHandler, TRUE);

        try {
            root_ = EnsureSafeSyntheticRoot();
            std::wcout << L"Synthetic sync root: " << root_.wstring() << L'\n';

            const bool reusing_existing = !DirectoryIsEmpty(root_);
            if (reusing_existing) {
                ValidateExistingSyntheticNames(root_);
                std::wcout << L"Reusing the fixed synthetic tree after checking its names.\n";
            } else {
                std::wcout << L"Preparing a fresh synthetic root.\n";
            }

            CF_PLATFORM_INFO platform_info{};
            const HRESULT platform_result = CfGetPlatformInfo(&platform_info);
            if (FAILED(platform_result)) {
                throw std::runtime_error("CfGetPlatformInfo failed");
            }
            std::wcout << L"Cloud Files platform: build=" << platform_info.BuildNumber
                       << L", integration=0x" << std::hex << platform_info.IntegrationNumber
                       << std::dec << L'\n';

            RegisterSyncRoot();
            ConnectCallbacks();
            CreateSyntheticPlaceholders();

            stopping_ = false;
            stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (stop_event_ == nullptr) {
                throw std::runtime_error("Could not create stop event");
            }
            monitor_thread_ = std::thread(&ProviderRuntime::MonitorPinState, this);

            ShowInExplorer();
            std::wcout << L"Provider connected. Use Explorer's standard cloud status actions.\n"
                       << L"Press Ctrl+C to stop the provider; the registration remains for restart.\n";

            WaitForSingleObject(stop_event_, INFINITE);
            RequestStop();
            if (monitor_thread_.joinable()) {
                monitor_thread_.join();
            }

            if (!pin_monitor_reaped_) {
                std::wcerr << L"Provider shutdown stopped without releasing pending pin resources.\n";
                SetConsoleCtrlHandler(&ProviderRuntime::ConsoleControlHandler, FALSE);
                active_ = nullptr;
                return 1;
            }

            DisconnectCallbacks();
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
            SetConsoleCtrlHandler(&ProviderRuntime::ConsoleControlHandler, FALSE);
            active_ = nullptr;
            return 0;
        } catch (const std::exception& error) {
            last_error_ = error.what();
        } catch (...) {
            last_error_ = "unknown exception";
        }

        stopping_ = true;
        if (monitor_thread_.joinable()) {
            monitor_thread_.join();
        }
        DisconnectCallbacks();
        if (stop_event_ != nullptr) {
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
        }
        SetConsoleCtrlHandler(&ProviderRuntime::ConsoleControlHandler, FALSE);
        active_ = nullptr;
        std::wcerr << L"Synthetic provider failed. Fixed root: " << root_.wstring() << L'\n';
        if (!last_error_.empty()) {
            std::cerr << "Error: " << last_error_ << '\n';
        }
        return 1;
    }

private:
    static BOOL WINAPI ConsoleControlHandler(const DWORD control_type) {
        if ((control_type == CTRL_C_EVENT || control_type == CTRL_BREAK_EVENT ||
             control_type == CTRL_CLOSE_EVENT || control_type == CTRL_LOGOFF_EVENT ||
             control_type == CTRL_SHUTDOWN_EVENT) &&
            active_ != nullptr) {
            active_->RequestStop();
            return TRUE;
        }
        return FALSE;
    }

    void RequestStop() {
        stopping_ = true;
        if (stop_event_ != nullptr) {
            SetEvent(stop_event_);
        }
    }

    void MonitorPinState() {
        pin_monitor_reaped_ = RunPinStateMonitor(root_, stopping_, stop_event_);
        if (!pin_monitor_reaped_) {
            if (!SetEvent(stop_event_)) {
                std::wcerr << L"Could not wake the provider after the pin monitor stopped unexpectedly: "
                           << HResultText(HRESULT_FROM_WIN32(GetLastError())) << L'\n';
            }
        }
    }

    void RegisterSyncRoot() const {
        using namespace winrt;
        using namespace winrt::Windows::Security::Cryptography;
        using namespace winrt::Windows::Storage;
        using namespace winrt::Windows::Storage::Provider;

        try {
            StorageProviderSyncRootInfo info;
            info.Id(hstring(GetSyncRootId()));
            info.Path(StorageFolder::GetFolderFromPathAsync(hstring(root_.wstring())).get());
            info.DisplayNameResource(hstring(kProviderName));
            info.IconResource(L"%SystemRoot%\\system32\\shell32.dll,-44");
            info.HydrationPolicy(StorageProviderHydrationPolicy::Full);
            info.HydrationPolicyModifier(
                StorageProviderHydrationPolicyModifier::AutoDehydrationAllowed);
            info.PopulationPolicy(StorageProviderPopulationPolicy::AlwaysFull);
            info.InSyncPolicy(StorageProviderInSyncPolicy::Default);
            info.Version(hstring(kProviderVersion));
            info.ProtectionMode(StorageProviderProtectionMode::Personal);
            info.AllowPinning(true);
            info.ShowSiblingsAsGroup(false);
            info.HardlinkPolicy(StorageProviderHardlinkPolicy::None);
            info.ProviderId(kProviderId);
            info.Context(CryptographicBuffer::ConvertStringToBinary(
                hstring(kSyntheticRootIdentity),
                BinaryStringEncoding::Utf8));

            StorageProviderSyncRootManager::Register(info);
        } catch (const winrt::hresult_error& error) {
            std::wcerr << L"StorageProviderSyncRootManager::Register failed: "
                       << HResultText(error.code()) << L'\n';
            throw std::runtime_error(winrt::to_string(error.message()));
        }
        std::wcout << L"Registered with Windows Shell: " << GetSyncRootId() << L'\n';
    }

    void ConnectCallbacks() {
        const HRESULT result = CfConnectSyncRoot(
            root_.c_str(),
            callback_table_,
            this,
            static_cast<CF_CONNECT_FLAGS>(
                CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO | CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH),
            &connection_key_);
        if (FAILED(result)) {
            std::wcerr << L"CfConnectSyncRoot failed: " << HResultText(result) << L'\n';
            throw std::runtime_error("Sync root connection failed");
        }
        connected_ = true;
    }

    void DisconnectCallbacks() {
        if (!connected_) {
            return;
        }
        const HRESULT result = CfDisconnectSyncRoot(connection_key_);
        if (FAILED(result)) {
            std::wcerr << L"CfDisconnectSyncRoot failed: " << HResultText(result) << L'\n';
        }
        connected_ = false;
    }

    void CreateSyntheticPlaceholders() {
        for (const auto& node : SyntheticFixtureCatalog()) {
            ApplyPlaceholder(root_, node);
            std::wcout << L"Visible placeholder: "
                       << ReplaceRelativeSeparators(node.relative_path) << L'\n';
        }
        ValidateExistingSyntheticTree(root_);
    }

    void ShowInExplorer() const {
        const HINSTANCE result = ShellExecuteW(
            nullptr,
            L"open",
            root_.c_str(),
            nullptr,
            nullptr,
            SW_SHOWNORMAL);
        if (reinterpret_cast<std::intptr_t>(result) <= 32) {
            std::wcerr << L"Could not open the synthetic root in Explorer.\n";
        }
    }

    static void CALLBACK OnFetchData(
        const CF_CALLBACK_INFO* callback_info,
        const CF_CALLBACK_PARAMETERS* parameters) {
        auto* runtime = static_cast<ProviderRuntime*>(callback_info->CallbackContext);
        if (runtime == nullptr) {
            return;
        }
        runtime->FetchData(callback_info, parameters);
    }

    static void CALLBACK OnCancelFetchData(
        const CF_CALLBACK_INFO*,
        const CF_CALLBACK_PARAMETERS*) {
        // Synthetic hydration copies a bounded in-memory fixture synchronously. There is no
        // external transfer to cancel between CfExecute calls.
    }

    static void CompleteTransfer(
        const CF_CALLBACK_INFO* callback_info,
        const LARGE_INTEGER offset,
        const LARGE_INTEGER length,
        const std::uint8_t* bytes,
        const NTSTATUS completion_status) {
        CF_OPERATION_INFO operation_info{};
        operation_info.StructSize = sizeof(operation_info);
        operation_info.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
        operation_info.ConnectionKey = callback_info->ConnectionKey;
        operation_info.TransferKey = callback_info->TransferKey;
        operation_info.CorrelationVector = callback_info->CorrelationVector;
        operation_info.RequestKey = callback_info->RequestKey;

        CF_OPERATION_PARAMETERS operation_parameters{};
        operation_parameters.ParamSize = ASNW_SIZE_OF_OP_PARAM(TransferData);
        operation_parameters.TransferData.Flags = CF_OPERATION_TRANSFER_DATA_FLAG_NONE;
        operation_parameters.TransferData.CompletionStatus = completion_status;
        operation_parameters.TransferData.Buffer =
            completion_status == STATUS_SUCCESS ? const_cast<std::uint8_t*>(bytes) : nullptr;
        operation_parameters.TransferData.Offset = offset;
        operation_parameters.TransferData.Length = length;
        const HRESULT result = CfExecute(&operation_info, &operation_parameters);
        if (FAILED(result)) {
            std::wcerr << L"CfExecute failed: " << HResultText(result) << L'\n';
        }
    }

    void FetchData(
        const CF_CALLBACK_INFO* callback_info,
        const CF_CALLBACK_PARAMETERS* parameters) const {
        const auto offset = parameters->FetchData.RequiredFileOffset;
        const auto requested_length = parameters->FetchData.RequiredLength;

        const auto identity = DecodeFixtureIdentity(
            callback_info->FileIdentity,
            callback_info->FileIdentityLength);
        std::wcout << L"FetchData: identity=" << identity.value_or(L"<invalid>")
                   << L", offset=" << offset.QuadPart
                   << L", length=" << requested_length.QuadPart << L'\n';
        const FixtureNode* node = identity ? FindFixtureByIdentity(*identity) : nullptr;
        if (node == nullptr || node->kind != FixtureKind::File) {
            CompleteTransfer(
                callback_info,
                offset,
                requested_length,
                nullptr,
                STATUS_CLOUD_FILE_UNSUCCESSFUL);
            return;
        }

        if (offset.QuadPart < 0 || requested_length.QuadPart < 0 ||
            static_cast<std::uint64_t>(offset.QuadPart) >= node->bytes.size()) {
            CompleteTransfer(
                callback_info,
                offset,
                requested_length,
                nullptr,
                STATUS_CLOUD_FILE_UNSUCCESSFUL);
            return;
        }

        auto bytes = ReadFixtureRange(
            *node,
            static_cast<std::uint64_t>(offset.QuadPart),
            static_cast<std::uint64_t>(requested_length.QuadPart));
        const auto expected_count = std::min<std::uint64_t>(
            static_cast<std::uint64_t>(requested_length.QuadPart),
            node->bytes.size() - static_cast<std::uint64_t>(offset.QuadPart));
        if (bytes.size() != expected_count) {
            CompleteTransfer(
                callback_info,
                offset,
                requested_length,
                nullptr,
                STATUS_CLOUD_FILE_UNSUCCESSFUL);
            return;
        }

        CompleteTransfer(
            callback_info,
            offset,
            LargeInteger(static_cast<LONGLONG>(bytes.size())),
            bytes.data(),
            STATUS_SUCCESS);
    }

    static ProviderRuntime* active_;
    static CF_CALLBACK_REGISTRATION callback_table_[];

    std::filesystem::path root_;
    CF_CONNECTION_KEY connection_key_{};
    bool connected_ = false;
    std::string last_error_;
    std::atomic_bool stopping_{false};
    HANDLE stop_event_ = nullptr;
    std::thread monitor_thread_;
    bool pin_monitor_reaped_ = true;
};

ProviderRuntime* ProviderRuntime::active_ = nullptr;
CF_CALLBACK_REGISTRATION ProviderRuntime::callback_table_[] = {
    {CF_CALLBACK_TYPE_FETCH_DATA, &ProviderRuntime::OnFetchData},
    {CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, &ProviderRuntime::OnCancelFetchData},
    CF_CALLBACK_REGISTRATION_END,
};

class VersionedProviderRuntime {
public:
    VersionedProviderRuntime(VersionedBridgeConfig config, std::filesystem::path sync_root)
        : config_(std::move(config)), bridge_(config_), root_(std::move(sync_root)) {}

    int Run() {
        active_ = this;
        SetConsoleCtrlHandler(&VersionedProviderRuntime::ConsoleControlHandler, TRUE);

        try {
            std::filesystem::create_directories(root_);
            RequireNtfs(root_);

            const std::filesystem::path cache_path =
                ResolveVersionedCatalogCachePath(config_);
            std::string catalog_payload;
            bool using_cached_catalog = false;
            try {
                catalog_ = bridge_.FetchCatalog(&catalog_payload);
                std::string cache_error;
                if (!SaveCatalogCacheAtomic(cache_path, catalog_payload, &cache_error)) {
                    LogPublishFailure(L"catalog-cache", L"<remote>", cache_error.c_str());
                }
            } catch (const std::exception& remote_error) {
                const CatalogCacheLoadResult cached = LoadCatalogCache(cache_path);
                LogPublishFailure(L"catalog-fetch", L"<remote>", remote_error.what());
                if (!cached.found) {
                    throw std::runtime_error(
                        std::string("Remote catalog unavailable and no offline cache exists: ") +
                        remote_error.what());
                }
                if (!cached.valid) {
                    throw std::runtime_error(
                        std::string("Remote catalog unavailable and offline cache is invalid: ") +
                        cached.error);
                }
                catalog_ = VersionCatalog::Parse(cached.payload);
                using_cached_catalog = true;
                std::wcout << L"Versioned catalog loaded from offline cache\n" << std::flush;
            }
            std::wcout << L"Versioned catalog: " << catalog_.nodes().size()
                       << L" nodes, " << catalog_.entries().size()
                       << L" entries, " << catalog_.conflicts().size()
                       << L" conflicts\n" << std::flush;
            {
                std::lock_guard<std::mutex> lock(catalog_mutex_);
                unsynced_paths_.clear();
                for (const auto& conflict : catalog_.conflicts()) {
                    unsynced_paths_.insert(conflict.relative_path);
                }
                const auto persisted_paths =
                    LoadUnsyncedPaths(ResolveVersionedUnsyncedStatePath(config_));
                unsynced_paths_.insert(persisted_paths.begin(), persisted_paths.end());
            }
            PersistUnsyncedPaths();
            if (using_cached_catalog) {
                std::wcout << L"Versioned provider is running in offline mode; "
                           << L"will reconcile when connectivity returns.\n" << std::flush;
            }

            RegisterSyncRoot();
            ConnectCallbacks();
            CreateVersionedPlaceholders();
            try {
                MaterializeVersionedConflicts();
            } catch (const std::exception& error) {
                LogPublishFailure(L"conflict-materialize", L"<sync-root>", error.what());
            }

            stopping_ = false;
            stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (stop_event_ == nullptr) {
                throw std::runtime_error("Could not create the versioned stop event");
            }
            monitor_thread_ = std::thread(&VersionedProviderRuntime::MonitorPinState, this);
            publish_thread_ = std::thread(&VersionedProviderRuntime::RunVersionedPublishMonitor, this);
            refresh_thread_ = std::thread(&VersionedProviderRuntime::RunVersionedCatalogRefreshMonitor, this);

            WaitForSingleObject(stop_event_, INFINITE);
            RequestStop();
            if (refresh_thread_.joinable()) {
                refresh_thread_.join();
            }
            if (publish_thread_.joinable()) {
                publish_thread_.join();
            }
            if (monitor_thread_.joinable()) {
                monitor_thread_.join();
            }

            if (!pin_monitor_reaped_) {
                std::wcerr << L"Versioned provider shutdown stopped without releasing pending pin resources.\n";
                SetConsoleCtrlHandler(&VersionedProviderRuntime::ConsoleControlHandler, FALSE);
                active_ = nullptr;
                return 1;
            }

            DisconnectCallbacks();
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
            SetConsoleCtrlHandler(&VersionedProviderRuntime::ConsoleControlHandler, FALSE);
            active_ = nullptr;
            return 0;
        } catch (const std::exception& error) {
            last_error_ = error.what();
        } catch (...) {
            last_error_ = "unknown exception";
        }

        stopping_ = true;
        if (stop_event_ != nullptr) {
            SetEvent(stop_event_);
        }
        if (refresh_thread_.joinable()) {
            refresh_thread_.join();
        }
        if (publish_thread_.joinable()) {
            publish_thread_.join();
        }
        if (monitor_thread_.joinable()) {
            monitor_thread_.join();
        }
        DisconnectCallbacks();
        if (stop_event_ != nullptr) {
            CloseHandle(stop_event_);
            stop_event_ = nullptr;
        }
        SetConsoleCtrlHandler(&VersionedProviderRuntime::ConsoleControlHandler, FALSE);
        active_ = nullptr;
        std::wcerr << L"Versioned provider failed. Sync root: " << root_.wstring() << L'\n';
        if (!last_error_.empty()) {
            std::cerr << "Error: " << last_error_ << '\n';
        }
        return 1;
    }

private:
    static BOOL WINAPI ConsoleControlHandler(const DWORD control_type) {
        if ((control_type == CTRL_C_EVENT || control_type == CTRL_BREAK_EVENT ||
             control_type == CTRL_CLOSE_EVENT || control_type == CTRL_LOGOFF_EVENT ||
             control_type == CTRL_SHUTDOWN_EVENT) &&
            active_ != nullptr) {
            active_->RequestStop();
            return TRUE;
        }
        return FALSE;
    }

    void RequestStop() {
        stopping_ = true;
        if (stop_event_ != nullptr) {
            SetEvent(stop_event_);
        }
    }

    void MonitorPinState() {
        pin_monitor_reaped_ = RunPinStateMonitorPaths(
            root_,
            {},
            stopping_,
            stop_event_,
            [this](const std::wstring& relative_path) {
                return CanDehydrate(relative_path);
            },
            [this]() {
                std::vector<std::wstring> paths;
                std::lock_guard<std::mutex> lock(catalog_mutex_);
                for (const auto& entry : catalog_.entries()) {
                    paths.push_back(entry.relative_path);
                }
                return paths;
            });
        if (!pin_monitor_reaped_) {
            if (!SetEvent(stop_event_)) {
                std::wcerr << L"Could not wake the versioned provider after the pin monitor stopped unexpectedly: "
                           << HResultText(HRESULT_FROM_WIN32(GetLastError())) << L'\n';
            }
        }
    }

    std::wstring GetSyncRootId() const {
        return std::wstring(L"AnyShareNativeWindowsVersioned!") + CurrentUserSid() +
               L"!" + L"CloudRoot";
    }

    void RegisterSyncRoot() const {
        using namespace winrt;
        using namespace winrt::Windows::Security::Cryptography;
        using namespace winrt::Windows::Storage;
        using namespace winrt::Windows::Storage::Provider;

        try {
            StorageProviderSyncRootInfo info;
            info.Id(hstring(GetSyncRootId()));
            info.Path(StorageFolder::GetFolderFromPathAsync(hstring(root_.wstring())).get());
            info.DisplayNameResource(L"AnyShare Native Windows Versioned");
            info.IconResource(L"%SystemRoot%\\system32\\shell32.dll,-44");
            info.HydrationPolicy(StorageProviderHydrationPolicy::Full);
            info.HydrationPolicyModifier(
                StorageProviderHydrationPolicyModifier::AutoDehydrationAllowed);
            info.PopulationPolicy(StorageProviderPopulationPolicy::AlwaysFull);
            info.InSyncPolicy(StorageProviderInSyncPolicy::Default);
            info.Version(L"0.1.0");
            info.ProtectionMode(StorageProviderProtectionMode::Personal);
            info.AllowPinning(true);
            info.ShowSiblingsAsGroup(false);
            info.HardlinkPolicy(StorageProviderHardlinkPolicy::None);
            info.ProviderId(kProviderId);
            info.Context(CryptographicBuffer::ConvertStringToBinary(
                hstring(L"anyShare-native-windows-versioned-v1"),
                BinaryStringEncoding::Utf8));

            StorageProviderSyncRootManager::Register(info);
        } catch (const winrt::hresult_error& error) {
            std::wcerr << L"StorageProviderSyncRootManager::Register failed: "
                       << HResultText(error.code()) << L'\n';
            throw std::runtime_error(winrt::to_string(error.message()));
        }
        std::wcout << L"Registered versioned sync root: " << GetSyncRootId() << L'\n' << std::flush;
    }

    void ConnectCallbacks() {
        const HRESULT result = CfConnectSyncRoot(
            root_.c_str(),
            callback_table_,
            this,
            static_cast<CF_CONNECT_FLAGS>(
                CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO | CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH),
            &connection_key_);
        if (FAILED(result)) {
            std::wcerr << L"CfConnectSyncRoot failed: " << HResultText(result) << L'\n';
            throw std::runtime_error("Versioned sync root connection failed");
        }
        connected_ = true;
    }

    void DisconnectCallbacks() {
        if (!connected_) {
            return;
        }
        const HRESULT result = CfDisconnectSyncRoot(connection_key_);
        if (FAILED(result)) {
            std::wcerr << L"CfDisconnectSyncRoot failed: " << HResultText(result) << L'\n';
        }
        connected_ = false;
    }

    void CreateVersionedPlaceholders() {
        const auto placeholders = BuildVersionedPlaceholderNodes(catalog_);
        for (const auto& placeholder : placeholders) {
            const std::wstring normalized = ReplaceRelativeSeparators(placeholder.relative_path);
            try {
                const auto separator = normalized.find_last_of(L'\\');
                const std::wstring parent_relative =
                    separator == std::wstring::npos ? std::wstring{} : normalized.substr(0, separator);
                const std::wstring file_name =
                    separator == std::wstring::npos ? normalized : normalized.substr(separator + 1);
                const auto parent = root_ / parent_relative;
                const auto full_path = root_ / normalized;

                std::filesystem::create_directories(parent);
                const ExistingPlaceholderAction action =
                    ClassifyExistingVersionedPlaceholder(
                        PathExists(full_path),
                        PathExists(full_path) &&
                            PlaceholderIdentityMatches(full_path, placeholder.identity));
                if (action == ExistingPlaceholderAction::KeepExisting) {
                    continue;
                }
                if (action == ExistingPlaceholderAction::IsolateIdentityMismatch) {
                    throw std::runtime_error(
                        "An existing versioned placeholder is not the expected identity");
                }

                const LARGE_INTEGER timestamp = SyntheticFileTime();
                CF_PLACEHOLDER_CREATE_INFO entry{};
                entry.RelativeFileName = file_name.c_str();
                entry.FsMetadata.BasicInfo.FileAttributes =
                    placeholder.kind == VersionCatalogNodeKind::Directory
                        ? FILE_ATTRIBUTE_DIRECTORY
                        : FILE_ATTRIBUTE_ARCHIVE;
                entry.FsMetadata.BasicInfo.CreationTime = timestamp;
                entry.FsMetadata.BasicInfo.LastAccessTime = timestamp;
                entry.FsMetadata.BasicInfo.LastWriteTime = timestamp;
                entry.FsMetadata.BasicInfo.ChangeTime = timestamp;
                entry.FsMetadata.FileSize = LargeInteger(
                    placeholder.kind == VersionCatalogNodeKind::Directory
                        ? 0
                        : static_cast<LONGLONG>(placeholder.size));
                entry.FileIdentity = const_cast<std::uint8_t*>(placeholder.identity.data());
                entry.FileIdentityLength = static_cast<DWORD>(placeholder.identity.size());
                entry.Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
                if (placeholder.kind == VersionCatalogNodeKind::Directory) {
                    entry.Flags = static_cast<CF_PLACEHOLDER_CREATE_FLAGS>(
                        entry.Flags | CF_PLACEHOLDER_CREATE_FLAG_DISABLE_ON_DEMAND_POPULATION);
                }

                DWORD processed = 0;
                const HRESULT result = CfCreatePlaceholders(
                    parent.c_str(),
                    &entry,
                    1,
                    CF_CREATE_FLAG_STOP_ON_ERROR,
                    &processed);
                if (FAILED(result) || processed != 1 || FAILED(entry.Result)) {
                    throw std::runtime_error(
                        "Could not create a versioned Cloud Files placeholder: hresult=" +
                        std::to_string(static_cast<unsigned long>(result)) +
                        " entry_hresult=" +
                        std::to_string(static_cast<unsigned long>(entry.Result)));
                }
                if (!PlaceholderIdentityMatches(full_path, placeholder.identity)) {
                    throw std::runtime_error(
                        "A newly created versioned placeholder could not be verified");
                }
                std::wcout << L"Visible versioned placeholder: " << normalized << L'\n' << std::flush;
            } catch (const std::exception& error) {
                {
                    std::lock_guard<std::mutex> lock(catalog_mutex_);
                    unsynced_paths_.insert(placeholder.relative_path);
                }
                LogPublishFailure(L"placeholder", placeholder.relative_path, error.what());
            } catch (...) {
                {
                    std::lock_guard<std::mutex> lock(catalog_mutex_);
                    unsynced_paths_.insert(placeholder.relative_path);
                }
                LogPublishFailure(L"placeholder", placeholder.relative_path, "unknown exception");
            }
        }
        PersistUnsyncedPaths();
    }

    struct LocalFileSignature {
        std::uint64_t size = 0;
        std::uint64_t last_write_time = 0;

        bool operator==(const LocalFileSignature& other) const {
            return size == other.size && last_write_time == other.last_write_time;
        }
        bool operator!=(const LocalFileSignature& other) const {
            return !(*this == other);
        }
    };

    static std::vector<std::uint8_t> ReadHydratedLocalFile(
        const std::filesystem::path& path) {
        WIN32_FILE_ATTRIBUTE_DATA attributes{};
        if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes)) {
            throw std::runtime_error(
                "Could not query local file attributes: win32=" +
                std::to_string(GetLastError()));
        }
        if ((attributes.dwFileAttributes & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0) {
            throw std::runtime_error("Refusing to read an online-only placeholder");
        }

        UniqueHandle handle(CreateFileW(
            path.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_NO_RECALL | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr));
        if (!handle.valid()) {
            throw std::runtime_error(
                "Could not open hydrated local file: win32=" +
                std::to_string(GetLastError()));
        }

        LARGE_INTEGER file_size{};
        if (!GetFileSizeEx(handle.get(), &file_size) || file_size.QuadPart < 0) {
            throw std::runtime_error(
                "Could not size hydrated local file: win32=" +
                std::to_string(GetLastError()));
        }
        const auto expected_size = static_cast<std::uint64_t>(file_size.QuadPart);
        if (expected_size > static_cast<std::uint64_t>(
                               std::numeric_limits<std::size_t>::max())) {
            throw std::runtime_error("Hydrated local file is too large");
        }

        std::vector<std::uint8_t> bytes(static_cast<std::size_t>(expected_size));
        std::size_t offset = 0;
        while (offset < bytes.size()) {
            const DWORD chunk = static_cast<DWORD>(
                std::min<std::size_t>(bytes.size() - offset, 1024 * 1024));
            DWORD read = 0;
            if (!ReadFile(handle.get(), bytes.data() + offset, chunk, &read, nullptr)) {
                throw std::runtime_error(
                    "Could not read hydrated local file: win32=" +
                    std::to_string(GetLastError()));
            }
            if (read == 0) {
                throw std::runtime_error("Hydrated local file ended before its declared size");
            }
            offset += read;
        }
        return bytes;
    }

    std::map<std::wstring, LocalFileSignature> ScanHydratedLocalFiles() const {
        std::map<std::wstring, LocalFileSignature> signatures;
        std::error_code error;
        std::filesystem::recursive_directory_iterator iterator(
            root_,
            std::filesystem::directory_options::skip_permission_denied,
            error);
        if (error) {
            throw std::runtime_error(
                "Could not enumerate versioned sync root: " + error.message());
        }
        const std::filesystem::recursive_directory_iterator end;
        while (iterator != end) {
            const auto entry_path = iterator->path();
            WIN32_FILE_ATTRIBUTE_DATA attributes{};
            if (GetFileAttributesExW(
                    entry_path.c_str(),
                    GetFileExInfoStandard,
                    &attributes)) {
                if ((attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                    const auto relative = entry_path.lexically_relative(root_);
                    const std::wstring normalized = relative.generic_wstring();
                    if (!normalized.empty() && normalized != L"." &&
                        normalized.rfind(L"../", 0) != 0 && normalized != L".." &&
                        !IsReservedConflictPath(normalized) &&
                        !IsTempSavePath(normalized) &&
                        (attributes.dwFileAttributes &
                         FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) == 0) {
                        LocalFileSignature signature;
                        signature.size =
                            (static_cast<std::uint64_t>(attributes.nFileSizeHigh) << 32) |
                            static_cast<std::uint64_t>(attributes.nFileSizeLow);
                        signature.last_write_time =
                            (static_cast<std::uint64_t>(attributes.ftLastWriteTime.dwHighDateTime)
                             << 32) |
                            static_cast<std::uint64_t>(
                                attributes.ftLastWriteTime.dwLowDateTime);
                        signatures[normalized] = signature;
                    }
                }
            }
            iterator.increment(error);
            if (error) {
                error.clear();
            }
        }
        return signatures;
    }

    void UpdatePublishedPlaceholder(
        const std::wstring& relative_path,
        const std::string& record_id) const {
        const std::filesystem::path full_path =
            root_ / ReplaceRelativeSeparators(relative_path);
        UniqueHandle handle(CreateFileW(
            full_path.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_NO_RECALL,
            nullptr));
        if (!handle.valid()) {
            throw std::runtime_error(
                "Could not open published file for placeholder update: win32=" +
                std::to_string(GetLastError()));
        }

        const std::wstring identity_text =
            BuildVersionedFileIdentityText(record_id, relative_path);
        const std::vector<std::uint8_t> identity =
            VersionCatalog::EncodeIdentity(identity_text);

        std::vector<std::uint8_t> info_buffer(
            sizeof(CF_PLACEHOLDER_BASIC_INFO) +
            CF_PLACEHOLDER_MAX_FILE_IDENTITY_LENGTH);
        DWORD returned = 0;
        const HRESULT info_result = CfGetPlaceholderInfo(
            handle.get(),
            CF_PLACEHOLDER_INFO_BASIC,
            info_buffer.data(),
            static_cast<DWORD>(info_buffer.size()),
            &returned);

        HRESULT result = E_FAIL;
        if (FAILED(info_result)) {
            if (info_result != HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE)) {
                throw std::runtime_error(
                    "CfGetPlaceholderInfo failed: hresult=" +
                    std::to_string(static_cast<unsigned long>(info_result)));
            }
            result = CfConvertToPlaceholder(
                handle.get(),
                identity.data(),
                static_cast<DWORD>(identity.size()),
                CF_CONVERT_FLAG_MARK_IN_SYNC,
                nullptr,
                nullptr);
            if (FAILED(result)) {
                throw std::runtime_error(
                    "CfConvertToPlaceholder failed: hresult=" +
                    std::to_string(static_cast<unsigned long>(result)));
            }
        } else {
            result = CfUpdatePlaceholder(
                handle.get(),
                nullptr,
                identity.data(),
                static_cast<DWORD>(identity.size()),
                nullptr,
                0,
                CF_UPDATE_FLAG_MARK_IN_SYNC,
                nullptr,
                nullptr);
            if (FAILED(result)) {
                throw std::runtime_error(
                    "CfUpdatePlaceholder failed: hresult=" +
                    std::to_string(static_cast<unsigned long>(result)));
            }
        }
        if (!PlaceholderIdentityMatches(full_path, identity)) {
            throw std::runtime_error(
                "Published file placeholder identity could not be verified");
        }
    }

    static void LogPublishFailure(
        const std::wstring& stage,
        const std::wstring& relative_path,
        const char* message) {
        const std::wstring wide_message(
            message,
            message + std::strlen(message));
        std::wcerr << L"Versioned publish failed Stage=" << stage
                   << L" Path: " << relative_path
                   << L" Error: " << wide_message << L'\n' << std::flush;
    }

    // Readable runtime status labels: online-only, hydrated, pending-upload,
    // pending-reconcile, conflict, released, failed Stage=
    bool CanDehydrate(const std::wstring& relative_path) const {
        if (IsReservedConflictPath(relative_path)) {
            return false;
        }
        std::lock_guard<std::mutex> lock(catalog_mutex_);
        if (unsynced_paths_.count(relative_path) != 0) {
            return false;
        }
        for (const auto& conflict : catalog_.conflicts()) {
            if (conflict.relative_path == relative_path) {
                return false;
            }
        }
        return true;
    }

    void PersistUnsyncedPaths() const {
        std::set<std::wstring> snapshot;
        {
            std::lock_guard<std::mutex> lock(catalog_mutex_);
            snapshot = unsynced_paths_;
        }
        std::string error;
        if (!SaveUnsyncedPathsAtomic(
                ResolveVersionedUnsyncedStatePath(config_), snapshot, &error)) {
            LogPublishFailure(L"unsynced-state", L"<local>", error.c_str());
        }
    }

    static std::string ConflictPathUtf8(const std::wstring& value) {
        if (value.empty()) {
            return {};
        }
        const int length = WideCharToMultiByte(
            CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
            nullptr, 0, nullptr, nullptr);
        if (length <= 0) {
            return {};
        }
        std::string result(static_cast<std::size_t>(length), '\0');
        WideCharToMultiByte(
            CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
            result.data(), length, nullptr, nullptr);
        return result;
    }

    static bool IsHexRecordId(const std::string& record_id) {
        if (record_id.size() != 64) {
            return false;
        }
        for (const char ch : record_id) {
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                  (ch >= 'A' && ch <= 'F'))) {
                return false;
            }
        }
        return true;
    }

    static bool ReadRegularFileIfExists(
        const std::filesystem::path& path,
        std::vector<std::uint8_t>& bytes) {
        std::error_code ec;
        if (!std::filesystem::exists(path, ec)) {
            return false;
        }
        std::ifstream input(path, std::ios::binary);
        if (!input) {
            throw std::runtime_error("could not open conflict file for reading");
        }
        std::ostringstream buffer;
        buffer << input.rdbuf();
        const std::string content = buffer.str();
        bytes.assign(content.begin(), content.end());
        return true;
    }

    static void WriteConflictFileAtomic(
        const std::filesystem::path& path,
        const std::vector<std::uint8_t>& bytes) {
        std::error_code create_error;
        if (path.has_parent_path()) {
            std::filesystem::create_directories(path.parent_path(), create_error);
            if (create_error) {
                throw std::runtime_error("could not create conflict directory");
            }
        }
        static std::atomic<std::uint64_t> sequence{0};
        const auto suffix = ++sequence;
        const std::filesystem::path temp = path.parent_path() /
            (path.filename().wstring() + L".conflict-tmp." +
             std::to_wstring(GetCurrentProcessId()) + L"." +
             std::to_wstring(suffix));
        {
            std::ofstream output(temp, std::ios::binary | std::ios::trunc);
            if (!output) {
                throw std::runtime_error("could not create temporary conflict file");
            }
            if (!bytes.empty()) {
                output.write(
                    reinterpret_cast<const char*>(bytes.data()),
                    static_cast<std::streamsize>(bytes.size()));
            }
            output.flush();
            if (!output) {
                output.close();
                std::error_code ignored;
                std::filesystem::remove(temp, ignored);
                throw std::runtime_error("could not write temporary conflict file");
            }
        }
        if (!MoveFileExW(
                temp.c_str(),
                path.c_str(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            const DWORD move_error = GetLastError();
            std::error_code ignored;
            std::filesystem::remove(temp, ignored);
            throw std::runtime_error(
                "could not atomically place conflict file (win32=" +
                std::to_string(move_error) + ")");
        }
    }

    void MaterializeVersionedConflicts() {
        std::lock_guard<std::mutex> conflict_lock(conflict_mutex_);
        const std::filesystem::path state_path =
            ResolveVersionedConflictStatePath(config_);
        if (!conflict_state_loaded_) {
            try {
                conflict_state_ = LoadVersionedConflictState(state_path);
            } catch (const std::exception& error) {
                conflict_state_corrupt_ = true;
                LogPublishFailure(L"conflict-state", L"<local>", error.what());
            }
            conflict_state_loaded_ = true;
        }

        std::vector<VersionCatalogConflict> active_conflicts;
        {
            std::lock_guard<std::mutex> lock(catalog_mutex_);
            active_conflicts = catalog_.conflicts();
        }

        bool state_changed = false;
        const std::filesystem::path fetch_temp =
            std::filesystem::temp_directory_path() /
            L"AnyShareNativeWindowsConflictFetch";

        auto protect_record = [&](const VersionedConflictRecord& record) {
            std::lock_guard<std::mutex> lock(catalog_mutex_);
            if (!record.relative_path.empty()) {
                unsynced_paths_.insert(record.relative_path);
            }
            if (!record.notice_relative_path.empty()) {
                unsynced_paths_.insert(record.notice_relative_path);
            }
            for (const auto& copy : record.copies) {
                if (!copy.relative_path.empty()) {
                    unsynced_paths_.insert(copy.relative_path);
                }
            }
        };
        for (const auto& existing : conflict_state_.conflicts) {
            protect_record(existing);
        }

        for (const auto& conflict : active_conflicts) {
            if (conflict.relative_path.empty()) {
                continue;
            }
            VersionedConflictRecord* record = nullptr;
            for (auto& candidate : conflict_state_.conflicts) {
                if (candidate.relative_path == conflict.relative_path) {
                    record = &candidate;
                    break;
                }
            }
            if (record == nullptr) {
                VersionedConflictState next = conflict_state_;
                VersionedConflictRecord created;
                created.relative_path = conflict.relative_path;
                next.conflicts.push_back(created);
                conflict_state_ = std::move(next);
                record = &conflict_state_.conflicts.back();
                state_changed = true;
            }
            if (record->head_record_ids != conflict.head_record_ids) {
                record->head_record_ids = conflict.head_record_ids;
                state_changed = true;
            }
            if (record->notice_relative_path.empty()) {
                record->notice_relative_path =
                    ConflictNoticeRelativePath(conflict.relative_path);
                state_changed = true;
            }

            for (const auto& head_id : conflict.head_record_ids) {
                if (!IsHexRecordId(head_id)) {
                    {
                        std::lock_guard<std::mutex> lock(catalog_mutex_);
                        unsynced_paths_.insert(conflict.relative_path);
                    }
                    LogPublishFailure(
                        L"conflict-id", conflict.relative_path,
                        "conflict head record id is not a 64-hex digest");
                    continue;
                }
                const std::wstring copy_relative =
                    ConflictCopyRelativePath(conflict.relative_path, head_id);
                const std::filesystem::path copy_full =
                    root_ / ReplaceRelativeSeparators(copy_relative);
                VersionedConflictCopy* metadata = nullptr;
                for (auto& existing_copy : record->copies) {
                    if (existing_copy.record_id == head_id) {
                        metadata = &existing_copy;
                        break;
                    }
                }
                std::vector<std::uint8_t> existing_bytes;
                bool exists = false;
                try {
                    exists = ReadRegularFileIfExists(copy_full, existing_bytes);
                } catch (const std::exception& error) {
                    LogPublishFailure(L"conflict-copy-read", copy_relative, error.what());
                    exists = true;
                }
                if (exists) {
                    const std::string actual_sha = ComputeSha256Hex(existing_bytes);
                    if (metadata == nullptr) {
                        VersionedConflictState next = conflict_state_;
                        // Re-locate record after copy to keep pointers safe.
                        for (auto& candidate : next.conflicts) {
                            if (candidate.relative_path == conflict.relative_path) {
                                candidate.copies.push_back(
                                    VersionedConflictCopy{head_id, copy_relative, actual_sha});
                                break;
                            }
                        }
                        conflict_state_ = std::move(next);
                        record = nullptr;
                        for (auto& candidate : conflict_state_.conflicts) {
                            if (candidate.relative_path == conflict.relative_path) {
                                record = &candidate;
                                break;
                            }
                        }
                        state_changed = true;
                    }
                } else {
                    try {
                        const std::vector<std::uint8_t> verified =
                            bridge_.FetchVerifiedRecord(head_id, fetch_temp);
                        std::vector<std::uint8_t> raced_bytes;
                        if (ReadRegularFileIfExists(copy_full, raced_bytes)) {
                            const std::string raced_sha = ComputeSha256Hex(raced_bytes);
                            if (metadata == nullptr && record != nullptr) {
                                record->copies.push_back(
                                    VersionedConflictCopy{head_id, copy_relative, raced_sha});
                                state_changed = true;
                            }
                        } else {
                            WriteConflictFileAtomic(copy_full, verified);
                            const std::string verified_sha = ComputeSha256Hex(verified);
                            if (record != nullptr) {
                                if (metadata != nullptr) {
                                    metadata->relative_path = copy_relative;
                                    metadata->sha256 = verified_sha;
                                } else {
                                    record->copies.push_back(
                                        VersionedConflictCopy{head_id, copy_relative, verified_sha});
                                }
                            }
                            state_changed = true;
                            std::wcout << L"Visible conflict copy: "
                                       << copy_relative << L'\n' << std::flush;
                        }
                    } catch (const std::exception& error) {
                        LogPublishFailure(L"conflict-copy-fetch", copy_relative, error.what());
                    }
                }
                {
                    std::lock_guard<std::mutex> lock(catalog_mutex_);
                    unsynced_paths_.insert(copy_relative);
                    unsynced_paths_.insert(conflict.relative_path);
                }
            }

            if (record == nullptr) {
                continue;
            }
            const std::wstring notice_relative = record->notice_relative_path;
            const std::filesystem::path notice_full =
                root_ / ReplaceRelativeSeparators(notice_relative);
            const std::string notice_text = BuildVersionedConflictNoticeText(
                conflict.relative_path, conflict.head_record_ids);
            const std::vector<std::uint8_t> desired_notice(
                notice_text.begin(), notice_text.end());
            const std::string desired_sha = ComputeSha256Hex(desired_notice);
            std::vector<std::uint8_t> existing_notice;
            bool notice_exists = false;
            try {
                notice_exists = ReadRegularFileIfExists(notice_full, existing_notice);
            } catch (const std::exception& error) {
                LogPublishFailure(L"conflict-notice-read", notice_relative, error.what());
                notice_exists = true;
            }
            if (!notice_exists) {
                try {
                    WriteConflictFileAtomic(notice_full, desired_notice);
                    record->notice_sha256 = desired_sha;
                    state_changed = true;
                    std::wcout << L"Visible conflict notice: "
                               << notice_relative << L'\n' << std::flush;
                } catch (const std::exception& error) {
                    LogPublishFailure(L"conflict-notice-write", notice_relative, error.what());
                }
            } else {
                const std::string actual_sha = ComputeSha256Hex(existing_notice);
                if (existing_notice == desired_notice) {
                    if (record->notice_sha256 != desired_sha) {
                        record->notice_sha256 = desired_sha;
                        state_changed = true;
                    }
                } else if (!record->notice_sha256.empty() &&
                           actual_sha == record->notice_sha256) {
                    try {
                        WriteConflictFileAtomic(notice_full, desired_notice);
                        record->notice_sha256 = desired_sha;
                        state_changed = true;
                    } catch (const std::exception& error) {
                        LogPublishFailure(
                            L"conflict-notice-write", notice_relative, error.what());
                    }
                }
            }
            {
                std::lock_guard<std::mutex> lock(catalog_mutex_);
                unsynced_paths_.insert(notice_relative);
                unsynced_paths_.insert(conflict.relative_path);
            }
        }

        std::set<std::wstring> active_conflict_paths;
        std::set<std::wstring> retained_reserved_paths;
        for (const auto& conflict : active_conflicts) {
            if (conflict.relative_path.empty()) {
                continue;
            }
            active_conflict_paths.insert(conflict.relative_path);
            retained_reserved_paths.insert(
                ConflictNoticeRelativePath(conflict.relative_path));
            for (const auto& head_id : conflict.head_record_ids) {
                if (IsHexRecordId(head_id)) {
                    retained_reserved_paths.insert(
                        ConflictCopyRelativePath(conflict.relative_path, head_id));
                }
            }
        }

        VersionedConflictState reconciled_state;
        for (const auto& record : conflict_state_.conflicts) {
            if (active_conflict_paths.count(record.relative_path) != 0) {
                reconciled_state.conflicts.push_back(record);
                continue;
            }
            bool any_file_exists = false;
            auto check_exists = [&](const std::wstring& relative_path) {
                if (relative_path.empty()) {
                    return;
                }
                try {
                    std::vector<std::uint8_t> ignored_bytes;
                    if (ReadRegularFileIfExists(
                            root_ / ReplaceRelativeSeparators(relative_path),
                            ignored_bytes)) {
                        any_file_exists = true;
                    }
                } catch (...) {
                    any_file_exists = true;
                }
            };
            if (!record.notice_relative_path.empty()) {
                check_exists(record.notice_relative_path);
            }
            for (const auto& copy : record.copies) {
                check_exists(copy.relative_path);
            }
            if (any_file_exists) {
                reconciled_state.conflicts.push_back(record);
                if (!record.notice_relative_path.empty()) {
                    retained_reserved_paths.insert(record.notice_relative_path);
                }
                for (const auto& copy : record.copies) {
                    if (!copy.relative_path.empty()) {
                        retained_reserved_paths.insert(copy.relative_path);
                    }
                }
            } else {
                state_changed = true;
            }
        }
        conflict_state_ = std::move(reconciled_state);
        {
            std::lock_guard<std::mutex> lock(catalog_mutex_);
            for (auto it = unsynced_paths_.begin();
                 it != unsynced_paths_.end();) {
                if (IsReservedConflictPath(*it) &&
                    retained_reserved_paths.count(*it) == 0) {
                    it = unsynced_paths_.erase(it);
                    continue;
                }
                ++it;
            }
        }

        if (state_changed && !conflict_state_corrupt_) {
            std::string state_error;
            if (!SaveVersionedConflictStateAtomic(
                    state_path, conflict_state_, &state_error)) {
                LogPublishFailure(
                    L"conflict-state-write", L"<local>", state_error.c_str());
            }
        }
        PersistUnsyncedPaths();
    }

    void RefreshCatalogFromRemote() {
        std::string payload;
        VersionCatalog remote;
        try {
            remote = bridge_.FetchCatalog(&payload);
        } catch (const std::exception& error) {
            LogPublishFailure(L"catalog-refresh", L"<remote>", error.what());
            return;
        }

        {
            std::lock_guard<std::mutex> lock(catalog_mutex_);
            std::set<std::wstring> protected_paths = unsynced_paths_;
            for (const auto& item : failed_signatures_) {
                protected_paths.insert(item.first);
            }
            for (const auto& item : last_signatures_) {
                protected_paths.insert(item.first);
            }
            MergeRemoteCatalogPreservingLocal(remote, catalog_, protected_paths);
            catalog_ = std::move(remote);
            ++catalog_generation_;
            for (const auto& conflict : catalog_.conflicts()) {
                unsynced_paths_.insert(conflict.relative_path);
            }
        }

        std::string cache_error;
        if (!SaveCatalogCacheAtomic(
                ResolveVersionedCatalogCachePath(config_),
                payload,
                &cache_error)) {
            LogPublishFailure(L"catalog-cache", L"<remote>", cache_error.c_str());
        }

        PersistUnsyncedPaths();
        try {
            CreateVersionedPlaceholders();
        } catch (const std::exception& error) {
            LogPublishFailure(L"catalog-placeholders", L"<sync-root>", error.what());
        }
        try {
            MaterializeVersionedConflicts();
        } catch (const std::exception& error) {
            LogPublishFailure(L"conflict-materialize", L"<sync-root>", error.what());
        }
        std::wcout << L"Versioned catalog refreshed: " << catalog_.nodes().size()
                   << L" nodes, " << catalog_.entries().size()
                   << L" entries, " << catalog_.conflicts().size()
                   << L" conflicts\n" << std::flush;
    }

    void RunVersionedCatalogRefreshMonitor() {
        auto last_attempt = std::chrono::steady_clock::now();
        while (!stopping_.load()) {
            const DWORD wait_result =
                WaitForSingleObject(stop_event_, kPublishPollMilliseconds);
            if (stopping_.load() || wait_result == WAIT_OBJECT_0) {
                break;
            }
            const auto now = std::chrono::steady_clock::now();
            if (!IsCatalogRefreshDue(now, last_attempt)) {
                continue;
            }
            last_attempt = now;
            RefreshCatalogFromRemote();
        }
    }

    void RunVersionedPublishMonitor() {
        std::uint64_t seen_catalog_generation = catalog_generation_.load();
        while (!stopping_.load()) {
            const DWORD wait_result =
                WaitForSingleObject(stop_event_, kPublishPollMilliseconds);
            if (stopping_.load() || wait_result == WAIT_OBJECT_0) {
                break;
            }

            try {
                const std::uint64_t current_generation = catalog_generation_.load();
                if (current_generation != seen_catalog_generation) {
                    failed_signatures_.clear();
                    seen_catalog_generation = current_generation;
                }
                const auto current_signatures = ScanHydratedLocalFiles();
                for (auto it = last_signatures_.begin(); it != last_signatures_.end();) {
                    if (current_signatures.count(it->first) == 0) {
                        it = last_signatures_.erase(it);
                    } else {
                        ++it;
                    }
                }
                for (auto it = failed_signatures_.begin(); it != failed_signatures_.end();) {
                    if (current_signatures.count(it->first) == 0) {
                        it = failed_signatures_.erase(it);
                    } else {
                        ++it;
                    }
                }
                for (auto it = published_signatures_.begin();
                     it != published_signatures_.end();) {
                    if (current_signatures.count(it->first) == 0) {
                        it = published_signatures_.erase(it);
                    } else {
                        ++it;
                    }
                }
                {
                    std::lock_guard<std::mutex> lock(catalog_mutex_);
                    for (auto it = unsynced_paths_.begin(); it != unsynced_paths_.end();) {
                        if (current_signatures.count(*it) == 0) {
                            bool keep_protected = IsReservedConflictPath(*it);
                            if (!keep_protected) {
                                for (const auto& conflict : catalog_.conflicts()) {
                                    if (conflict.relative_path == *it) {
                                        keep_protected = true;
                                        break;
                                    }
                                }
                            }
                            if (!keep_protected) {
                                it = unsynced_paths_.erase(it);
                                continue;
                            }
                        }
                        ++it;
                    }
                }

                for (const auto& item : current_signatures) {
                    const std::wstring& relative_path = item.first;
                    const LocalFileSignature& signature = item.second;

                    const auto previous = last_signatures_.find(relative_path);
                    if (previous == last_signatures_.end() ||
                        previous->second != signature) {
                        last_signatures_[relative_path] = signature;
                        {
                            std::lock_guard<std::mutex> lock(catalog_mutex_);
                            unsynced_paths_.insert(relative_path);
                        }
                        continue;
                    }

                    const auto published = published_signatures_.find(relative_path);
                    if (published != published_signatures_.end() &&
                        published->second == signature) {
                        {
                            std::lock_guard<std::mutex> lock(catalog_mutex_);
                            unsynced_paths_.erase(relative_path);
                        }
                        continue;
                    }
                    const auto failed = failed_signatures_.find(relative_path);
                    if (failed != failed_signatures_.end() &&
                        failed->second == signature) {
                        {
                            std::lock_guard<std::mutex> lock(catalog_mutex_);
                            unsynced_paths_.insert(relative_path);
                        }
                        continue;
                    }

                    std::wstring stage = L"local-hash";
                    try {
                        std::optional<VersionCatalogEntry> existing;
                        {
                            std::lock_guard<std::mutex> lock(catalog_mutex_);
                            for (const auto& entry : catalog_.entries()) {
                                if (entry.relative_path == relative_path) {
                                    existing = entry;
                                    break;
                                }
                            }
                        }

                        const std::filesystem::path full_path =
                            root_ / ReplaceRelativeSeparators(relative_path);
                        if (existing.has_value()) {
                            const auto local_bytes = ReadHydratedLocalFile(full_path);
                            if (existing->size == local_bytes.size() &&
                                existing->sha256 == ComputeSha256Hex(local_bytes)) {
                                published_signatures_[relative_path] = signature;
                                failed_signatures_.erase(relative_path);
                                {
                                    std::lock_guard<std::mutex> lock(catalog_mutex_);
                                    unsynced_paths_.erase(relative_path);
                                }
                                continue;
                            }
                        }

                        stage = L"publish";
                        const std::optional<std::string> parent_record_id =
                            existing.has_value()
                                ? std::optional<std::string>(existing->record_id)
                                : std::nullopt;
                        const VersionCatalogEntry published_entry =
                            bridge_.PublishFile(
                                relative_path,
                                full_path,
                                parent_record_id);
                        {
                            std::lock_guard<std::mutex> lock(catalog_mutex_);
                            catalog_.UpsertEntry(published_entry);
                        }
                        published_signatures_[relative_path] = signature;
                        failed_signatures_.erase(relative_path);
                        std::wcout << L"Published versioned file: " << relative_path
                                   << L" record="
                                   << std::wstring(
                                          published_entry.record_id.begin(),
                                          published_entry.record_id.end())
                                   << L'\n' << std::flush;

                        stage = L"placeholder-update";
                        UpdatePublishedPlaceholder(
                            relative_path,
                            published_entry.record_id);
                        {
                            std::lock_guard<std::mutex> lock(catalog_mutex_);
                            unsynced_paths_.erase(relative_path);
                        }
                    } catch (const std::exception& error) {
                        failed_signatures_[relative_path] = signature;
                        {
                            std::lock_guard<std::mutex> lock(catalog_mutex_);
                            unsynced_paths_.insert(relative_path);
                        }
                        LogPublishFailure(stage, relative_path, error.what());
                    } catch (...) {
                        failed_signatures_[relative_path] = signature;
                        {
                            std::lock_guard<std::mutex> lock(catalog_mutex_);
                            unsynced_paths_.insert(relative_path);
                        }
                        LogPublishFailure(stage, relative_path, "unknown exception");
                    }
                }
                PersistUnsyncedPaths();
            } catch (const std::exception& error) {
                LogPublishFailure(L"scan", L"<sync-root>", error.what());
                PersistUnsyncedPaths();
            } catch (...) {
                LogPublishFailure(L"scan", L"<sync-root>", "unknown exception");
                PersistUnsyncedPaths();
            }
        }
    }

    static void CompleteTransfer(
        const CF_CALLBACK_INFO* callback_info,
        const LARGE_INTEGER offset,
        const LARGE_INTEGER length,
        const std::uint8_t* bytes,
        const NTSTATUS completion_status) {
        CF_OPERATION_INFO operation_info{};
        operation_info.StructSize = sizeof(operation_info);
        operation_info.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
        operation_info.ConnectionKey = callback_info->ConnectionKey;
        operation_info.TransferKey = callback_info->TransferKey;
        operation_info.CorrelationVector = callback_info->CorrelationVector;
        operation_info.RequestKey = callback_info->RequestKey;

        CF_OPERATION_PARAMETERS operation_parameters{};
        operation_parameters.ParamSize = ASNW_SIZE_OF_OP_PARAM(TransferData);
        operation_parameters.TransferData.Flags = CF_OPERATION_TRANSFER_DATA_FLAG_NONE;
        operation_parameters.TransferData.CompletionStatus = completion_status;
        operation_parameters.TransferData.Buffer =
            completion_status == STATUS_SUCCESS ? const_cast<std::uint8_t*>(bytes) : nullptr;
        operation_parameters.TransferData.Offset = offset;
        operation_parameters.TransferData.Length = length;
        const HRESULT result = CfExecute(&operation_info, &operation_parameters);
        if (FAILED(result)) {
            std::wcerr << L"CfExecute failed: " << HResultText(result) << L'\n';
        }
    }

    static void CALLBACK OnFetchData(
        const CF_CALLBACK_INFO* callback_info,
        const CF_CALLBACK_PARAMETERS* parameters) {
        if (active_ != nullptr) {
            active_->FetchData(callback_info, parameters);
        }
    }

    static void CALLBACK OnCancelFetchData(
        const CF_CALLBACK_INFO*,
        const CF_CALLBACK_PARAMETERS*) {}

    static void CALLBACK OnNotifyDehydrate(
        const CF_CALLBACK_INFO* callback_info,
        const CF_CALLBACK_PARAMETERS*) {
        if (active_ != nullptr) {
            active_->AcknowledgeDehydration(callback_info);
        }
    }

    static void CALLBACK OnNotifyDehydrateCompletion(
        const CF_CALLBACK_INFO*,
        const CF_CALLBACK_PARAMETERS*) {}

    void AcknowledgeDehydration(const CF_CALLBACK_INFO* callback_info) const {
        const auto decoded_identity = VersionCatalog::DecodeIdentity(
            callback_info->FileIdentity,
            callback_info->FileIdentityLength);
        bool protected_path = false;
        if (decoded_identity.has_value()) {
            std::lock_guard<std::mutex> lock(catalog_mutex_);
            const VersionCatalogNode* node =
                catalog_.FindByIdentity(*decoded_identity);
            if (node != nullptr) {
                if (unsynced_paths_.count(node->relative_path) != 0) {
                    protected_path = true;
                }
                for (const auto& conflict : catalog_.conflicts()) {
                    if (conflict.relative_path == node->relative_path) {
                        protected_path = true;
                        break;
                    }
                }
            }
        }
        const DehydrationAcknowledgement decision =
            DecideDehydrationAcknowledgement(
                callback_info->FileIdentity != nullptr &&
                    callback_info->FileIdentityLength > 0,
                protected_path);
        const NTSTATUS completion_status =
            decision == DehydrationAcknowledgement::Allow
                ? STATUS_SUCCESS
                : STATUS_CLOUD_FILE_DEHYDRATION_DISALLOWED;

        CF_OPERATION_INFO operation_info{};
        operation_info.StructSize = sizeof(operation_info);
        operation_info.Type = CF_OPERATION_TYPE_ACK_DEHYDRATE;
        operation_info.ConnectionKey = callback_info->ConnectionKey;
        operation_info.TransferKey = callback_info->TransferKey;
        operation_info.CorrelationVector = callback_info->CorrelationVector;
        operation_info.RequestKey = callback_info->RequestKey;
        CF_OPERATION_PARAMETERS operation_parameters{};
        operation_parameters.ParamSize =
            ASNW_SIZE_OF_OP_PARAM(AckDehydrate);
        operation_parameters.AckDehydrate.Flags =
            CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE;
        operation_parameters.AckDehydrate.CompletionStatus = completion_status;
        operation_parameters.AckDehydrate.FileIdentity =
            decision == DehydrationAcknowledgement::Allow
                ? callback_info->FileIdentity
                : nullptr;
        operation_parameters.AckDehydrate.FileIdentityLength =
            decision == DehydrationAcknowledgement::Allow
                ? callback_info->FileIdentityLength
                : 0;
        const HRESULT result = CfExecute(&operation_info, &operation_parameters);
        if (FAILED(result)) {
            std::wcerr << L"Could not acknowledge placeholder dehydration: "
                       << HResultText(result) << L'\n';
        }
    }

    void FetchData(
        const CF_CALLBACK_INFO* callback_info,
        const CF_CALLBACK_PARAMETERS* parameters) const {
        const auto offset = parameters->FetchData.RequiredFileOffset;
        const auto requested_length = parameters->FetchData.RequiredLength;

        const auto decoded_identity = VersionCatalog::DecodeIdentity(
            callback_info->FileIdentity,
            callback_info->FileIdentityLength);
        const std::wstring identity = decoded_identity.value_or(std::wstring{});
        std::optional<VersionCatalogEntry> entry;
        {
            std::lock_guard<std::mutex> lock(catalog_mutex_);
            const VersionCatalogNode* node = catalog_.FindByIdentity(identity);
            if (node != nullptr &&
                node->kind == VersionCatalogNodeKind::File &&
                node->entry.has_value()) {
                entry = *node->entry;
            }
        }
        if (!entry.has_value()) {
            CompleteTransfer(
                callback_info,
                offset,
                requested_length,
                nullptr,
                STATUS_CLOUD_FILE_UNSUCCESSFUL);
            return;
        }

        const std::filesystem::path temp_directory = std::filesystem::temp_directory_path();
        try {
            std::vector<std::uint8_t> bytes;
            try {
                bytes = bridge_.FetchVerifiedBytes(*entry, temp_directory);
            } catch (const std::exception& first_error) {
                if (!IsRetryableVersionedFetchFailure(first_error.what(), 0)) {
                    throw;
                }
                Sleep(100);
                try {
                    bytes = bridge_.FetchVerifiedBytes(*entry, temp_directory);
                } catch (const std::exception& second_error) {
                    throw std::runtime_error(
                        std::string(first_error.what()) + "; retry failed: " + second_error.what());
                }
            }
            const auto verified = VersionCatalog::VerifyAndReadRange(
                *entry,
                bytes,
                static_cast<std::uint64_t>(offset.QuadPart < 0 ? 0 : offset.QuadPart),
                static_cast<std::uint64_t>(requested_length.QuadPart < 0 ? 0 : requested_length.QuadPart));
            CompleteTransfer(
                callback_info,
                offset,
                LargeInteger(static_cast<LONGLONG>(verified.size())),
                verified.empty() ? nullptr : verified.data(),
                STATUS_SUCCESS);
        } catch (const std::exception& error) {
            const NTSTATUS status = NtStatusForVersionedFailure(error.what());
            CompleteTransfer(
                callback_info,
                offset,
                requested_length,
                nullptr,
                status);
        }
    }

    VersionedBridgeConfig config_;
    VersionedBridge bridge_;
    std::filesystem::path root_;
    mutable std::mutex catalog_mutex_;
    std::mutex conflict_mutex_;
    VersionedConflictState conflict_state_;
    bool conflict_state_loaded_ = false;
    bool conflict_state_corrupt_ = false;
    VersionCatalog catalog_;
    std::map<std::wstring, LocalFileSignature> last_signatures_;
    std::map<std::wstring, LocalFileSignature> failed_signatures_;
    std::map<std::wstring, LocalFileSignature> published_signatures_;
    std::set<std::wstring> unsynced_paths_;
    CF_CONNECTION_KEY connection_key_{};
    bool connected_ = false;
    std::string last_error_;
    std::atomic_bool stopping_{false};
    HANDLE stop_event_ = nullptr;
    std::thread monitor_thread_;
    std::thread publish_thread_;
    std::thread refresh_thread_;
    std::atomic<std::uint64_t> catalog_generation_{0};
    bool pin_monitor_reaped_ = true;

    static VersionedProviderRuntime* active_;
    static CF_CALLBACK_REGISTRATION callback_table_[];
};

VersionedProviderRuntime* VersionedProviderRuntime::active_ = nullptr;
CF_CALLBACK_REGISTRATION VersionedProviderRuntime::callback_table_[] = {
    {CF_CALLBACK_TYPE_FETCH_DATA, &VersionedProviderRuntime::OnFetchData},
    {CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, &VersionedProviderRuntime::OnCancelFetchData},
    {CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE, &VersionedProviderRuntime::OnNotifyDehydrate},
    {CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION,
     &VersionedProviderRuntime::OnNotifyDehydrateCompletion},
    CF_CALLBACK_REGISTRATION_END,
};

std::filesystem::path KnownFolderPath(const KNOWNFOLDERID& folder_id) {
    PWSTR value = nullptr;
    const HRESULT result = SHGetKnownFolderPath(folder_id, KF_FLAG_DEFAULT, nullptr, &value);
    if (FAILED(result) || value == nullptr) {
        throw std::runtime_error("Could not resolve the current user's LocalAppData folder");
    }
    std::filesystem::path path(value);
    CoTaskMemFree(value);
    return path;
}

}  // namespace

std::filesystem::path SyntheticMasterPath() {
    return KnownFolderPath(FOLDERID_LocalAppData) / kAppDirectoryName;
}

std::filesystem::path SyntheticSyncRootPath() {
    return SyntheticMasterPath() / kSyncRootDirectoryName;
}

int RunVersionedProvider(const VersionedBridgeConfig& config, const std::filesystem::path& sync_root) {
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    int result = 1;
    try {
        RequirePackageIdentity();
        VersionedProviderRuntime runtime(config, sync_root);
        result = runtime.Run();
    } catch (const std::exception& error) {
        std::cerr << "The versioned provider could not start: " << error.what() << '\n';
    } catch (...) {
        std::wcerr << L"The versioned provider could not start.\n";
    }
    winrt::uninit_apartment();
    return result;
}


int UnregisterVersionedProvider(
    const VersionedBridgeConfig& config,
    const std::filesystem::path& sync_root,
    const bool preflight_only) {
    const VersionedUninstallSafety safety = InspectVersionedUninstallSafety(config, sync_root);
    if (!safety.safe()) {
        std::cerr << FormatVersionedUninstallSafety(safety);
        std::wcerr << L"Refusing to unregister the versioned sync root while local content or "
                      L"unresolved changes remain.\n";
        return 3;
    }
    if (preflight_only) {
        std::wcout << L"Versioned uninstall preflight: SAFE\n" << std::flush;
        return 0;
    }

    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    int result = 1;
    try {
        RequirePackageIdentity();
        const std::wstring sync_root_id =
            std::wstring(L"AnyShareNativeWindowsVersioned!") + CurrentUserSid() +
            L"!" + kSyncRootIdAccount;
        try {
            winrt::Windows::Storage::Provider::StorageProviderSyncRootManager::Unregister(
                winrt::hstring(sync_root_id));
            std::wcout << L"Unregistered versioned sync root\n" << std::flush;
            result = 0;
        } catch (const winrt::hresult_error& error) {
            if (error.code() == HRESULT_FROM_WIN32(ERROR_NOT_FOUND)) {
                std::wcout << L"Versioned sync root was already unregistered\n" << std::flush;
                result = 0;
            } else {
                std::wcerr << L"StorageProviderSyncRootManager::Unregister failed: "
                           << HResultText(error.code()) << L'\n';
            }
        }
    } catch (const std::exception& error) {
        std::cerr << "Could not unregister the versioned provider: " << error.what() << '\n';
    } catch (...) {
        std::wcerr << L"Could not unregister the versioned provider.\n";
    }
    winrt::uninit_apartment();
    return result;
}

int RunSyntheticProvider() {
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    int result = 1;
    try {
        RequirePackageIdentity();
        ProviderRuntime runtime;
        result = runtime.Run();
    } catch (const std::exception& error) {
        std::cerr << "The synthetic provider could not start: " << error.what() << '\n';
    } catch (...) {
        std::wcerr << L"The synthetic provider could not start.\n";
    }
    winrt::uninit_apartment();
    return result;
}

int UnregisterSyntheticProvider() {
    winrt::init_apartment(winrt::apartment_type::multi_threaded);
    int result = 1;
    try {
        RequirePackageIdentity();
        const auto root = SyntheticSyncRootPath();
        if (!PathExists(root)) {
            std::wcout << L"Synthetic sync root does not exist: " << root.wstring() << L'\n';
            result = 0;
        } else {
            ValidateExistingSyntheticTree(root);
            try {
                winrt::Windows::Storage::Provider::StorageProviderSyncRootManager::Unregister(
                    winrt::hstring(GetSyncRootId()));
                std::wcout << L"Unregistered synthetic sync root: " << root.wstring() << L'\n';
                result = 0;
            } catch (const winrt::hresult_error& error) {
                std::wcerr << L"StorageProviderSyncRootManager::Unregister failed: "
                           << HResultText(error.code()) << L'\n';
            }
        }
    } catch (const std::exception& error) {
        std::cerr << "Could not unregister the synthetic provider: " << error.what() << '\n';
    } catch (...) {
        std::wcerr << L"Refusing to unregister because the fixed synthetic tree did not validate.\n";
    }
    winrt::uninit_apartment();
    return result;
}

}  // namespace anyshare::native_windows
