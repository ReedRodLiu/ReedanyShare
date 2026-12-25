#include "cfapi_provider.h"
#include "versioned_bridge.h"

#include <Windows.h>

#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <cstdlib>
#include <filesystem>
#include <io.h>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

namespace {

bool ReadArgumentValue(
    const int argc,
    wchar_t** argv,
    int& index,
    std::wstring& value) {
    if (index + 1 >= argc) {
        return false;
    }
    ++index;
    value = argv[index];
    return true;
}

anyshare::native_windows::VersionedBridgeConfig ParseBridgeConfig(
    const int argc,
    wchar_t** argv,
    int start_index,
    std::filesystem::path* sync_root = nullptr,
    bool* preflight_only = nullptr) {
    anyshare::native_windows::VersionedBridgeConfig config;
    for (int index = start_index; index < argc; ++index) {
        const std::wstring_view argument = argv[index];
        if (argument == L"--python") {
            std::wstring value;
            if (!ReadArgumentValue(argc, argv, index, value)) {
                throw std::invalid_argument("missing value for --python");
            }
            config.python_executable = value;
        } else if (argument == L"--local-version-root") {
            std::wstring value;
            if (!ReadArgumentValue(argc, argv, index, value)) {
                throw std::invalid_argument("missing value for --local-version-root");
            }
            config.local_version_root = value;
        } else if (argument == L"--config") {
            std::wstring value;
            if (!ReadArgumentValue(argc, argv, index, value)) {
                throw std::invalid_argument("missing value for --config");
            }
            config.config_path = value;
        } else if (argument == L"--working-dir") {
            std::wstring value;
            if (!ReadArgumentValue(argc, argv, index, value)) {
                throw std::invalid_argument("missing value for --working-dir");
            }
            config.working_directory = value;
        } else if (argument == L"--timeout-ms") {
            std::wstring value;
            if (!ReadArgumentValue(argc, argv, index, value)) {
                throw std::invalid_argument("missing value for --timeout-ms");
            }
            config.timeout = std::chrono::milliseconds(std::stoull(value));
        } else if (argument == L"--sync-root") {
            std::wstring value;
            if (!ReadArgumentValue(argc, argv, index, value)) {
                throw std::invalid_argument("missing value for --sync-root");
            }
            if (sync_root != nullptr) {
                *sync_root = value;
            }
        } else if (argument == L"--preflight-only") {
            if (preflight_only != nullptr) {
                *preflight_only = true;
            }
        } else {
        }
    }
    return config;
}

std::wstring AsciiToWide(const std::string& value) {
    return std::wstring(value.begin(), value.end());
}

void WriteJsonString(std::wostream& output, const std::wstring& value) {
    output << L'"';
    for (wchar_t character : value) {
        switch (character) {
            case L'"':
                output << L"\\\"";
                break;
            case L'\\':
                output << L"\\\\";
                break;
            case L'\b':
                output << L"\\b";
                break;
            case L'\f':
                output << L"\\f";
                break;
            case L'\n':
                output << L"\\n";
                break;
            case L'\r':
                output << L"\\r";
                break;
            case L'\t':
                output << L"\\t";
                break;
            default:
                if (character < 0x20) {
                    wchar_t buffer[8]{};
                    swprintf_s(buffer, L"\\u%04X", static_cast<unsigned int>(character));
                    output << buffer;
                } else {
                    output << character;
                }
                break;
        }
    }
    output << L'"';
}

}  // namespace

int wmain(const int argument_count, wchar_t** arguments) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    _setmode(_fileno(stdout), _O_U8TEXT);

    if (argument_count == 1 ||
        (argument_count == 2 && std::wstring_view(arguments[1]) == L"run")) {
        return anyshare::native_windows::RunSyntheticProvider();
    }
    if (argument_count == 2 && std::wstring_view(arguments[1]) == L"unregister") {
        return anyshare::native_windows::UnregisterSyntheticProvider();
    }
    if (argument_count == 2 && std::wstring_view(arguments[1]) == L"path") {
        std::wcout << anyshare::native_windows::SyntheticSyncRootPath().wstring() << L'\n';
        return 0;
    }

    const std::wstring_view command = argument_count > 1 ? arguments[1] : L"";
    if (command == L"versioned-run") {
        std::filesystem::path sync_root;
        try {
            const auto config = ParseBridgeConfig(argument_count, arguments, 2, &sync_root);
            if (sync_root.empty()) {
                sync_root = std::filesystem::temp_directory_path() / L"anyshare-versioned-sync-root";
            }
            return anyshare::native_windows::RunVersionedProvider(config, sync_root);
        } catch (const std::exception& error) {
            std::wcerr << L"versioned run failed: "
                       << std::wstring(error.what(), error.what() + std::strlen(error.what()))
                       << L'\n';
            return 1;
        }
    }

    if (command == L"versioned-unregister") {
        std::filesystem::path sync_root;
        bool preflight_only = false;
        try {
            const auto config =
                ParseBridgeConfig(argument_count, arguments, 2, &sync_root, &preflight_only);
            if (sync_root.empty()) {
                sync_root = std::filesystem::temp_directory_path() / L"anyshare-versioned-sync-root";
            }
            return anyshare::native_windows::UnregisterVersionedProvider(
                config, sync_root, preflight_only);
        } catch (const std::exception& error) {
            std::wcerr << L"versioned unregister failed: "
                       << std::wstring(error.what(), error.what() + std::strlen(error.what()))
                       << L'\n';
            return 1;
        }
    }

    if (command == L"versioned-preview") {
        try {
            const auto config = ParseBridgeConfig(argument_count, arguments, 2);
            anyshare::native_windows::VersionedBridge bridge(config);
            const auto catalog = bridge.FetchCatalog();
            std::wcout << L"versioned catalog: " << catalog.nodes().size()
                       << L" nodes, " << catalog.entries().size()
                       << L" entries, " << catalog.conflicts().size()
                       << L" conflicts\n";
            for (const auto& node : catalog.nodes()) {
                std::wcout << (node.kind == anyshare::native_windows::VersionCatalogNodeKind::Directory
                                    ? L"dir "
                                    : L"file ")
                           << node.relative_path << L" identity="
                           << node.decode_identity() << L'\n';
            }
            for (const auto& conflict : catalog.conflicts()) {
                std::wcout << L"conflict " << conflict.relative_path << L'\n';
            }
            return 0;
        } catch (const std::exception& error) {
            std::wcerr << L"versioned preview failed: "
                       << std::wstring(error.what(), error.what() + std::strlen(error.what()))
                       << L'\n';
            return 1;
        }
    }

    if (command == L"versioned-fetch") {
        std::wstring record_id;
        std::wstring output_path;
        int option_start = 2;
        std::vector<std::wstring> remaining;
        for (int index = 2; index < argument_count; ++index) {
            const std::wstring_view argument = arguments[index];
            if (argument == L"--record-id") {
                if (index + 1 >= argument_count) {
                    std::wcerr << L"missing value for --record-id\n";
                    return 2;
                }
                record_id = arguments[++index];
            } else if (argument == L"--output") {
                if (index + 1 >= argument_count) {
                    std::wcerr << L"missing value for --output\n";
                    return 2;
                }
                output_path = arguments[++index];
            } else {
                remaining.push_back(arguments[index]);
            }
        }
        if (record_id.empty() || output_path.empty()) {
            std::wcerr << L"versioned-fetch requires --record-id and --output\n";
            return 2;
        }

        anyshare::native_windows::VersionedBridgeConfig config;
        for (int index = 2; index < argument_count; ++index) {
            const std::wstring_view argument = arguments[index];
            if (argument == L"--python" && index + 1 < argument_count) {
                config.python_executable = arguments[++index];
            } else if (argument == L"--local-version-root" && index + 1 < argument_count) {
                config.local_version_root = arguments[++index];
            } else if (argument == L"--config" && index + 1 < argument_count) {
                config.config_path = arguments[++index];
            } else if (argument == L"--working-dir" && index + 1 < argument_count) {
                config.working_directory = arguments[++index];
            } else if (argument == L"--timeout-ms" && index + 1 < argument_count) {
                config.timeout = std::chrono::milliseconds(std::stoull(arguments[++index]));
            }
        }

        try {
            anyshare::native_windows::VersionedBridge bridge(config);
            const auto catalog = bridge.FetchCatalog();
            const anyshare::native_windows::VersionCatalogEntry* entry = nullptr;
            for (const auto& candidate : catalog.entries()) {
                if (candidate.record_id == std::string(record_id.begin(), record_id.end())) {
                    entry = &candidate;
                    break;
                }
            }
            if (entry == nullptr) {
                std::wcerr << L"record id not found in version catalog\n";
                return 1;
            }
            const fs::path temp_directory = fs::temp_directory_path();
            const auto bytes = bridge.FetchVerifiedBytes(*entry, temp_directory);
            std::ofstream output(output_path, std::ios::binary | std::ios::trunc);
            if (!output) {
                std::wcerr << L"could not open output file\n";
                return 1;
            }
            output.write(reinterpret_cast<const char*>(bytes.data()),
                         static_cast<std::streamsize>(bytes.size()));
            if (!output) {
                std::wcerr << L"could not write output file\n";
                return 1;
            }
            std::wcout << L"fetched " << bytes.size() << L" verified bytes\n";
            return 0;
        } catch (const std::exception& error) {
            std::wcerr << L"versioned fetch failed: "
                       << std::wstring(error.what(), error.what() + std::strlen(error.what()))
                       << L'\n';
            return 1;
        }
    }

    if (command == L"versioned-publish") {
        anyshare::native_windows::VersionedBridgeConfig config;
        std::wstring relative_path;
        std::wstring input_path;
        std::optional<std::wstring> parent_record_id;
        try {
            for (int index = 2; index < argument_count; ++index) {
                const std::wstring_view argument = arguments[index];
                if (argument == L"--relative-path") {
                    if (!ReadArgumentValue(argument_count, arguments, index, relative_path)) {
                        throw std::invalid_argument("missing value for --relative-path");
                    }
                } else if (argument == L"--input") {
                    if (!ReadArgumentValue(argument_count, arguments, index, input_path)) {
                        throw std::invalid_argument("missing value for --input");
                    }
                } else if (argument == L"--parent-record-id") {
                    std::wstring value;
                    if (!ReadArgumentValue(argument_count, arguments, index, value)) {
                        throw std::invalid_argument("missing value for --parent-record-id");
                    }
                    parent_record_id = value;
                } else if (argument == L"--python") {
                    std::wstring value;
                    if (!ReadArgumentValue(argument_count, arguments, index, value)) {
                        throw std::invalid_argument("missing value for --python");
                    }
                    config.python_executable = value;
                } else if (argument == L"--local-version-root") {
                    std::wstring value;
                    if (!ReadArgumentValue(argument_count, arguments, index, value)) {
                        throw std::invalid_argument("missing value for --local-version-root");
                    }
                    config.local_version_root = value;
                } else if (argument == L"--config") {
                    std::wstring value;
                    if (!ReadArgumentValue(argument_count, arguments, index, value)) {
                        throw std::invalid_argument("missing value for --config");
                    }
                    config.config_path = value;
                } else if (argument == L"--working-dir") {
                    std::wstring value;
                    if (!ReadArgumentValue(argument_count, arguments, index, value)) {
                        throw std::invalid_argument("missing value for --working-dir");
                    }
                    config.working_directory = value;
                } else if (argument == L"--timeout-ms") {
                    std::wstring value;
                    if (!ReadArgumentValue(argument_count, arguments, index, value)) {
                        throw std::invalid_argument("missing value for --timeout-ms");
                    }
                    config.timeout = std::chrono::milliseconds(std::stoull(value));
                }
            }
            if (relative_path.empty() || input_path.empty()) {
                std::wcerr << L"versioned-publish requires --relative-path and --input\n";
                return 2;
            }

            std::optional<std::string> parent_utf8;
            if (parent_record_id.has_value()) {
                parent_utf8 = std::string(parent_record_id->begin(), parent_record_id->end());
            }
            anyshare::native_windows::VersionedBridge bridge(config);
            const auto entry = bridge.PublishFile(
                relative_path,
                std::filesystem::path(input_path),
                parent_utf8);

            std::wcout << L"{\"record_id\":";
            WriteJsonString(std::wcout, AsciiToWide(entry.record_id));
            std::wcout << L",\"relative_path\":";
            WriteJsonString(std::wcout, entry.relative_path);
            std::wcout << L",\"parent_record_id\":";
            if (entry.parent_record_id.has_value()) {
                WriteJsonString(std::wcout, AsciiToWide(*entry.parent_record_id));
            } else {
                std::wcout << L"null";
            }
            std::wcout << L",\"sha256\":";
            WriteJsonString(std::wcout, AsciiToWide(entry.sha256));
            std::wcout << L",\"size\":" << entry.size << L",\"record_name\":";
            WriteJsonString(std::wcout, AsciiToWide(entry.record_name));
            std::wcout << L",\"content_name\":";
            WriteJsonString(std::wcout, AsciiToWide(entry.content_name));
            std::wcout << L"}\n" << std::flush;
            return 0;
        } catch (const std::exception& error) {
            std::wcerr << L"versioned publish failed: "
                       << std::wstring(error.what(), error.what() + std::strlen(error.what()))
                       << L'\n' << std::flush;
            return 1;
        }
    }

    if (argument_count == 2 && std::wstring_view(arguments[1]) == L"help") {
        std::wcout
            << L"AnyShare Native Windows synthetic Cloud Files prototype\n"
            << L"  (no argument)  Register/reconnect and run the provider\n"
            << L"  run            Register/reconnect and run the provider\n"
            << L"  path           Print the fixed synthetic sync root\n"
            << L"  unregister     Remove only the verified synthetic root\n"
            << L"  versioned-preview  Read-only version catalog preview\n"
            << L"  versioned-fetch    Fetch and verify one version record\n"
            << L"  versioned-publish  Publish one immutable version record\n";
        return 0;
    }

    std::wcerr << L"Unknown argument. Run AnyShareNativeWindows.exe help.\n";
    return 2;
}
