#include "versioned_bridge.h"

#include <Windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace anyshare::native_windows {
namespace {

std::vector<wchar_t> BuildVersionedEnvironmentBlock() {
    std::vector<std::wstring> entries;
    LPWCH raw_environment = GetEnvironmentStringsW();
    if (raw_environment != nullptr) {
        for (LPWCH cursor = raw_environment; *cursor != L'\0';) {
            std::wstring entry(cursor);
            const auto separator = entry.find(L'=');
            if (separator != std::wstring::npos) {
                const std::wstring name = entry.substr(0, separator);
                if (name != L"PYTHONIOENCODING" && name != L"PYTHONUTF8") {
                    entries.push_back(entry);
                }
            } else {
                entries.push_back(entry);
            }
            cursor += entry.size() + 1;
        }
        FreeEnvironmentStringsW(raw_environment);
    }
    entries.emplace_back(L"PYTHONIOENCODING=utf-8");
    entries.emplace_back(L"PYTHONUTF8=1");

    std::size_t character_count = 1;
    for (const auto& entry : entries) {
        character_count += entry.size() + 1;
    }
    std::vector<wchar_t> block(character_count, L'\0');
    std::size_t offset = 0;
    for (const auto& entry : entries) {
        std::copy(entry.begin(), entry.end(), block.begin() + static_cast<std::ptrdiff_t>(offset));
        offset += entry.size() + 1;
    }
    return block;
}

std::wstring Utf8ToWideLocal(const std::string& input) {
    return std::wstring(input.begin(), input.end());
}

}  // namespace

VersionedBridge::VersionedBridge(VersionedBridgeConfig config)
    : config_(std::move(config)) {}

const VersionedBridgeConfig& VersionedBridge::config() const noexcept {
    return config_;
}

std::wstring VersionedBridge::QuoteArgument(const std::wstring& argument) {
    if (argument.empty()) {
        return L"\"\"";
    }

    bool needs_quotes = false;
    for (const wchar_t character : argument) {
        if (character == L' ' || character == L'\t' || character == L'\n' ||
            character == L'\v' || character == L'\r' || character == L'"') {
            needs_quotes = true;
            break;
        }
    }
    if (!needs_quotes) {
        return argument;
    }

    std::wstring quoted = L"\"";
    std::size_t backslashes = 0;
    for (const wchar_t character : argument) {
        if (character == L'\\') {
            ++backslashes;
        } else if (character == L'"') {
            quoted.append(backslashes * 2 + 1, L'\\');
            quoted.push_back(character);
            backslashes = 0;
        } else {
            if (backslashes > 0) {
                quoted.append(backslashes, L'\\');
                backslashes = 0;
            }
            quoted.push_back(character);
        }
    }
    quoted.append(backslashes * 2, L'\\');
    quoted.push_back(L'"');
    return quoted;
}

VersionedBridgeProcessResult VersionedBridge::RunProcess(
    const std::filesystem::path& executable,
    const std::vector<std::wstring>& arguments,
    const std::filesystem::path& working_directory,
    std::chrono::milliseconds timeout) {
    VersionedBridgeProcessResult result;

    const std::vector<wchar_t> environment_block = BuildVersionedEnvironmentBlock();

    std::wstring command_line = QuoteArgument(executable.wstring());
    for (const std::wstring& argument : arguments) {
        command_line += L" ";
        command_line += QuoteArgument(argument);
    }

    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;

    HANDLE stdout_read = nullptr;
    HANDLE stdout_write = nullptr;
    HANDLE stderr_read = nullptr;
    HANDLE stderr_write = nullptr;
    if (!CreatePipe(&stdout_read, &stdout_write, &security, 0) ||
        !CreatePipe(&stderr_read, &stderr_write, &security, 0)) {
        result.exit_code = static_cast<std::uint32_t>(GetLastError());
        result.stderr_utf8 = "Could not create process pipes";
        return result;
    }

    SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(stderr_read, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = stdout_write;
    startup.hStdError = stderr_write;

    PROCESS_INFORMATION process{};
    std::wstring mutable_command = command_line;
    const wchar_t* working_directory_ptr =
        working_directory.empty() ? nullptr : working_directory.c_str();
    const BOOL created = CreateProcessW(
        executable.c_str(),
        mutable_command.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
        environment_block.empty() ? nullptr : const_cast<LPVOID>(static_cast<const void*>(environment_block.data())),
        working_directory_ptr,
        &startup,
        &process);

    CloseHandle(stdout_write);
    stdout_write = nullptr;
    CloseHandle(stderr_write);
    stderr_write = nullptr;

    if (!created) {
        const DWORD error = GetLastError();
        CloseHandle(stdout_read);
        CloseHandle(stderr_read);
        result.exit_code = error;
        result.stderr_utf8 = "CreateProcessW failed with error " + std::to_string(error);
        return result;
    }

    auto read_available = [](HANDLE pipe, std::string& destination) {
        for (;;) {
            DWORD available = 0;
            if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) {
                break;
            }
            if (available == 0) {
                break;
            }
            std::vector<char> buffer(available);
            DWORD read = 0;
            if (!::ReadFile(pipe, buffer.data(), available, &read, nullptr) || read == 0) {
                break;
            }
            destination.append(buffer.data(), read);
        }
    };

    const auto started = std::chrono::steady_clock::now();
    bool exited = false;
    for (;;) {
        read_available(stdout_read, result.stdout_utf8);
        read_available(stderr_read, result.stderr_utf8);

        const DWORD wait_result = WaitForSingleObject(process.hProcess, 0);
        if (wait_result == WAIT_OBJECT_0) {
            exited = true;
            break;
        }

        const auto elapsed = std::chrono::steady_clock::now() - started;
        if (elapsed >= timeout) {
            result.timed_out = true;
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, INFINITE);
            exited = true;
            break;
        }
        Sleep(10);
    }

    read_available(stdout_read, result.stdout_utf8);
    read_available(stderr_read, result.stderr_utf8);

    DWORD exit_code = 1;
    GetExitCodeProcess(process.hProcess, &exit_code);
    result.exit_code = exit_code;

    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    CloseHandle(stdout_read);
    CloseHandle(stderr_read);

    if (result.timed_out) {
        result.stderr_utf8 += "\nProcess timed out";
    }
    return result;
}

std::vector<std::uint8_t> VersionedBridge::ReadFile(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("Could not open fetched version content: " + path.string());
    }
    input.seekg(0, std::ios::end);
    const std::streamoff size = input.tellg();
    if (size < 0) {
        throw std::runtime_error("Could not size fetched version content");
    }
    input.seekg(0, std::ios::beg);

    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    if (size > 0 && !input.read(reinterpret_cast<char*>(bytes.data()), size)) {
        throw std::runtime_error("Could not read fetched version content");
    }
    return bytes;
}

VersionCatalog VersionedBridge::FetchCatalog() const {
    std::vector<std::wstring> arguments = {L"-m", L"anyshare_bidir_sync"};
    if (!config_.config_path.empty()) {
        arguments.push_back(L"--config");
        arguments.push_back(config_.config_path.wstring());
    }
    arguments.push_back(L"version-list");
    if (!config_.local_version_root.empty()) {
        arguments.push_back(L"--local-version-root");
        arguments.push_back(config_.local_version_root.wstring());
    }

    const VersionedBridgeProcessResult process = RunProcess(
        config_.python_executable,
        arguments,
        config_.working_directory,
        config_.timeout);
    if (process.timed_out) {
        throw std::runtime_error("version-list timed out");
    }
    if (process.exit_code != 0) {
        std::string message = "version-list failed with exit code " +
                              std::to_string(process.exit_code);
        if (!process.stderr_utf8.empty()) {
            message += ": " + process.stderr_utf8;
        }
        throw std::runtime_error(message);
    }

    return VersionCatalog::Parse(process.stdout_utf8);
}

std::vector<std::uint8_t> VersionedBridge::FetchVerifiedBytes(
    const VersionCatalogEntry& entry,
    const std::filesystem::path& temp_directory) const {
    std::error_code create_error;
    std::filesystem::create_directories(temp_directory, create_error);
    if (create_error) {
        throw std::runtime_error("Could not create version fetch temp directory");
    }

    static std::atomic<std::uint64_t> temp_file_sequence{0};
    const auto temp_file_sequence_value = ++temp_file_sequence;

    const std::filesystem::path temp_file =
        temp_directory / (L"anyshare-version-fetch-" +
                          std::to_wstring(GetCurrentProcessId()) + L"-" +
                          std::to_wstring(temp_file_sequence_value) + L"-" +
                          std::wstring(entry.record_id.begin(), entry.record_id.end()) +
                          L".bin");

    auto cleanup = [&temp_file]() {
        std::error_code ignored;
        std::filesystem::remove(temp_file, ignored);
    };

    try {
        std::vector<std::wstring> arguments = {
            L"-m",
            L"anyshare_bidir_sync",
        };
        if (!config_.config_path.empty()) {
            arguments.push_back(L"--config");
            arguments.push_back(config_.config_path.wstring());
        }
        arguments.push_back(L"version-fetch");
        arguments.push_back(L"--record-id");
        arguments.push_back(std::wstring(entry.record_id.begin(), entry.record_id.end()));
        arguments.push_back(L"--output");
        arguments.push_back(temp_file.wstring());
        if (!config_.local_version_root.empty()) {
            arguments.push_back(L"--local-version-root");
            arguments.push_back(config_.local_version_root.wstring());
        }

        const VersionedBridgeProcessResult process = RunProcess(
            config_.python_executable,
            arguments,
            config_.working_directory,
            config_.timeout);
        if (process.timed_out) {
            cleanup();
            throw std::runtime_error("version-fetch timed out");
        }
        if (process.exit_code != 0) {
            cleanup();
            std::string message = "version-fetch failed with exit code " +
                                  std::to_string(process.exit_code);
            if (!process.stderr_utf8.empty()) {
                message += ": " + process.stderr_utf8;
            }
            throw std::runtime_error(message);
        }
        if (!std::filesystem::exists(temp_file)) {
            cleanup();
            throw std::runtime_error("version-fetch did not create its output file");
        }

        const std::vector<std::uint8_t> bytes = ReadFile(temp_file);
        cleanup();
        return VersionCatalog::VerifyAndReadRange(entry, bytes, 0, entry.size);
    } catch (...) {
        cleanup();
        throw;
    }
}

}  // namespace anyshare::native_windows
