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
    if (input.empty()) {
        return {};
    }
    const int required = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        input.data(),
        static_cast<int>(input.size()),
        nullptr,
        0);
    if (required <= 0) {
        throw std::invalid_argument("could not convert UTF-8 path to wide");
    }
    std::wstring result(static_cast<std::size_t>(required), L'\0');
    const int written = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        input.data(),
        static_cast<int>(input.size()),
        result.data(),
        required);
    if (written != required) {
        throw std::invalid_argument("could not convert UTF-8 path to wide");
    }
    return result;
}

std::string WideToUtf8Local(const std::wstring& input) {
    if (input.empty()) {
        return {};
    }
    const int required = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        input.data(),
        static_cast<int>(input.size()),
        nullptr,
        0,
        nullptr,
        nullptr);
    if (required <= 0) {
        throw std::invalid_argument("could not convert wide path to UTF-8");
    }
    std::string result(static_cast<std::size_t>(required), '\0');
    const int written = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        input.data(),
        static_cast<int>(input.size()),
        result.data(),
        required,
        nullptr,
        nullptr);
    if (written != required) {
        throw std::invalid_argument("could not convert wide path to UTF-8");
    }
    return result;
}

std::string ExtractFetchJsonString(std::string_view json, std::string_view key) {
    const std::string quoted = "\"" + std::string(key) + "\"";
    const std::size_t key_position = json.find(quoted);
    if (key_position == std::string_view::npos) {
        throw std::runtime_error("version-fetch output is missing a field");
    }
    std::size_t cursor = json.find(':', key_position + quoted.size());
    if (cursor == std::string_view::npos) {
        throw std::runtime_error("version-fetch output field has no value");
    }
    ++cursor;
    while (cursor < json.size() &&
           (json[cursor] == ' ' || json[cursor] == '\t' ||
            json[cursor] == '\r' || json[cursor] == '\n')) {
        ++cursor;
    }
    if (cursor >= json.size() || json[cursor] != '"') {
        throw std::runtime_error("version-fetch output field is not a string");
    }
    ++cursor;
    std::string value;
    while (cursor < json.size()) {
        const char ch = json[cursor++];
        if (ch == '"') {
            return value;
        }
        if (ch == '\\') {
            if (cursor >= json.size()) {
                throw std::runtime_error("version-fetch output has a truncated escape");
            }
            const char escaped = json[cursor++];
            if (escaped == '"' || escaped == '\\' || escaped == '/') {
                value.push_back(escaped);
            } else if (escaped == 'n') {
                value.push_back('\n');
            } else if (escaped == 'r') {
                value.push_back('\r');
            } else if (escaped == 't') {
                value.push_back('\t');
            } else {
                throw std::runtime_error("version-fetch output has an unsupported escape");
            }
        } else {
            value.push_back(ch);
        }
    }
    throw std::runtime_error("version-fetch output string is unterminated");
}

std::uint64_t ExtractFetchJsonSize(std::string_view json) {
    const std::size_t key_position = json.find("\"size\"");
    if (key_position == std::string_view::npos) {
        throw std::runtime_error("version-fetch output is missing its size");
    }
    std::size_t cursor = json.find(':', key_position);
    if (cursor == std::string_view::npos) {
        throw std::runtime_error("version-fetch output size has no value");
    }
    ++cursor;
    while (cursor < json.size() &&
           (json[cursor] == ' ' || json[cursor] == '\t' ||
            json[cursor] == '\r' || json[cursor] == '\n')) {
        ++cursor;
    }
    if (cursor >= json.size() || json[cursor] < '0' || json[cursor] > '9') {
        throw std::runtime_error("version-fetch output size is not a number");
    }
    std::uint64_t value = 0;
    while (cursor < json.size() && json[cursor] >= '0' && json[cursor] <= '9') {
        value = value * 10 + static_cast<std::uint64_t>(json[cursor] - '0');
        ++cursor;
    }
    return value;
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

VersionCatalog VersionedBridge::FetchCatalog(std::string* raw_payload) const {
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

    if (raw_payload != nullptr) {
        *raw_payload = process.stdout_utf8;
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

std::vector<std::uint8_t> VersionedBridge::FetchVerifiedRecord(
    const std::string& record_id,
    const std::filesystem::path& temp_directory) const {
    if (record_id.size() != 64 ||
        !std::all_of(record_id.begin(), record_id.end(), [](const char ch) {
            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                   (ch >= 'A' && ch <= 'F');
        })) {
        throw std::runtime_error("version-fetch record id is not a 64-hex digest");
    }
    std::error_code create_error;
    std::filesystem::create_directories(temp_directory, create_error);
    if (create_error) {
        throw std::runtime_error("Could not create version fetch temp directory");
    }

    static std::atomic<std::uint64_t> record_temp_sequence{0};
    const auto sequence_value = ++record_temp_sequence;
    const std::filesystem::path temp_file =
        temp_directory / (L"anyshare-record-fetch-" +
                          std::to_wstring(GetCurrentProcessId()) + L"-" +
                          std::to_wstring(sequence_value) + L"-" +
                          std::wstring(record_id.begin(), record_id.end()) + L".bin");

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
        arguments.push_back(std::wstring(record_id.begin(), record_id.end()));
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

        const std::string fetched_record_id =
            ExtractFetchJsonString(process.stdout_utf8, "record_id");
        if (fetched_record_id != record_id) {
            throw std::runtime_error("version-fetch returned a different record id");
        }
        const std::string expected_sha256 =
            ExtractFetchJsonString(process.stdout_utf8, "sha256");
        const std::uint64_t expected_size =
            ExtractFetchJsonSize(process.stdout_utf8);
        if (bytes.size() != expected_size) {
            throw std::runtime_error("version-fetch record size mismatch");
        }
        if (ComputeSha256Hex(bytes) != expected_sha256) {
            throw std::runtime_error("version-fetch record integrity mismatch");
        }
        return bytes;
    } catch (...) {
        cleanup();
        throw;
    }
}

VersionCatalogEntry VersionedBridge::PublishFile(
    const std::wstring& relative_path,
    const std::filesystem::path& input_path,
    const std::optional<std::string>& parent_record_id) const {
    const std::string relative_path_utf8 = WideToUtf8Local(relative_path);
    std::vector<std::wstring> arguments = {L"-m", L"anyshare_bidir_sync"};
    if (!config_.config_path.empty()) {
        arguments.push_back(L"--config");
        arguments.push_back(config_.config_path.wstring());
    }
    arguments.push_back(L"version-publish");
    arguments.push_back(L"--relative-path");
    arguments.push_back(Utf8ToWideLocal(relative_path_utf8));
    arguments.push_back(L"--input");
    arguments.push_back(input_path.wstring());
    if (parent_record_id.has_value()) {
        arguments.push_back(L"--parent-record-id");
        arguments.push_back(
            Utf8ToWideLocal(*parent_record_id));
    }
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
        throw std::runtime_error("version-publish timed out");
    }
    if (process.exit_code != 0) {
        std::string message = "version-publish failed with exit code " +
                              std::to_string(process.exit_code);
        if (!process.stderr_utf8.empty()) {
            message += ": " + process.stderr_utf8;
        }
        throw std::runtime_error(message);
    }

    VersionCatalogEntry entry = ParsePublishedVersionRecord(process.stdout_utf8);
    if (entry.relative_path != relative_path) {
        throw std::runtime_error("version-publish returned a different relative path");
    }
    return entry;
}

}  // namespace anyshare::native_windows
