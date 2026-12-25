#include "versioned_resilience.h"

#include <Windows.h>
#include <cfapi.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cwctype>
#include <fstream>
#include <sstream>
#include <system_error>

namespace anyshare::native_windows {

namespace {

std::string WideToUtf8(const std::wstring& value) {
    if (value.empty()) {
        return {};
    }
    const int length = WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (length <= 0) {
        throw std::invalid_argument("could not encode versioned path as UTF-8");
    }
    std::string result(static_cast<std::size_t>(length), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(), length, nullptr, nullptr);
    return result;
}

std::wstring Utf8ToWide(const std::string& value) {
    if (value.empty()) {
        return {};
    }
    const int length = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (length <= 0) {
        throw std::invalid_argument("versioned state contains invalid UTF-8");
    }
    std::wstring result(static_cast<std::size_t>(length), L'\0');
    MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(), length);
    return result;
}

std::filesystem::path VersionedDataDirectory(const VersionedBridgeConfig& config) {
    if (!config.local_version_root.empty()) {
        return config.local_version_root;
    }
    wchar_t buffer[MAX_PATH]{};
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", buffer, MAX_PATH);
    if (length > 0 && length < MAX_PATH) {
        return std::filesystem::path(buffer) / L"AnyShareNativeWindowsSynthetic" / L"versioned";
    }
    return std::filesystem::temp_directory_path() / L"AnyShareNativeWindowsVersioned";
}

bool WriteFileAtomic(
    const std::filesystem::path& path,
    std::string_view payload,
    std::string* error) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            if (error != nullptr) {
                *error = "could not create state directory";
            }
            return false;
        }
    }
    static std::atomic<std::uint64_t> sequence{0};
    const auto suffix = ++sequence;
    const std::filesystem::path temp = path.parent_path() /
        (path.filename().wstring() + L"." + std::to_wstring(GetCurrentProcessId()) +
         L"." + std::to_wstring(suffix) + L".tmp");

    {
        std::ofstream output(temp, std::ios::binary | std::ios::trunc);
        if (!output) {
            if (error != nullptr) {
                *error = "could not create temporary state file";
            }
            return false;
        }
        output.write(payload.data(), static_cast<std::streamsize>(payload.size()));
        output.flush();
        if (!output) {
            output.close();
            std::filesystem::remove(temp, ec);
            if (error != nullptr) {
                *error = "could not write state file";
            }
            return false;
        }
    }

    if (!MoveFileExW(
            temp.c_str(),
            path.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD move_error = GetLastError();
        std::filesystem::remove(temp, ec);
        if (error != nullptr) {
            *error = "could not atomically replace state file (win32=" + std::to_string(move_error) + ")";
        }
        return false;
    }
    return true;
}

std::string JsonEscape(const std::string& value) {
    std::string escaped;
    escaped.reserve(value.size() + 8);
    for (const unsigned char character : value) {
        switch (character) {
            case '"':
                escaped += "\\\"";
                break;
            case '\\':
                escaped += "\\\\";
                break;
            case '\b':
                escaped += "\\b";
                break;
            case '\f':
                escaped += "\\f";
                break;
            case '\n':
                escaped += "\\n";
                break;
            case '\r':
                escaped += "\\r";
                break;
            case '\t':
                escaped += "\\t";
                break;
            default:
                if (character < 0x20) {
                    char buffer[8]{};
                    snprintf(buffer, sizeof(buffer), "\\u%04x", static_cast<unsigned int>(character));
                    escaped += buffer;
                } else {
                    escaped.push_back(static_cast<char>(character));
                }
                break;
        }
    }
    return escaped;
}

unsigned int ParseHex4(const std::string& text, std::size_t offset) {
    if (offset + 4 > text.size()) {
        throw std::invalid_argument("truncated unicode escape in versioned state");
    }
    unsigned int value = 0;
    for (std::size_t index = 0; index < 4; ++index) {
        const char ch = text[offset + index];
        value <<= 4;
        if (ch >= '0' && ch <= '9') {
            value |= static_cast<unsigned int>(ch - '0');
        } else if (ch >= 'a' && ch <= 'f') {
            value |= static_cast<unsigned int>(ch - 'a' + 10);
        } else if (ch >= 'A' && ch <= 'F') {
            value |= static_cast<unsigned int>(ch - 'A' + 10);
        } else {
            throw std::invalid_argument("invalid unicode escape in versioned state");
        }
    }
    return value;
}

std::vector<std::wstring> ParsePathArray(std::string_view input) {
    std::size_t index = 0;
    auto skip_space = [&]() {
        while (index < input.size() && std::isspace(static_cast<unsigned char>(input[index]))) {
            ++index;
        }
    };
    auto expect = [&](char expected) {
        skip_space();
        if (index >= input.size() || input[index] != expected) {
            throw std::invalid_argument("invalid versioned state JSON");
        }
        ++index;
    };

    expect('[');
    skip_space();
    std::vector<std::string> items;
    if (index < input.size() && input[index] == ']') {
        ++index;
        return {};
    }
    for (;;) {
        skip_space();
        if (index >= input.size() || input[index] != '"') {
            throw std::invalid_argument("versioned state paths must be strings");
        }
        ++index;
        std::string item;
        bool closed = false;
        while (index < input.size()) {
            const char ch = input[index++];
            if (ch == '"') {
                closed = true;
                break;
            }
            if (ch == '\\') {
                if (index >= input.size()) {
                    throw std::invalid_argument("truncated escape in versioned state");
                }
                const char escaped = input[index++];
                switch (escaped) {
                    case '"': item.push_back('"'); break;
                    case '\\': item.push_back('\\'); break;
                    case '/': item.push_back('/'); break;
                    case 'b': item.push_back('\b'); break;
                    case 'f': item.push_back('\f'); break;
                    case 'n': item.push_back('\n'); break;
                    case 'r': item.push_back('\r'); break;
                    case 't': item.push_back('\t'); break;
                    case 'u': {
                        const unsigned int code = ParseHex4(std::string(input), index);
                        index += 4;
                        const std::string utf8 = WideToUtf8(std::wstring(1, static_cast<wchar_t>(code)));
                        item += utf8;
                        break;
                    }
                    default:
                        throw std::invalid_argument("invalid escape in versioned state");
                }
            } else {
                item.push_back(ch);
            }
        }
        if (!closed) {
            throw std::invalid_argument("unterminated string in versioned state");
        }
        items.push_back(std::move(item));
        skip_space();
        if (index >= input.size()) {
            throw std::invalid_argument("unterminated array in versioned state");
        }
        if (input[index] == ',') {
            ++index;
            continue;
        }
        if (input[index] == ']') {
            ++index;
            break;
        }
        throw std::invalid_argument("invalid separator in versioned state");
    }
    skip_space();
    if (index != input.size()) {
        throw std::invalid_argument("trailing data in versioned state");
    }

    std::vector<std::wstring> result;
    result.reserve(items.size());
    for (const auto& item : items) {
        result.push_back(Utf8ToWide(item));
    }
    return result;
}

std::string ParseJsonStringAt(std::string_view input, std::size_t& index) {
    if (index >= input.size() || input[index] != '"') {
        throw std::invalid_argument("versioned conflict state expected a string");
    }
    ++index;
    std::string item;
    bool closed = false;
    while (index < input.size()) {
        const char ch = input[index++];
        if (ch == '"') {
            closed = true;
            break;
        }
        if (ch == '\\') {
            if (index >= input.size()) {
                throw std::invalid_argument("truncated escape in versioned conflict state");
            }
            const char escaped = input[index++];
            switch (escaped) {
                case '"': item.push_back('"'); break;
                case '\\': item.push_back('\\'); break;
                case '/': item.push_back('/'); break;
                case 'b': item.push_back('\b'); break;
                case 'f': item.push_back('\f'); break;
                case 'n': item.push_back('\n'); break;
                case 'r': item.push_back('\r'); break;
                case 't': item.push_back('\t'); break;
                case 'u': {
                    const unsigned int code = ParseHex4(std::string(input), index);
                    index += 4;
                    item += WideToUtf8(std::wstring(1, static_cast<wchar_t>(code)));
                    break;
                }
                default:
                    throw std::invalid_argument("invalid escape in versioned conflict state");
            }
        } else {
            item.push_back(ch);
        }
    }
    if (!closed) {
        throw std::invalid_argument("unterminated string in versioned conflict state");
    }
    return item;
}

std::size_t FindJsonField(std::string_view object, std::string_view key) {
    const std::string quoted = "\"" + std::string(key) + "\"";
    std::size_t search_from = 0;
    while (true) {
        const std::size_t position = object.find(quoted, search_from);
        if (position == std::string_view::npos) {
            throw std::invalid_argument("versioned conflict state is missing a field");
        }
        std::size_t cursor = position + quoted.size();
        while (cursor < object.size() &&
               std::isspace(static_cast<unsigned char>(object[cursor]))) {
            ++cursor;
        }
        if (cursor < object.size() && object[cursor] == ':') {
            ++cursor;
            while (cursor < object.size() &&
                   std::isspace(static_cast<unsigned char>(object[cursor]))) {
                ++cursor;
            }
            return cursor;
        }
        search_from = position + 1;
    }
}

bool HasJsonField(std::string_view object, std::string_view key) {
    const std::string quoted = "\"" + std::string(key) + "\"";
    std::size_t search_from = 0;
    while (true) {
        const std::size_t position = object.find(quoted, search_from);
        if (position == std::string_view::npos) {
            return false;
        }
        std::size_t cursor = position + quoted.size();
        while (cursor < object.size() &&
               std::isspace(static_cast<unsigned char>(object[cursor]))) {
            ++cursor;
        }
        if (cursor < object.size() && object[cursor] == ':') {
            return true;
        }
        search_from = position + 1;
    }
}

std::string ExtractJsonStringField(std::string_view object, std::string_view key) {
    std::size_t cursor = FindJsonField(object, key);
    return ParseJsonStringAt(object, cursor);
}

std::vector<std::string> ParseJsonStringArrayAt(std::string_view input, std::size_t& index) {
    if (index >= input.size() || input[index] != '[') {
        throw std::invalid_argument("versioned conflict state expected an array");
    }
    ++index;
    std::vector<std::string> result;
    while (true) {
        while (index < input.size() &&
               std::isspace(static_cast<unsigned char>(input[index]))) {
            ++index;
        }
        if (index >= input.size()) {
            throw std::invalid_argument("unterminated array in versioned conflict state");
        }
        if (input[index] == ']') {
            ++index;
            break;
        }
        if (input[index] == ',') {
            ++index;
            continue;
        }
        result.push_back(ParseJsonStringAt(input, index));
    }
    return result;
}

std::vector<std::string> ExtractJsonStringArrayField(
    std::string_view object,
    std::string_view key) {
    std::size_t cursor = FindJsonField(object, key);
    return ParseJsonStringArrayAt(object, cursor);
}

std::vector<std::string_view> ExtractTopLevelObjects(
    std::string_view input,
    std::string_view key) {
    std::size_t cursor = FindJsonField(input, key);
    if (cursor >= input.size() || input[cursor] != '[') {
        throw std::invalid_argument("versioned conflict state expected an array");
    }
    ++cursor;
    std::vector<std::string_view> objects;
    while (cursor < input.size()) {
        while (cursor < input.size() &&
               std::isspace(static_cast<unsigned char>(input[cursor]))) {
            ++cursor;
        }
        if (cursor >= input.size()) {
            break;
        }
        if (input[cursor] == ']') {
            break;
        }
        if (input[cursor] == ',') {
            ++cursor;
            continue;
        }
        if (input[cursor] != '{') {
            throw std::invalid_argument("versioned conflict state expected an object");
        }
        const std::size_t start = cursor;
        int depth = 0;
        bool in_string = false;
        bool escaped = false;
        while (cursor < input.size()) {
            const char ch = input[cursor++];
            if (in_string) {
                if (escaped) {
                    escaped = false;
                } else if (ch == '\\') {
                    escaped = true;
                } else if (ch == '"') {
                    in_string = false;
                }
                continue;
            }
            if (ch == '"') {
                in_string = true;
            } else if (ch == '{') {
                ++depth;
            } else if (ch == '}') {
                --depth;
                if (depth == 0) {
                    break;
                }
            }
        }
        if (depth != 0) {
            throw std::invalid_argument("unterminated object in versioned conflict state");
        }
        objects.push_back(input.substr(start, cursor - start));
    }
    return objects;
}

}  // namespace

bool IsCatalogRefreshDue(
    const std::chrono::steady_clock::time_point now,
    const std::chrono::steady_clock::time_point last_attempt) {
    if (now < last_attempt) {
        return true;
    }
    return now - last_attempt >= kVersionedCatalogRefreshInterval;
}

std::filesystem::path ResolveVersionedCatalogCachePath(
    const VersionedBridgeConfig& config) {
    return VersionedDataDirectory(config) / L"windows-versioned-catalog-cache.json";
}

std::filesystem::path ResolveVersionedUnsyncedStatePath(
    const VersionedBridgeConfig& config) {
    return VersionedDataDirectory(config) / L"windows-versioned-unsynced.json";
}

std::filesystem::path ResolveVersionedConflictStatePath(
    const VersionedBridgeConfig& config) {
    return VersionedDataDirectory(config) / L"windows-versioned-conflicts.json";
}

CatalogCacheLoadResult LoadCatalogCache(const std::filesystem::path& path) {
    CatalogCacheLoadResult result;
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        result.error = "catalog cache does not exist";
        return result;
    }
    result.found = true;
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        result.error = "catalog cache could not be opened";
        return result;
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    result.payload = buffer.str();
    if (result.payload.size() >= 3 &&
        static_cast<unsigned char>(result.payload[0]) == 0xEF &&
        static_cast<unsigned char>(result.payload[1]) == 0xBB &&
        static_cast<unsigned char>(result.payload[2]) == 0xBF) {
        result.payload.erase(0, 3);
    }
    try {
        (void)VersionCatalog::Parse(result.payload);
        result.valid = true;
    } catch (const std::exception& error) {
        result.valid = false;
        result.error = error.what();
    }
    return result;
}

bool SaveCatalogCacheAtomic(
    const std::filesystem::path& path,
    std::string_view payload,
    std::string* error) {
    try {
        (void)VersionCatalog::Parse(payload);
    } catch (const std::exception& parse_error) {
        if (error != nullptr) {
            *error = parse_error.what();
        }
        return false;
    }
    return WriteFileAtomic(path, payload, error);
}

std::string SerializeUnsyncedPaths(const std::set<std::wstring>& paths) {
    std::string output = "{\"schema\":\"anyshare-windows-unsynced-v1\",\"paths\":[";
    bool first = true;
    for (const auto& path : paths) {
        if (!first) {
            output.push_back(',');
        }
        first = false;
        output.push_back('"');
        output += JsonEscape(WideToUtf8(path));
        output.push_back('"');
    }
    output += "]}";
    return output;
}

std::set<std::wstring> ParseUnsyncedPaths(std::string_view json_utf8) {
    const std::size_t key = json_utf8.find("\"paths\"");
    if (key == std::string_view::npos) {
        throw std::invalid_argument("unsynced state has no paths array");
    }
    const std::size_t array_start = json_utf8.find('[', key);
    if (array_start == std::string_view::npos) {
        throw std::invalid_argument("unsynced state has no paths array");
    }
    const std::size_t array_end = json_utf8.rfind(']');
    if (array_end == std::string_view::npos || array_end <= array_start) {
        throw std::invalid_argument("unsynced state array is unterminated");
    }
    const auto values = ParsePathArray(json_utf8.substr(array_start, array_end - array_start + 1));
    return std::set<std::wstring>(values.begin(), values.end());
}

bool SaveUnsyncedPathsAtomic(
    const std::filesystem::path& path,
    const std::set<std::wstring>& paths,
    std::string* error) {
    return WriteFileAtomic(path, SerializeUnsyncedPaths(paths), error);
}

std::set<std::wstring> LoadUnsyncedPaths(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return {};
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    try {
        return ParseUnsyncedPaths(buffer.str());
    } catch (...) {
        return {};
    }
}

void MergeRemoteCatalogPreservingLocal(
    VersionCatalog& remote,
    const VersionCatalog& current,
    const std::set<std::wstring>& protected_paths) {
    for (const auto& entry : current.entries()) {
        if (protected_paths.count(entry.relative_path) != 0) {
            remote.UpsertEntry(entry);
        }
    }
}

std::wstring ConflictCopyRelativePath(
    const std::wstring& relative_path,
    std::string_view record_id) {
    std::wstring prefix = L".anyshare-sync-conflicts/";
    const std::size_t count = std::min<std::size_t>(12, record_id.size());
    prefix.append(record_id.begin(), record_id.begin() + static_cast<std::ptrdiff_t>(count));
    prefix.push_back(L'/');
    return prefix + relative_path;
}

std::wstring ConflictNoticeRelativePath(const std::wstring& relative_path) {
    return L".anyshare-sync-conflicts/" + relative_path + L".conflict.txt";
}

bool IsReservedConflictPath(const std::wstring& relative_path) {
    std::wstring normalized = relative_path;
    for (wchar_t& ch : normalized) {
        if (ch == L'\\') {
            ch = L'/';
        }
    }
    while (!normalized.empty() && normalized.front() == L'/') {
        normalized.erase(normalized.begin());
    }
    constexpr wchar_t kReserved[] = L".anyshare-sync-conflicts";
    const std::size_t reserved_length = sizeof(kReserved) / sizeof(kReserved[0]) - 1;
    if (normalized.size() < reserved_length) {
        return false;
    }
    for (std::size_t index = 0; index < reserved_length; ++index) {
        if (std::towlower(normalized[index]) != kReserved[index]) {
            return false;
        }
    }
    return normalized.size() == reserved_length ||
           normalized[reserved_length] == L'/';
}

std::string BuildVersionedConflictNoticeText(
    const std::wstring& relative_path,
    const std::vector<std::string>& head_record_ids) {
    std::string text =
        "AnyShare sync conflict detected / 检测到 AnyShare 同步冲突\r\n\r\n";
    text += "File / 文件: " + WideToUtf8(relative_path) + "\r\n\r\n";
    text +=
        "Multiple remote versions exist for this file. Local copies of each version are preserved under:\r\n";
    text +=
        "该文件存在多个远端版本，同步冲突已保留在以下位置，每个版本的副本均已保存：\r\n";
    std::set<std::string> listed;
    for (const auto& record_id : head_record_ids) {
        if (record_id.size() != 64) {
            continue;
        }
        bool hex = true;
        for (const char ch : record_id) {
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                  (ch >= 'A' && ch <= 'F'))) {
                hex = false;
                break;
            }
        }
        if (!hex || !listed.insert(record_id).second) {
            continue;
        }
        text += "- ";
        text += WideToUtf8(
            ConflictCopyRelativePath(relative_path, record_id));
        text += "\r\n";
    }
    text +=
        "\r\nCompare the copies, keep the version you need, then delete the .anyshare-sync-conflicts folder after reconciling.\r\n";
    text +=
        "请比较这些副本，保留所需版本，解决冲突后手动删除 .anyshare-sync-conflicts 目录。\r\n";
    return text;
}

std::string SerializeVersionedConflictState(
    const VersionedConflictState& state) {
    std::string output =
        "{\"schema\":\"anyshare-windows-conflicts-v2\",\"conflicts\":[";
    for (std::size_t conflict_index = 0;
         conflict_index < state.conflicts.size();
         ++conflict_index) {
        const auto& conflict = state.conflicts[conflict_index];
        if (conflict_index != 0) {
            output.push_back(',');
        }
        output += "{\"relative_path\":\"";
        output += JsonEscape(WideToUtf8(conflict.relative_path));
        output += "\",\"head_record_ids\":[";
        for (std::size_t index = 0; index < conflict.head_record_ids.size(); ++index) {
            if (index != 0) {
                output.push_back(',');
            }
            output += "\"";
            output += JsonEscape(conflict.head_record_ids[index]);
            output.push_back('"');
        }
        output += "],\"copy_record_ids\":[";
        for (std::size_t index = 0; index < conflict.copies.size(); ++index) {
            if (index != 0) {
                output.push_back(',');
            }
            output += "\"";
            output += JsonEscape(conflict.copies[index].record_id);
            output.push_back('"');
        }
        output += "],\"copy_relative_paths\":[";
        for (std::size_t index = 0; index < conflict.copies.size(); ++index) {
            if (index != 0) {
                output.push_back(',');
            }
            output += "\"";
            output += JsonEscape(WideToUtf8(conflict.copies[index].relative_path));
            output.push_back('"');
        }
        output += "],\"copy_sha256\":[";
        for (std::size_t index = 0; index < conflict.copies.size(); ++index) {
            if (index != 0) {
                output.push_back(',');
            }
            output += "\"";
            output += JsonEscape(conflict.copies[index].sha256);
            output.push_back('"');
        }
        output += "],\"notice_relative_path\":\"";
        output += JsonEscape(WideToUtf8(conflict.notice_relative_path));
        output += "\",\"notice_sha256\":\"";
        output += JsonEscape(conflict.notice_sha256);
        output += "\"}";
    }
    output += "]}";
    return output;
}

VersionedConflictState ParseVersionedConflictState(
    std::string_view json_utf8) {
    VersionedConflictState state;
    const auto objects = ExtractTopLevelObjects(json_utf8, "conflicts");
    for (const auto object : objects) {
        VersionedConflictRecord record;
        record.relative_path =
            Utf8ToWide(ExtractJsonStringField(object, "relative_path"));
        if (record.relative_path.empty()) {
            throw std::invalid_argument("conflict state has an empty relative path");
        }
        record.head_record_ids =
            ExtractJsonStringArrayField(object, "head_record_ids");
        if (HasJsonField(object, "copy_record_ids")) {
            const auto copy_record_ids =
                ExtractJsonStringArrayField(object, "copy_record_ids");
            const auto copy_relative_paths =
                ExtractJsonStringArrayField(object, "copy_relative_paths");
            const auto copy_sha256 =
                ExtractJsonStringArrayField(object, "copy_sha256");
            if (copy_record_ids.size() != copy_relative_paths.size() ||
                copy_record_ids.size() != copy_sha256.size()) {
                throw std::invalid_argument("conflict state copy arrays have different lengths");
            }
            for (std::size_t index = 0; index < copy_record_ids.size(); ++index) {
                VersionedConflictCopy copy;
                copy.record_id = copy_record_ids[index];
                copy.relative_path = Utf8ToWide(copy_relative_paths[index]);
                copy.sha256 = copy_sha256[index];
                record.copies.push_back(std::move(copy));
            }
        }
        if (HasJsonField(object, "notice_relative_path")) {
            record.notice_relative_path =
                Utf8ToWide(ExtractJsonStringField(object, "notice_relative_path"));
        }
        if (HasJsonField(object, "notice_sha256")) {
            record.notice_sha256 =
                ExtractJsonStringField(object, "notice_sha256");
        }
        state.conflicts.push_back(std::move(record));
    }
    return state;
}

bool SaveVersionedConflictStateAtomic(
    const std::filesystem::path& path,
    const VersionedConflictState& state,
    std::string* error) {
    return WriteFileAtomic(path, SerializeVersionedConflictState(state), error);
}

VersionedConflictState LoadVersionedConflictState(
    const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return {};
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    std::string payload = buffer.str();
    if (payload.size() >= 3 &&
        static_cast<unsigned char>(payload[0]) == 0xEF &&
        static_cast<unsigned char>(payload[1]) == 0xBB &&
        static_cast<unsigned char>(payload[2]) == 0xBF) {
        payload.erase(0, 3);
    }
    return ParseVersionedConflictState(payload);
}

DehydrationAcknowledgement DecideDehydrationAcknowledgement(
    const bool identity_present,
    const bool protected_path) {
    if (!identity_present) {
        return DehydrationAcknowledgement::DisallowMissingIdentity;
    }
    return protected_path ? DehydrationAcknowledgement::DisallowProtectedPath
                          : DehydrationAcknowledgement::Allow;
}

ExistingPlaceholderAction ClassifyExistingVersionedPlaceholder(
    const bool path_exists,
    const bool identity_matches) {
    if (!path_exists) {
        return ExistingPlaceholderAction::Create;
    }
    return identity_matches ? ExistingPlaceholderAction::KeepExisting
                            : ExistingPlaceholderAction::IsolateIdentityMismatch;
}

bool IsRetryableVersionedFetchFailure(std::string_view error, const int attempt) {
    if (attempt >= 1) {
        return false;
    }
    std::string lower(error);
    for (char& ch : lower) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    if (lower.find("sha") != std::string::npos ||
        lower.find("hash") != std::string::npos ||
        lower.find("integrity") != std::string::npos ||
        lower.find("corrupt") != std::string::npos) {
        return false;
    }
    return true;
}


namespace {

void AddUninstallBlocker(
    std::vector<VersionedUninstallBlocker>& blockers,
    const std::wstring& relative_path,
    const std::wstring& reason) {
    for (const auto& existing : blockers) {
        if (existing.relative_path == relative_path && existing.reason == reason) {
            return;
        }
    }
    blockers.push_back(VersionedUninstallBlocker{relative_path, reason});
}

std::string ReadSmallTextFileForSafety(const std::filesystem::path& path, bool& readable) {
    readable = false;
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return {};
    }
    readable = true;
    std::ostringstream buffer;
    buffer << input.rdbuf();
    std::string payload = buffer.str();
    if (payload.size() >= 3 &&
        static_cast<unsigned char>(payload[0]) == 0xEF &&
        static_cast<unsigned char>(payload[1]) == 0xBB &&
        static_cast<unsigned char>(payload[2]) == 0xBF) {
        payload.erase(0, 3);
    }
    return payload;
}

void InspectConflictStateFile(
    const std::filesystem::path& path,
    std::vector<VersionedUninstallBlocker>& blockers) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        return;
    }
    bool readable = false;
    const std::string payload = ReadSmallTextFileForSafety(path, readable);
    if (!readable) {
        AddUninstallBlocker(blockers, L".anyshare-sync-conflicts", L"unreadable-conflict-state");
        return;
    }
    if (payload.find("\"relative_path\"") != std::string::npos) {
        AddUninstallBlocker(blockers, L".anyshare-sync-conflicts", L"unresolved-conflict-state");
    }
}

void InspectCatalogConflictEntries(
    const std::filesystem::path& path,
    std::vector<VersionedUninstallBlocker>& blockers) {
    const auto cache = LoadCatalogCache(path);
    if (!cache.found || !cache.valid) {
        return;
    }
    try {
        const auto catalog = VersionCatalog::Parse(cache.payload);
        for (const auto& conflict : catalog.conflicts()) {
            AddUninstallBlocker(
                blockers,
                L".anyshare-sync-conflicts/" + conflict.relative_path,
                L"unresolved-conflict");
        }
    } catch (...) {
        // A corrupt catalog cache does not identify local user content.
    }
}

void InspectSyncRootFiles(
    const std::filesystem::path& sync_root,
    std::vector<VersionedUninstallBlocker>& blockers) {
    std::error_code ec;
    if (!std::filesystem::exists(sync_root, ec) || !std::filesystem::is_directory(sync_root, ec)) {
        return;
    }
    std::filesystem::recursive_directory_iterator iterator(
        sync_root, std::filesystem::directory_options::skip_permission_denied, ec);
    const std::filesystem::recursive_directory_iterator end;
    while (!ec && iterator != end) {
        const std::filesystem::directory_entry& entry = *iterator;
        std::error_code entry_error;
        if (!entry.is_directory(entry_error)) {
            const std::wstring relative =
                entry.path().lexically_relative(sync_root).generic_wstring();
            if (!relative.empty()) {
                WIN32_FIND_DATAW data{};
                const HANDLE handle = FindFirstFileW(entry.path().c_str(), &data);
                if (handle == INVALID_HANDLE_VALUE) {
                    AddUninstallBlocker(blockers, relative, L"inspection-failed");
                } else {
                    FindClose(handle);
                    if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                        iterator.increment(ec);
                        continue;
                    }
                    const CF_PLACEHOLDER_STATE state = CfGetPlaceholderStateFromAttributeTag(
                        data.dwFileAttributes, data.dwReserved0);
                    const bool is_placeholder =
                        (state & CF_PLACEHOLDER_STATE_PLACEHOLDER) != 0;
                    if (!is_placeholder) {
                        AddUninstallBlocker(blockers, relative, L"local-content");
                    } else if ((state & CF_PLACEHOLDER_STATE_IN_SYNC) == 0) {
                        AddUninstallBlocker(blockers, relative, L"pending-reconcile");
                    }
                }
            }
        }
        iterator.increment(ec);
    }
}

}  // namespace

VersionedUninstallSafety InspectVersionedUninstallSafety(
    const VersionedBridgeConfig& config,
    const std::filesystem::path& sync_root) {
    VersionedUninstallSafety safety;

    const auto unsynced_path = ResolveVersionedUnsyncedStatePath(config);
    std::error_code ec;
    if (std::filesystem::exists(unsynced_path, ec)) {
        bool readable = false;
        const std::string payload = ReadSmallTextFileForSafety(unsynced_path, readable);
        if (!readable) {
            AddUninstallBlocker(safety.blockers, L"windows-versioned-unsynced.json",
                                L"unreadable-unsynced-state");
        } else {
            try {
                const auto paths = ParseUnsyncedPaths(payload);
                for (const auto& path : paths) {
                    AddUninstallBlocker(safety.blockers, path, L"unsynced-local-change");
                }
            } catch (...) {
                AddUninstallBlocker(safety.blockers, L"windows-versioned-unsynced.json",
                                    L"unreadable-unsynced-state");
            }
        }
    }

    InspectConflictStateFile(ResolveVersionedConflictStatePath(config), safety.blockers);
    InspectCatalogConflictEntries(ResolveVersionedCatalogCachePath(config), safety.blockers);
    InspectSyncRootFiles(sync_root, safety.blockers);

    std::sort(
        safety.blockers.begin(),
        safety.blockers.end(),
        [](const VersionedUninstallBlocker& left, const VersionedUninstallBlocker& right) {
            if (left.relative_path != right.relative_path) {
                return left.relative_path < right.relative_path;
            }
            return left.reason < right.reason;
        });
    return safety;
}

std::string FormatVersionedUninstallSafety(const VersionedUninstallSafety& safety) {
    if (safety.safe()) {
        return "Versioned uninstall preflight: SAFE\n";
    }
    std::string output = "Versioned uninstall preflight: BLOCKED (" +
                         std::to_string(safety.blockers.size()) + " blocker(s))\n";
    for (const auto& blocker : safety.blockers) {
        output += "- " + WideToUtf8(blocker.relative_path) + ": " +
                  WideToUtf8(blocker.reason) + "\n";
    }
    return output;
}

}  // namespace anyshare::native_windows
