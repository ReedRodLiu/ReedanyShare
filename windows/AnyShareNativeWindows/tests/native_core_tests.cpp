#include "synthetic_catalog.h"
#include "pin_operation_policy.h"
#include "versioned_bridge.h"
#include "versioned_catalog.h"
#include "versioned_resilience.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

void Expect(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

const anyshare::native_windows::FixtureNode* Find(
    const std::vector<anyshare::native_windows::FixtureNode>& nodes,
    const std::wstring& relative_path) {
    for (const auto& node : nodes) {
        if (node.relative_path == relative_path) {
            return &node;
        }
    }
    return nullptr;
}

void TestCatalogPathsAndOrdering() {
    using namespace anyshare::native_windows;
    const auto nodes = SyntheticFixtureCatalog();

    Expect(nodes.size() == 4, "catalog has four nodes");
    const std::vector<std::wstring> expected_order = {
        L"Documents",
        L"Documents/welcome.txt",
        L"Documents/Nested",
        L"Documents/Nested/sample.json",
    };
    for (std::size_t index = 0; index < expected_order.size(); ++index) {
        Expect(nodes[index].relative_path == expected_order[index], "catalog ordering is deterministic");
    }

    const auto* document = Find(nodes, L"Documents");
    const auto* nested = Find(nodes, L"Documents/Nested");
    const auto* welcome = Find(nodes, L"Documents/welcome.txt");
    const auto* sample = Find(nodes, L"Documents/Nested/sample.json");
    Expect(document && nested && welcome && sample, "catalog contains expected paths");
    Expect(document->kind == FixtureKind::Directory, "Documents is a directory");
    Expect(nested->kind == FixtureKind::Directory, "Nested is a directory");
    Expect(welcome->kind == FixtureKind::File, "welcome is a file");
    Expect(sample->kind == FixtureKind::File, "sample is a file");
    Expect(document->decode_identity() == L"anyShare|synthetic|Documents", "directory identity is stable");
    Expect(welcome->decode_identity() == L"anyShare|synthetic|Documents/welcome.txt", "file identity is stable");
}

void TestSyntheticBytesAndRanges() {
    using namespace anyshare::native_windows;
    const auto nodes = SyntheticFixtureCatalog();
    const auto* welcome = Find(nodes, L"Documents/welcome.txt");
    const auto* sample = Find(nodes, L"Documents/Nested/sample.json");
    Expect(welcome != nullptr && sample != nullptr, "fixture lookup");

    const auto welcome_text = ReadFixtureRange(*welcome, 0, welcome->bytes.size());
    Expect(std::string(welcome_text.begin(), welcome_text.end()) ==
               "Synthetic file from the native Windows Cloud Files prototype.\n",
           "welcome bytes are exact");
    const auto sample_text = ReadFixtureRange(*sample, 0, sample->bytes.size());
    Expect(std::string(sample_text.begin(), sample_text.end()) ==
               "{\"fixture\":\"nested-sample\",\"version\":1}\n",
           "nested sample bytes are exact");

    const auto middle = ReadFixtureRange(*welcome, 10, 6);
    Expect(std::string(middle.begin(), middle.end()) == "file f", "range read returns requested bytes");
    const auto clamped = ReadFixtureRange(*welcome, welcome->bytes.size() - 3, 99);
    Expect(std::string(clamped.begin(), clamped.end()) == "e.\n", "range read clamps to EOF");
    const auto beyond_eof = ReadFixtureRange(*welcome, welcome->bytes.size() + 1, 10);
    Expect(beyond_eof.empty(), "range beyond EOF is empty");
}

void TestLookupByWindowsIdentity() {
    using namespace anyshare::native_windows;
    const auto found = FindFixtureByIdentity(L"anyShare|synthetic|Documents/Nested/sample.json");
    Expect(found != nullptr, "identity lookup finds file");
    Expect(found->relative_path == L"Documents/Nested/sample.json", "identity lookup returns expected file");
    Expect(FindFixtureByIdentity(L"anyShare|synthetic|missing") == nullptr, "unknown identity fails closed");
}

void TestPinOperationOwnershipPolicy() {
    using namespace anyshare::native_windows;

    Expect(
        PinOpenModeFor(true) == PinOpenMode::ExclusiveOplock,
        "dehydration requires the exclusive oplock-protected handle");
    Expect(
        PinOpenModeFor(false) == PinOpenMode::SharedOplock,
        "hydration uses the transparent shared oplock-protected handle");

    Expect(
        DecidePinWaitOutcome(PinWaitEvent::Completion, true, false) ==
            PinWaitOutcome::Continue,
        "a settled background operation permits the monitor to continue");
    Expect(
        DecidePinWaitOutcome(PinWaitEvent::Completion, false, false) ==
            PinWaitOutcome::StopWithPendingResources,
        "pending completion resources are retained");
    Expect(
        DecidePinWaitOutcome(PinWaitEvent::StopRequested, true, true) ==
            PinWaitOutcome::StopCleanly,
        "a cancelled and settled operation releases its resources");
    Expect(
        DecidePinWaitOutcome(PinWaitEvent::StopRequested, false, true) ==
            PinWaitOutcome::StopWithPendingResources,
        "pending cancellation resources are retained");
    Expect(
        DecidePinWaitOutcome(PinWaitEvent::SystemError, true, false) ==
            PinWaitOutcome::StopAfterError,
        "WAIT_FAILED stops the monitor after the operation settles");
    Expect(
        DecidePinWaitOutcome(PinWaitEvent::SystemError, false, false) ==
            PinWaitOutcome::StopWithPendingResources,
        "WAIT_FAILED retains resources if cancellation cannot settle");
}

template <typename Fn>
bool Throws(Fn&& function) {
    try {
        function();
        return false;
    } catch (...) {
        return true;
    }
}

void TestVersionCatalogParsesNonAsciiAndDerivesDirectories() {
    using namespace anyshare::native_windows;
    const char* record_id =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const char* sha =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    std::ostringstream json;
    json << R"({"schema":"anyshare-version-catalog-v1","entries":[{"record_id":")"
         << record_id
         << R"(","relative_path":"项目/报告.docx","parent_record_id":null,"sha256":")"
         << sha << R"(","size":5,"record_name":")" << record_id
         << R"(.json","content_name":")" << record_id << R"(.data"}],"conflicts":[]})";
    const auto catalog = VersionCatalog::Parse(json.str());

    Expect(catalog.entries().size() == 1, "version catalog has one entry");
    Expect(catalog.conflicts().empty(), "version catalog has no conflicts");
    Expect(catalog.nodes().size() == 2, "version catalog derives one directory and one file");

    const auto* directory = catalog.FindByIdentity(L"anyShare|versioned|dir|项目");
    Expect(directory != nullptr, "derived directory identity is discoverable");
    Expect(directory != nullptr && directory->kind == VersionCatalogNodeKind::Directory,
           "derived node is a directory");

    const std::wstring file_identity =
        L"anyShare|versioned|file|" +
        std::wstring(record_id, record_id + 64) + L"|项目/报告.docx";
    const auto* file = catalog.FindByIdentity(file_identity);
    Expect(file != nullptr, "file identity is discoverable");
    Expect(file != nullptr && file->kind == VersionCatalogNodeKind::File,
           "file node kind is correct");
    Expect(file != nullptr && file->entry.has_value(), "file node carries its entry");
    Expect(file != nullptr && file->entry->relative_path == L"项目/报告.docx",
           "non-ASCII relative path is preserved");

    const auto root_children = catalog.ChildrenOf(L"");
    Expect(root_children.size() == 1 && root_children[0].relative_path == L"项目",
           "root enumeration returns the derived directory");
    const auto directory_children = catalog.ChildrenOf(L"项目");
    Expect(directory_children.size() == 1 &&
               directory_children[0].relative_path == L"项目/报告.docx",
           "directory enumeration returns its child");

    const auto decoded = VersionCatalog::DecodeIdentity(
        file->identity.data(), file->identity.size());
    Expect(decoded.has_value() && decoded.value() == file_identity,
           "placeholder identity round-trips through decode");
}

void TestVersionCatalogDerivesNestedDirectoryTree() {
    using namespace anyshare::native_windows;
    const char* record_id =
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const char* sha =
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const std::string json =
        std::string(R"({"schema":"anyshare-version-catalog-v1","entries":[
          {"record_id":")") + record_id +
        R"(","relative_path":"a/b/c.txt","parent_record_id":null,"sha256":")" + sha +
        R"(","size":1,"record_name":")" + record_id + R"(.json","content_name":")" +
        record_id + R"(.data"},
          {"record_id":")" + std::string(64, 'e') +
        R"(","relative_path":"a/d.txt","parent_record_id":null,"sha256":")" +
        std::string(64, 'f') +
        R"(","size":2,"record_name":")" + std::string(64, 'e') + R"(.json","content_name":")" +
        std::string(64, 'e') + R"(.data"}
        ],"conflicts":[]})";
    const auto catalog = VersionCatalog::Parse(json);
    Expect(catalog.nodes().size() == 4, "nested catalog has two directories and two files");

    const auto* first_directory = catalog.FindByIdentity(L"anyShare|versioned|dir|a");
    const auto* second_directory = catalog.FindByIdentity(L"anyShare|versioned|dir|a/b");
    Expect(first_directory != nullptr && second_directory != nullptr,
           "every parent directory is derived");
    Expect(catalog.ChildrenOf(L"").size() == 1, "root has one derived directory");
    Expect(catalog.ChildrenOf(L"a").size() == 2, "intermediate directory has two children");
}

void TestVersionCatalogConflictDoesNotHideHealthyEntry() {
    using namespace anyshare::native_windows;
    const std::string healthy_id(64, '1');
    const std::string left_id(64, '2');
    const std::string right_id(64, '3');
    const std::string sha(64, '4');
    const std::string json =
        std::string(R"({"schema":"anyshare-version-catalog-v1","entries":[
          {"record_id":")") + healthy_id +
        R"(","relative_path":"ok.txt","parent_record_id":null,"sha256":")" + sha +
        R"(","size":2,"record_name":")" + healthy_id + R"(.json","content_name":")" +
        healthy_id + R"(.data"}
        ],"conflicts":[
          {"relative_path":"shared.txt","head_record_ids":[")" + left_id + R"(",")" +
        right_id + R"("]}
        ]})";
    const auto catalog = VersionCatalog::Parse(json);
    Expect(catalog.entries().size() == 1, "healthy entry remains present");
    Expect(catalog.entries()[0].relative_path == L"ok.txt", "healthy entry is readable");
    Expect(catalog.conflicts().size() == 1, "fork is retained as a conflict");
    Expect(catalog.conflicts()[0].relative_path == L"shared.txt",
           "conflict path is retained");
    Expect(catalog.conflicts()[0].head_record_ids.size() == 2,
           "conflict records both heads");
    Expect(catalog.FindByIdentity(L"anyShare|versioned|file|" +
                                     std::wstring(healthy_id.begin(), healthy_id.end()) +
                                     L"|ok.txt") != nullptr,
           "healthy placeholder remains available");
}

void TestVersionCatalogIdentityEncoding() {
    using namespace anyshare::native_windows;
    const std::wstring identity = L"anyShare|versioned|dir|项目";
    const auto encoded = VersionCatalog::EncodeIdentity(identity);
    const auto decoded = VersionCatalog::DecodeIdentity(encoded.data(), encoded.size());
    Expect(decoded.has_value() && decoded.value() == identity,
           "versioned identity bytes round-trip");
}

void TestVersionCatalogVerifiedRangeRead() {
    using namespace anyshare::native_windows;
    VersionCatalogEntry entry{
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        L"report.bin",
        std::nullopt,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        5,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.data",
    };
    const std::vector<std::uint8_t> bytes{'h', 'e', 'l', 'l', 'o'};
    const auto range = VersionCatalog::VerifyAndReadRange(entry, bytes, 1, 2);
    Expect(std::string(range.begin(), range.end()) == "el",
           "verified range returns requested bytes");

    const std::vector<std::uint8_t> corrupted{'h', 'a', 'l', 'l', 'o'};
    Expect(Throws([&] {
               (void)VersionCatalog::VerifyAndReadRange(entry, corrupted, 0, 5);
           }),
           "SHA-256 mismatch is rejected");
    const std::vector<std::uint8_t> short_bytes{'h', 'e', 'l', 'l'};
    Expect(Throws([&] {
               (void)VersionCatalog::VerifyAndReadRange(entry, short_bytes, 0, 4);
           }),
           "length mismatch is rejected");
}

void TestVersionCatalogRejectsInvalidInput() {
    using namespace anyshare::native_windows;
    const std::string valid_id(64, 'a');
    const std::string valid_sha(64, 'b');

    Expect(Throws([&] {
               (void)VersionCatalog::Parse(
                   R"({"schema":"wrong","entries":[],"conflicts":[]})");
           }),
           "wrong schema is rejected");

    Expect(Throws([&] {
               (void)VersionCatalog::Parse(
                   R"({"schema":"anyshare-version-catalog-v1","entries":[{"record_id":"short","relative_path":"a.txt","parent_record_id":null,"sha256":")" +
                   valid_sha + R"(","size":1,"record_name":"short.json","content_name":"short.data"}],"conflicts":[]})");
           }),
           "invalid record_id is rejected");

    Expect(Throws([&] {
               (void)VersionCatalog::Parse(
                   R"({"schema":"anyshare-version-catalog-v1","entries":[{"record_id":")" +
                   valid_id +
                   R"(","relative_path":"../secret.txt","parent_record_id":null,"sha256":")" +
                   valid_sha + R"(","size":1,"record_name":")" + valid_id +
                   R"(.json","content_name":")" + valid_id + R"(.data"}],"conflicts":[]})");
           }),
           "path traversal is rejected");

    Expect(Throws([&] {
               (void)VersionCatalog::Parse(
                   R"({"schema":"anyshare-version-catalog-v1","entries":[{"record_id":")" +
                   valid_id +
                   R"(","relative_path":"/absolute.txt","parent_record_id":null,"sha256":")" +
                   valid_sha + R"(","size":1,"record_name":")" + valid_id +
                   R"(.json","content_name":")" + valid_id + R"(.data"}],"conflicts":[]})");
           }),
           "leading slash is rejected");

    Expect(Throws([&] {
               (void)VersionCatalog::Parse(
                   R"({"schema":"anyshare-version-catalog-v1","entries":[{"record_id":")" +
                   valid_id +
                   R"(","relative_path":"a\\b.txt","parent_record_id":null,"sha256":")" +
                   valid_sha + R"(","size":1,"record_name":")" + valid_id +
                   R"(.json","content_name":")" + valid_id + R"(.data"}],"conflicts":[]})");
           }),
           "backslash is rejected");

    Expect(Throws([&] {
               (void)VersionCatalog::Parse(
                   R"({"schema":"anyshare-version-catalog-v1","entries":[{"record_id":")" +
                   valid_id +
                   R"(","relative_path":".anyshare-sync-conflicts/x.txt","parent_record_id":null,"sha256":")" +
                   valid_sha + R"(","size":1,"record_name":")" + valid_id +
                   R"(.json","content_name":")" + valid_id + R"(.data"}],"conflicts":[]})");
           }),
           "conflict namespace is rejected");
}

void TestVersionedBridgeRejectsBadPythonPath() {
    using namespace anyshare::native_windows;
    VersionedBridgeConfig config;
    config.python_executable = L"definitely-not-python-for-bridge-tests.exe";
    config.timeout = std::chrono::milliseconds(1000);
    VersionedBridge bridge(config);
    bool threw = false;
    try {
        (void)bridge.FetchCatalog();
    } catch (const std::exception&) {
        threw = true;
    }
    Expect(threw, "versioned bridge rejects an unavailable python executable");
}

void TestVersionedFailureStatusMapping() {
    using namespace anyshare::native_windows;
    Expect(NtStatusForVersionedFailure(VersionedBridgeErrorKind::IntegrityMismatch) ==
               STATUS_FILE_CORRUPT_ERROR,
           "integrity mismatch maps to corrupt status");
    Expect(NtStatusForVersionedFailure(VersionedBridgeErrorKind::NetworkOrProcessFailure) ==
               STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE,
           "process failure maps to network status");
    Expect(NtStatusForVersionedFailure(VersionedBridgeErrorKind::Timeout) ==
               STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE,
           "timeout maps to network status");
    Expect(NtStatusForVersionedFailure("SHA-256 mismatch") == STATUS_FILE_CORRUPT_ERROR,
           "sha message maps to corrupt status");
    Expect(NtStatusForVersionedFailure("process failed") == STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE,
           "process message maps to network status");
    Expect(NtStatusForVersionedFailure("timed out") == STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE,
           "timeout message maps to network status");
}

void TestBuildVersionedPlaceholderNodes() {
    using namespace anyshare::native_windows;
    const std::string valid_id = std::string(64, 'a');
    const auto catalog = VersionCatalog::Parse(
        R"({"schema":"anyshare-version-catalog-v1","entries":[{"record_id":")" + valid_id +
        R"(","relative_path":"项目/报告.docx","parent_record_id":null,"sha256":")" + valid_id +
        R"(","size":5,"record_name":")" + valid_id +
        R"(.json","content_name":")" + valid_id +
        R"(.data"}],"conflicts":[{"relative_path":"项目/冲突.docx","head_record_ids":[")" +
        valid_id + R"("]}]})");
    const auto nodes = BuildVersionedPlaceholderNodes(catalog);
    Expect(nodes.size() == 2, "placeholder nodes include directory and file");
    Expect(nodes[0].kind == VersionCatalogNodeKind::Directory,
           "directories are emitted before files");
    Expect(nodes[0].relative_path == L"项目", "derived parent directory is present");
    Expect(nodes[1].kind == VersionCatalogNodeKind::File, "file placeholder is present");
    Expect(nodes[1].relative_path == L"项目/报告.docx", "file path is preserved");
    Expect(nodes[1].size == 5, "file size is carried");
    Expect(catalog.conflicts().size() == 1, "conflict is retained");
}

void TestIsTempSavePath() {
    using namespace anyshare::native_windows;
    Expect(IsTempSavePath(L".DS_Store"), ".DS_Store is a temp path");
    Expect(IsTempSavePath(L"项目/Thumbs.db"), "nested Thumbs.db is a temp path");
    Expect(IsTempSavePath(L"desktop.ini"), "desktop.ini is a temp path");
    Expect(IsTempSavePath(L"项目/._报告.docx"), "AppleDouble file is a temp path");
    Expect(IsTempSavePath(L"项目/~$报告.docx"), "Office lock file is a temp path");
    Expect(IsTempSavePath(L"项目/.as-atomic"), ".as- staging file is a temp path");
    Expect(IsTempSavePath(L"项目/报告.sb-123"), ".sb- staging file is a temp path");
    Expect(IsTempSavePath(L"项目/报告.docx~"), "tilde backup is a temp path");
    Expect(IsTempSavePath(L"项目/REPORT.TMP"), "suffix matching is case-insensitive");
    Expect(IsTempSavePath(L"~WRL0001.TMP"), "Word recovery temp is a temp path");
    Expect(!IsTempSavePath(L"项目/报告.docx"), "normal document is not a temp path");
    Expect(!IsTempSavePath(L"项目/报告.tmp.docx"), "temp marker inside name is allowed");
    Expect(!IsTempSavePath(L"项目/notes.bak.docx"), "backup marker inside name is allowed");
}

void TestParsePublishedVersionRecord() {
    using namespace anyshare::native_windows;
    const std::string record_id = std::string(64, 'a');
    const std::string parent_id = std::string(64, 'b');
    const std::string sha256 = std::string(64, 'c');

    const std::string valid_json =
        R"({"record_id":")" + record_id +
        R"(","relative_path":"项目/报告.docx","parent_record_id":")" + parent_id +
        R"(","sha256":")" + sha256 +
        R"(","size":42,"record_name":")" + record_id +
        R"(.json","content_name":")" + record_id + R"(.data"})";
    const auto parsed = ParsePublishedVersionRecord(valid_json);
    Expect(parsed.record_id == record_id, "published record_id is parsed");
    Expect(parsed.relative_path == L"项目/报告.docx", "published relative path is parsed");
    Expect(parsed.parent_record_id.has_value() && *parsed.parent_record_id == parent_id,
           "published parent_record_id is parsed");
    Expect(parsed.sha256 == sha256, "published sha256 is parsed");
    Expect(parsed.size == 42, "published size is parsed");
    Expect(parsed.record_name == record_id + ".json", "published record_name is parsed");
    Expect(parsed.content_name == record_id + ".data", "published content_name is parsed");

    auto replace_once = [](std::string text, const std::string& from, const std::string& to) {
        const auto position = text.find(from);
        return position == std::string::npos
                   ? text
                   : text.replace(position, from.size(), to);
    };
    const std::string uppercase_record =
        replace_once(valid_json, record_id, std::string(64, 'A'));
    Expect(Throws([&]() { (void)ParsePublishedVersionRecord(uppercase_record); }),
           "published record_id rejects non-lowercase hex");
    const std::string short_sha = replace_once(valid_json, sha256, std::string(63, 'c'));
    Expect(Throws([&]() { (void)ParsePublishedVersionRecord(short_sha); }),
           "published sha256 rejects short hex");
    const std::string bad_record_name =
        replace_once(valid_json, record_id + ".json", record_id + ".txt");
    Expect(Throws([&]() { (void)ParsePublishedVersionRecord(bad_record_name); }),
           "published record_name must match record_id");
    const std::string bad_content_name =
        replace_once(valid_json, record_id + ".data", record_id + ".bin");
    Expect(Throws([&]() { (void)ParsePublishedVersionRecord(bad_content_name); }),
           "published content_name must match record_id");
    const std::string bad_parent =
        replace_once(valid_json, parent_id, std::string(64, 'z'));
    Expect(Throws([&]() { (void)ParsePublishedVersionRecord(bad_parent); }),
           "published parent_record_id rejects non-hex");
    const std::string negative_size =
        replace_once(valid_json, R"("size":42)", R"("size":-1)");
    Expect(Throws([&]() { (void)ParsePublishedVersionRecord(negative_size); }),
           "published size rejects negative values");
}

std::string VersionedCatalogJsonWithEntry(
    const std::wstring& relative_path,
    const std::string& record_id) {
    using namespace anyshare::native_windows;
    std::string path_utf8;
    for (const wchar_t ch : relative_path) {
        path_utf8.push_back(static_cast<char>(ch));
    }
    const std::string sha(64, 'a');
    return "{\"schema\":\"anyshare-version-catalog-v1\",\"entries\":[{"
           "\"record_id\":\"" + record_id + "\","
           "\"relative_path\":\"" + path_utf8 + "\","
           "\"parent_record_id\":null,"
           "\"sha256\":\"" + sha + "\","
           "\"size\":3,"
           "\"record_name\":\"" + record_id + ".json\","
           "\"content_name\":\"" + record_id + ".data\"}],"
           "\"conflicts\":[]}";
}

void TestVersionedOfflineCacheAndUnsyncedState() {
    using namespace anyshare::native_windows;
    const auto root = std::filesystem::temp_directory_path() /
        (L"anyshare-native-resilience-tests-" + std::to_wstring(GetCurrentProcessId()));
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::filesystem::create_directories(root, ec);
    const auto cache_path = root / L"catalog-cache.json";
    const auto unsynced_path = root / L"unsynced.json";

    const auto missing = LoadCatalogCache(cache_path);
    Expect(!missing.found && !missing.valid, "missing offline cache is reported without throwing");

    const std::string valid_payload = VersionedCatalogJsonWithEntry(L"Notes/a.txt", std::string(64, '1'));
    std::string error;
    Expect(SaveCatalogCacheAtomic(cache_path, valid_payload, &error),
           "valid catalog cache is written atomically");
    const auto loaded = LoadCatalogCache(cache_path);
    Expect(loaded.found && loaded.valid, "saved catalog cache loads offline");
    Expect(VersionCatalog::Parse(loaded.payload).entries().size() == 1,
           "offline cached catalog parses full entries");

    Expect(!SaveCatalogCacheAtomic(cache_path, "{bad-json", &error),
           "invalid catalog cache is rejected before replacing valid cache");
    Expect(LoadCatalogCache(cache_path).valid, "invalid save preserves previous valid cache");

    std::filesystem::create_directories(root, ec);
    const auto corrupt_path = root / L"corrupt-cache.json";
    {
        std::ofstream output(corrupt_path, std::ios::binary);
        output << "{corrupt";
    }
    const auto corrupt = LoadCatalogCache(corrupt_path);
    Expect(corrupt.found && !corrupt.valid && !corrupt.error.empty(),
           "corrupt offline cache is detected as invalid");

    const std::set<std::wstring> paths = {L"Notes/a.txt", L"空白 文档.txt"};
    Expect(SaveUnsyncedPathsAtomic(unsynced_path, paths, &error),
           "unsynced paths are persisted atomically");
    Expect(LoadUnsyncedPaths(unsynced_path) == paths,
           "persisted unsynced paths survive restart round-trip");
    Expect(LoadUnsyncedPaths(root / L"missing.json").empty(),
           "missing unsynced state loads safely");

    std::filesystem::remove_all(root, ec);
}

void TestVersionedCatalogMergePreservesLocal() {
    using namespace anyshare::native_windows;
    const std::string current_id(64, '2');
    const std::string obsolete_id(64, '3');
    VersionCatalog current = VersionCatalog::Parse(
        VersionedCatalogJsonWithEntry(L"Notes/local-edit.txt", current_id));
    VersionCatalog remote = VersionCatalog::Parse(
        VersionedCatalogJsonWithEntry(L"Notes/remote.txt", obsolete_id));
    MergeRemoteCatalogPreservingLocal(remote, current, {L"Notes/local-edit.txt"});
    Expect(remote.entries().size() == 2, "merge keeps protected local entry plus remote entry");
    bool preserved = false;
    for (const auto& entry : remote.entries()) {
        if (entry.relative_path == L"Notes/local-edit.txt" && entry.record_id == current_id) {
            preserved = true;
        }
    }
    Expect(preserved, "merge preserves protected local record identity");
}

void TestVersionedConflictCopyAndRetryPolicy() {
    using namespace anyshare::native_windows;
    const std::string record_id(64, '4');
    Expect(ConflictCopyRelativePath(L"Docs/report.txt", record_id) ==
               L".anyshare-sync-conflicts/444444444444/Docs/report.txt",
           "conflict copy uses dedicated conflict directory and record prefix");
    Expect(ConflictNoticeRelativePath(L"Docs/report.txt") ==
               L".anyshare-sync-conflicts/Docs/report.txt.conflict.txt",
           "conflict notice path sits beside conflict copy");
    Expect(IsRetryableVersionedFetchFailure("version-fetch failed: connection refused", 0),
           "transport failure is retried once");
    Expect(!IsRetryableVersionedFetchFailure("version-fetch failed: connection refused", 1),
           "transport retry is bounded");
    Expect(!IsRetryableVersionedFetchFailure("sha256 mismatch", 0),
           "integrity failure is not retried");
}

void TestVersionedPlaceholderIdentityIsolationPolicy() {
    using namespace anyshare::native_windows;
    Expect(ClassifyExistingVersionedPlaceholder(false, false) ==
               ExistingPlaceholderAction::Create,
           "missing placeholder is created");
    Expect(ClassifyExistingVersionedPlaceholder(true, true) ==
               ExistingPlaceholderAction::KeepExisting,
           "matching placeholder is kept");
    Expect(ClassifyExistingVersionedPlaceholder(true, false) ==
               ExistingPlaceholderAction::IsolateIdentityMismatch,
           "single mismatched placeholder is isolated instead of aborting provider startup");
}

void TestVersionedDehydrationAcknowledgementPolicy() {
    using namespace anyshare::native_windows;
    Expect(DecideDehydrationAcknowledgement(true, false) ==
               DehydrationAcknowledgement::Allow,
           "ordinary placeholder dehydration is acknowledged with identity preserved");
    Expect(DecideDehydrationAcknowledgement(true, true) ==
               DehydrationAcknowledgement::DisallowProtectedPath,
           "unsynced or conflicted placeholder dehydration is disallowed");
    Expect(DecideDehydrationAcknowledgement(false, false) ==
               DehydrationAcknowledgement::DisallowMissingIdentity,
           "dehydration without an identity is disallowed instead of dropping CFAPI identity");
}

void TestVersionedCatalogRefreshPolicy() {
    using namespace anyshare::native_windows;
    Expect(kVersionedCatalogRefreshInterval == std::chrono::milliseconds(30000),
           "versioned catalog refresh interval is 30 seconds");
    const auto start = std::chrono::steady_clock::time_point(std::chrono::seconds(100));
    Expect(!IsCatalogRefreshDue(start + std::chrono::milliseconds(29999), start),
           "refresh is not due before 30 seconds");
    Expect(IsCatalogRefreshDue(start + std::chrono::milliseconds(30000), start),
           "refresh is due at 30 seconds");
    Expect(IsCatalogRefreshDue(start - std::chrono::seconds(1), start),
           "clock rollback forces a refresh");
}

void TestVersionedConflictPresentationStateAndNotice() {
    using namespace anyshare::native_windows;
    const std::string first_id(64, 'a');
    const std::string second_id(64, 'b');
    const std::wstring relative = L"Shared/季度报告.txt";

    Expect(IsReservedConflictPath(L".anyshare-sync-conflicts"), "conflict root is reserved");
    Expect(IsReservedConflictPath(L".ANYSHARE-SYNC-CONFLICTS/Docs/a.txt"),
           "conflict path check is case-insensitive");
    Expect(IsReservedConflictPath(L".anyshare-sync-conflicts\\Docs\\a.txt"),
           "conflict path check normalizes separators");
    Expect(!IsReservedConflictPath(L"Shared/季度报告.txt"), "ordinary file is not reserved");
    Expect(!IsReservedConflictPath(L"Docs/.anyshare-sync-conflicts.txt"),
           "reserved name inside a filename is not the conflict folder");

    const std::string notice = BuildVersionedConflictNoticeText(
        relative, {first_id, second_id, first_id, "short", std::string(64, 'z')});
    const std::string notice_utf8 = notice;
    Expect(notice_utf8.find("Shared/季度报告.txt") != std::string::npos,
           "conflict notice includes the conflicted path");
    Expect(notice_utf8.find(
               "Shared/\xE5\xAD\xA3\xE5\xBA\xA6\xE6\x8A\xA5\xE5\x91\x8A.txt") !=
               std::string::npos,
           "conflict notice preserves UTF-8");
    Expect(notice_utf8.find(
               "\xE5\x86\xB2\xE7\xAA\x81") != std::string::npos,
           "conflict notice includes localized conflict guidance");
    Expect(notice_utf8.find(
               ".anyshare-sync-conflicts/aaaaaaaaaaaa/Shared/") != std::string::npos,
           "conflict notice lists first head copy");
    Expect(notice_utf8.find(
               ".anyshare-sync-conflicts/bbbbbbbbbbbb/Shared/") != std::string::npos,
           "conflict notice lists second head copy");
    Expect(notice_utf8.find("zzzzzzzzzzzz") == std::string::npos,
           "conflict notice ignores non-hex record ids");
    Expect(notice_utf8.find("short") == std::string::npos,
           "conflict notice ignores malformed record ids");

    VersionedConflictState state;
    VersionedConflictRecord record;
    record.relative_path = relative;
    record.head_record_ids = {first_id, second_id};
    record.copies.push_back(VersionedConflictCopy{
        first_id,
        ConflictCopyRelativePath(relative, first_id),
        std::string(64, '1')});
    record.copies.push_back(VersionedConflictCopy{
        second_id,
        ConflictCopyRelativePath(relative, second_id),
        std::string(64, '2')});
    record.notice_relative_path = ConflictNoticeRelativePath(relative);
    record.notice_sha256 = std::string(64, '3');
    state.conflicts.push_back(record);

    const std::string payload = SerializeVersionedConflictState(state);
    Expect(payload.find("anyshare-windows-conflicts-v2") != std::string::npos,
           "conflict state serializes with v2 schema");
    const VersionedConflictState parsed = ParseVersionedConflictState(payload);
    Expect(parsed.conflicts.size() == 1, "conflict state round-trips one conflict");
    Expect(parsed.conflicts[0].relative_path == relative,
           "conflict state round-trips unicode path");
    Expect(parsed.conflicts[0].head_record_ids.size() == 2,
           "conflict state round-trips both heads");
    Expect(parsed.conflicts[0].copies.size() == 2,
           "conflict state round-trips copy metadata");
    Expect(parsed.conflicts[0].copies[1].record_id == second_id &&
               parsed.conflicts[0].copies[1].relative_path ==
                   ConflictCopyRelativePath(relative, second_id),
           "conflict state preserves second head copy identity");
    Expect(parsed.conflicts[0].notice_sha256 == std::string(64, '3'),
           "conflict state round-trips notice hash");

    const std::string legacy =
        R"({"schema":"anyshare-windows-conflicts-v1","conflicts":[{"relative_path":"Docs/a.txt","head_record_ids":["a","b"]}]})";
    const VersionedConflictState legacy_state =
        ParseVersionedConflictState(legacy);
    Expect(legacy_state.conflicts.size() == 1 &&
               legacy_state.conflicts[0].copies.empty(),
           "legacy conflict state loads without losing heads");

    Expect(Throws([&]() {
               (void)ParseVersionedConflictState(
                   R"({"schema":"anyshare-windows-conflicts-v2","conflicts":[{"relative_path":"a.txt","head_record_ids":[")" +
                   first_id + R"("],"copy_record_ids":[")" + first_id +
                   R"("],"copy_relative_paths":[],"copy_sha256":[]}]})");
           }),
           "conflict state rejects mismatched copy arrays");

    const auto root = std::filesystem::temp_directory_path() /
        (L"anyshare-native-conflict-tests-" + std::to_wstring(GetCurrentProcessId()));
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::filesystem::create_directories(root, ec);
    const auto state_path = root / L"windows-versioned-conflicts.json";
    std::string error;
    Expect(SaveVersionedConflictStateAtomic(state_path, state, &error),
           "conflict state saves atomically");
    const VersionedConflictState loaded = LoadVersionedConflictState(state_path);
    Expect(loaded.conflicts.size() == 1 &&
               loaded.conflicts[0].notice_relative_path ==
                   ConflictNoticeRelativePath(relative),
           "conflict state loads from disk");
    std::filesystem::remove_all(root, ec);
}

void TestVersionedUninstallSafetyBlocksLocalAndConflictContent() {
    using namespace anyshare::native_windows;
    const auto root = std::filesystem::temp_directory_path() /
        (L"anyshare-native-uninstall-tests-" + std::to_wstring(GetCurrentProcessId()));
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    const auto sync_root = root / L"sync";
    const auto data_root = root / L"data";
    std::filesystem::create_directories(data_root, ec);

    VersionedBridgeConfig config;
    config.local_version_root = data_root.wstring();
    Expect(InspectVersionedUninstallSafety(config, sync_root).safe(),
           "missing sync root with no state is safe to uninstall");

    std::filesystem::create_directories(sync_root / L"Notes", ec);
    {
        std::ofstream output(sync_root / L"Notes" / L"local.txt", std::ios::binary);
        output << "local unsynced content";
    }
    auto blocked = InspectVersionedUninstallSafety(config, sync_root);
    Expect(!blocked.safe(), "regular local file blocks uninstall");
    bool found_file = false;
    for (const auto& blocker : blocked.blockers) {
        if (blocker.relative_path == L"Notes/local.txt" && blocker.reason == L"local-content") {
            found_file = true;
        }
    }
    Expect(found_file, "local file blocker reports relative path and reason");
    const std::string report = FormatVersionedUninstallSafety(blocked);
    Expect(report.find("BLOCKED") != std::string::npos &&
               report.find("Notes/local.txt") != std::string::npos,
           "uninstall preflight report is explicit and path-scoped");
    std::filesystem::remove(sync_root / L"Notes" / L"local.txt", ec);

    std::string error;
    Expect(SaveUnsyncedPathsAtomic(ResolveVersionedUnsyncedStatePath(config),
                                   {L"Notes/pending.txt"}, &error),
           "test unsynced state saved");
    blocked = InspectVersionedUninstallSafety(config, sync_root);
    bool found_unsynced = false;
    for (const auto& blocker : blocked.blockers) {
        if (blocker.relative_path == L"Notes/pending.txt" &&
            blocker.reason == L"unsynced-local-change") {
            found_unsynced = true;
        }
    }
    Expect(found_unsynced, "persisted unsynced state blocks uninstall");
    std::filesystem::remove(ResolveVersionedUnsyncedStatePath(config), ec);

    const std::string conflict_catalog =
        R"({"schema":"anyshare-version-catalog-v1","entries":[],"conflicts":[{"relative_path":"Shared/report.txt","head_record_ids":[")" +
        std::string(64, 'a') + R"(",")" + std::string(64, 'b') + R"("]}]})";
    Expect(SaveCatalogCacheAtomic(ResolveVersionedCatalogCachePath(config), conflict_catalog, &error),
           "conflict catalog cache saved");
    blocked = InspectVersionedUninstallSafety(config, sync_root);
    bool found_conflict = false;
    for (const auto& blocker : blocked.blockers) {
        if (blocker.relative_path == L".anyshare-sync-conflicts/Shared/report.txt" &&
            blocker.reason == L"unresolved-conflict") {
            found_conflict = true;
        }
    }
    Expect(found_conflict, "catalog conflict blocks uninstall");
    std::filesystem::remove(ResolveVersionedCatalogCachePath(config), ec);

    {
        std::ofstream output(ResolveVersionedConflictStatePath(config), std::ios::binary);
        output << R"({"schema":"anyshare-windows-conflicts-v1","conflicts":[{"relative_path":"Docs/a.txt","head_record_ids":["a","b"]}]})";
    }
    blocked = InspectVersionedUninstallSafety(config, sync_root);
    bool found_state_conflict = false;
    for (const auto& blocker : blocked.blockers) {
        if (blocker.relative_path == L".anyshare-sync-conflicts" &&
            blocker.reason == L"unresolved-conflict-state") {
            found_state_conflict = true;
        }
    }
    Expect(found_state_conflict, "persisted conflict state blocks uninstall");
    std::filesystem::remove(ResolveVersionedConflictStatePath(config), ec);

    Expect(InspectVersionedUninstallSafety(config, sync_root).safe(),
           "clearing local state and conflicts restores safe preflight");
    std::filesystem::remove_all(root, ec);
}

}

int wmain(int argc, wchar_t** argv) {
    if (argc == 3 && std::wstring(argv[1]) == L"--parse-catalog") {
        try {
            std::ifstream input(std::filesystem::path(argv[2]), std::ios::binary);
            if (!input) {
                throw std::runtime_error("could not open catalog file");
            }
            std::ostringstream buffer;
            buffer << input.rdbuf();
            const auto catalog = anyshare::native_windows::VersionCatalog::Parse(buffer.str());
            std::wcout << L"parsed " << catalog.nodes().size() << L" nodes, "
                      << catalog.entries().size() << L" entries, "
                      << catalog.conflicts().size() << L" conflicts\n";
            return 0;
        } catch (const std::exception& error) {
            std::wcerr << L"catalog parse failed: "
                       << std::wstring(error.what(), error.what() + std::strlen(error.what()))
                       << L'\n';
            return 1;
        }
    }

    if (argc >= 2 && std::wstring(argv[1]) == L"--bridge-roundtrip") {
        anyshare::native_windows::VersionedBridgeConfig config;
        std::filesystem::path temp_directory = std::filesystem::temp_directory_path();
        for (int index = 2; index < argc; ++index) {
            const std::wstring argument = argv[index];
            if (argument == L"--python" && index + 1 < argc) {
                config.python_executable = argv[++index];
            } else if (argument == L"--local-version-root" && index + 1 < argc) {
                config.local_version_root = argv[++index];
            } else if (argument == L"--config" && index + 1 < argc) {
                config.config_path = argv[++index];
            } else if (argument == L"--working-dir" && index + 1 < argc) {
                config.working_directory = argv[++index];
            } else if (argument == L"--temp-dir" && index + 1 < argc) {
                temp_directory = argv[++index];
            } else if (argument == L"--timeout-ms" && index + 1 < argc) {
                config.timeout = std::chrono::milliseconds(std::stoull(argv[++index]));
            }
        }

        try {
            anyshare::native_windows::VersionedBridge bridge(config);
            const auto catalog = bridge.FetchCatalog();
            std::size_t fetched = 0;
            for (const auto& node : catalog.nodes()) {
                if (node.kind != anyshare::native_windows::VersionCatalogNodeKind::File || !node.entry) {
                    continue;
                }
                const auto bytes = bridge.FetchVerifiedBytes(*node.entry, temp_directory);
                if (bytes.size() != node.entry->size) {
                    throw std::runtime_error("bridge returned an unexpected byte count");
                }
                ++fetched;
            }
            std::wcout << L"bridge round-trip OK: " << fetched << L" files verified\n";
            return 0;
        } catch (const std::exception& error) {
            std::wcerr << L"bridge round-trip failed: "
                       << std::wstring(error.what(), error.what() + std::strlen(error.what()))
                       << L'\n';
            return 1;
        }
    }

    if (argc >= 2 && std::wstring(argv[1]) == L"--fetch-record") {
        anyshare::native_windows::VersionedBridgeConfig config;
        std::filesystem::path temp_directory = std::filesystem::temp_directory_path();
        std::filesystem::path output;
        std::string record_id;
        for (int index = 2; index < argc; ++index) {
            const std::wstring argument = argv[index];
            if (argument == L"--python" && index + 1 < argc) {
                config.python_executable = argv[++index];
            } else if (argument == L"--local-version-root" && index + 1 < argc) {
                config.local_version_root = argv[++index];
            } else if (argument == L"--config" && index + 1 < argc) {
                config.config_path = argv[++index];
            } else if (argument == L"--working-dir" && index + 1 < argc) {
                config.working_directory = argv[++index];
            } else if (argument == L"--temp-dir" && index + 1 < argc) {
                temp_directory = argv[++index];
            } else if (argument == L"--record-id" && index + 1 < argc) {
                const std::wstring value = argv[++index];
                record_id.clear();
                for (const wchar_t ch : value) {
                    if (ch <= 0x7f) {
                        record_id.push_back(static_cast<char>(ch));
                    }
                }
            } else if (argument == L"--output" && index + 1 < argc) {
                output = argv[++index];
            }
        }
        try {
            if (record_id.empty() || output.empty()) {
                throw std::runtime_error("--record-id and --output are required");
            }
            anyshare::native_windows::VersionedBridge bridge(config);
            const auto bytes = bridge.FetchVerifiedRecord(record_id, temp_directory);
            if (output.has_parent_path()) {
                std::filesystem::create_directories(output.parent_path());
            }
            std::ofstream stream(output, std::ios::binary | std::ios::trunc);
            stream.write(reinterpret_cast<const char*>(bytes.data()),
                         static_cast<std::streamsize>(bytes.size()));
            if (!stream) {
                throw std::runtime_error("could not write fetched record");
            }
            std::wcout << L"fetched verified record: " << bytes.size() << L" bytes\n";
            return 0;
        } catch (const std::exception& error) {
            std::wcerr << L"fetch record failed: "
                       << std::wstring(error.what(), error.what() + std::strlen(error.what()))
                       << L'\n';
            return 1;
        }
    }

    if (argc >= 2 && std::wstring(argv[1]) == L"--write-conflict-notice") {
        std::wstring relative_path;
        std::vector<std::string> record_ids;
        std::filesystem::path output;
        for (int index = 2; index < argc; ++index) {
            const std::wstring argument = argv[index];
            if (argument == L"--relative-path" && index + 1 < argc) {
                relative_path = argv[++index];
            } else if (argument == L"--record-id" && index + 1 < argc) {
                const std::wstring value = argv[++index];
                std::string ascii;
                for (const wchar_t ch : value) {
                    if (ch <= 0x7f) {
                        ascii.push_back(static_cast<char>(ch));
                    }
                }
                record_ids.push_back(std::move(ascii));
            } else if (argument == L"--output" && index + 1 < argc) {
                output = argv[++index];
            }
        }
        try {
            if (relative_path.empty() || record_ids.size() < 2 || output.empty()) {
                throw std::runtime_error("--relative-path, two --record-id values and --output are required");
            }
            const std::string notice =
                anyshare::native_windows::BuildVersionedConflictNoticeText(relative_path, record_ids);
            if (output.has_parent_path()) {
                std::filesystem::create_directories(output.parent_path());
            }
            std::ofstream stream(output, std::ios::binary | std::ios::trunc);
            stream << notice;
            if (!stream) {
                throw std::runtime_error("could not write conflict notice");
            }
            std::wcout << L"wrote conflict notice\n";
            return 0;
        } catch (const std::exception& error) {
            std::wcerr << L"write conflict notice failed: "
                       << std::wstring(error.what(), error.what() + std::strlen(error.what()))
                       << L'\n';
            return 1;
        }
    }

    TestCatalogPathsAndOrdering();
    TestSyntheticBytesAndRanges();
    TestLookupByWindowsIdentity();
    TestPinOperationOwnershipPolicy();
    TestVersionCatalogParsesNonAsciiAndDerivesDirectories();
    TestVersionCatalogDerivesNestedDirectoryTree();
    TestVersionCatalogConflictDoesNotHideHealthyEntry();
    TestVersionCatalogIdentityEncoding();
    TestVersionCatalogVerifiedRangeRead();
    TestVersionCatalogRejectsInvalidInput();
    TestVersionedBridgeRejectsBadPythonPath();
    TestVersionedFailureStatusMapping();
    TestBuildVersionedPlaceholderNodes();
    TestIsTempSavePath();
    TestParsePublishedVersionRecord();
    TestVersionedCatalogRefreshPolicy();
    TestVersionedOfflineCacheAndUnsyncedState();
    TestVersionedCatalogMergePreservesLocal();
    TestVersionedConflictCopyAndRetryPolicy();
    TestVersionedConflictPresentationStateAndNotice();
    TestVersionedPlaceholderIdentityIsolationPolicy();
    TestVersionedDehydrationAcknowledgementPolicy();
    TestVersionedUninstallSafetyBlocksLocalAndConflictContent();
    std::wcout << L"native core tests passed\n";
    return 0;
}
