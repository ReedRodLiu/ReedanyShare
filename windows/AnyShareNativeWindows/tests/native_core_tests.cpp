#include "synthetic_catalog.h"
#include "pin_operation_policy.h"
#include "versioned_bridge.h"
#include "versioned_catalog.h"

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

}  // namespace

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
    std::wcout << L"native core tests passed\n";
    return 0;
}
