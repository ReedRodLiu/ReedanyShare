import CryptoKit
import FileProvider
import Foundation
import XCTest

@testable import AnyShareFileProviderCore

private final class RecordingEnumerationObserver: NSObject, NSFileProviderEnumerationObserver {
  var items: [any NSFileProviderItem] = []
  var error: (any Error)?
  var finished = false

  func didEnumerate(_ updatedItems: [any NSFileProviderItem]) {
    items.append(contentsOf: updatedItems)
  }

  func finishEnumerating(upTo nextPage: NSFileProviderPage?) {
    finished = true
  }

  func finishEnumeratingWithError(_ error: any Error) {
    self.error = error
    finished = true
  }
}

final class VersionedFileProviderIntegrationTests: XCTestCase {
  private func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  func testExtensionEnumeratesVersionedMetadataWithoutFetchingContents() throws {
    let payload = Data("versioned-report-bytes".utf8)
    let digest = sha256Hex(payload)
    let recordID = sha256Hex(Data("rec-v1".utf8))
    let json = """
      {
        "schema": "anyshare-version-catalog-v1",
        "entries": [
          {
            "record_id": "\(recordID)",
            "relative_path": "项目/报告.docx",
            "parent_record_id": null,
            "sha256": "\(digest)",
            "size": \(payload.count),
            "record_name": "\(recordID).json",
            "content_name": "\(recordID).data"
          }
        ],
        "conflicts": []
      }
      """

    var fetchCount = 0
    let catalog = try VersionedCatalog(snapshotData: Data(json.utf8)) { _ in
      fetchCount += 1
      return payload
    }

    let domain = NSFileProviderDomain(
      identifier: NSFileProviderDomainIdentifier("test.versioned.domain"),
      displayName: "Versioned Test"
    )
    let ext = FileProviderExtension(
      domain: domain,
      catalog: catalog,
      preferences: nil,
      signalChange: { _, completion in completion(nil) },
      requestDownload: { _, completion in completion(nil) }
    )

    let rootEnumerator = try ext.enumerator(
      for: .rootContainer,
      request: NSFileProviderRequest()
    )
    let rootObserver = RecordingEnumerationObserver()
    rootEnumerator.enumerateItems(for: rootObserver, startingAt: NSFileProviderPage(NSFileProviderPage.initialPageSortedByName as Data))
    XCTAssertTrue(rootObserver.finished)
    XCTAssertNil(rootObserver.error)
    XCTAssertEqual(rootObserver.items.map(\.filename), ["项目"])
    XCTAssertEqual(fetchCount, 0)

    let projectIdentifier = rootObserver.items[0].itemIdentifier
    let nestedEnumerator = try ext.enumerator(
      for: projectIdentifier,
      request: NSFileProviderRequest()
    )
    let nestedObserver = RecordingEnumerationObserver()
    nestedEnumerator.enumerateItems(for: nestedObserver, startingAt: NSFileProviderPage(NSFileProviderPage.initialPageSortedByName as Data))
    XCTAssertTrue(nestedObserver.finished)
    XCTAssertNil(nestedObserver.error)
    XCTAssertEqual(nestedObserver.items.map(\.filename), ["报告.docx"])
    XCTAssertEqual(nestedObserver.items[0].documentSize??.intValue, payload.count)
    XCTAssertEqual(fetchCount, 0)

    // Verify fetching through catalog succeeds and only fetches once.
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let writtenURL = try catalog.writeContents(
      for: nestedObserver.items[0].itemIdentifier.rawValue,
      to: tempDir
    )
    XCTAssertEqual(try Data(contentsOf: writtenURL), payload)
    XCTAssertEqual(fetchCount, 1)
  }

  func testBridgeEndToEndWithLocalVersionedRoot() throws {
    // Resolve repository root from this test file location.
    let repoRoot = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent()  // AnyShareFileProviderCoreTests
      .deletingLastPathComponent()  // Tests
      .deletingLastPathComponent()  // AnyShareNativeMac
      .deletingLastPathComponent()  // macOS
      .deletingLastPathComponent()  // repo root
    let environment = ProcessInfo.processInfo.environment
    let configuredPython = environment["ANYSHARE_TEST_PYTHON"].flatMap { $0.isEmpty ? nil : $0 }
    let pythonCandidates = [
      configuredPython,
      repoRoot.appendingPathComponent(".venv/bin/python3").path,
      repoRoot.appendingPathComponent(".venv/bin/python").path,
      "/opt/homebrew/bin/python3",
      "/usr/local/bin/python3",
      "/usr/bin/python3",
    ].compactMap { $0 }
    let pythonPath = try XCTUnwrap(pythonCandidates.first { FileManager.default.isExecutableFile(atPath: $0) })
    let pythonURL = URL(fileURLWithPath: pythonPath)

    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("as-swift-bridge-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    let resolvedCPath = try XCTUnwrap(realpath(tempRoot.path, nil))
    let resolvedRoot = URL(fileURLWithPath: String(cString: resolvedCPath), isDirectory: true)
    free(resolvedCPath)
    let remoteDir = resolvedRoot.appendingPathComponent("remote", isDirectory: true)
    try FileManager.default.createDirectory(at: remoteDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: resolvedRoot) }

    // Publish one non-ASCII versioned file using Python VersionStore.
    let publishScript = """
      from pathlib import Path
      from anyshare_bidir_sync.filesystem import FilesystemEndpoint
      from anyshare_bidir_sync.versioned import VersionStore
      store = VersionStore(FilesystemEndpoint(Path(\(String(reflecting: remoteDir.path)))))
      record = store.publish("项目/报告.docx", b"swift-bridge-verified-bytes")
      print(record.record_name)
      """
    let publisher = Process()
    publisher.executableURL = pythonURL
    publisher.currentDirectoryURL = repoRoot
    publisher.arguments = ["-c", publishScript]
    var env = environment
    env["PYTHONPATH"] = repoRoot.path
    env["PYTHONIOENCODING"] = "utf-8"
    publisher.environment = env
    let pubPipe = Pipe()
    publisher.standardOutput = pubPipe
    try publisher.run()
    publisher.waitUntilExit()
    XCTAssertEqual(publisher.terminationStatus, 0)
    let recordName = String(
      data: pubPipe.fileHandleForReading.readDataToEndOfFile(),
      encoding: .utf8
    )?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    let contentName = recordName.replacingOccurrences(of: ".json", with: ".data")

    let bridge = VersionedCatalogBridge(
      configuration: VersionedCatalogBridgeConfiguration(
        pythonExecutable: pythonURL,
        workingDirectory: repoRoot,
        localVersionRoot: remoteDir,
        extraPythonPath: repoRoot
      )
    )
    let catalog = try bridge.fetchCatalog()
    let fileItem = try XCTUnwrap(try catalog.files().first)
    XCTAssertEqual(fileItem.path, "项目/报告.docx")
    XCTAssertEqual(fileItem.filename, "报告.docx")

    let verified = try catalog.verifiedContents(for: fileItem.identifier)
    XCTAssertEqual(verified, Data("swift-bridge-verified-bytes".utf8))

    // Corrupt backing content; bridge must fail and never return unverified bytes.
    try Data("tampered".utf8).write(to: remoteDir.appendingPathComponent(contentName))
    XCTAssertThrowsError(try catalog.verifiedContents(for: fileItem.identifier))

    // Invalid directory must fail explicitly.
    let badBridge = VersionedCatalogBridge(
      configuration: VersionedCatalogBridgeConfiguration(
        pythonExecutable: pythonURL,
        workingDirectory: repoRoot,
        localVersionRoot: resolvedRoot.appendingPathComponent("does-not-exist"),
        extraPythonPath: repoRoot
      )
    )
    XCTAssertThrowsError(try badBridge.fetchCatalog())
  }
}
