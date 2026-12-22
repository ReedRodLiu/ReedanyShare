import CryptoKit
import Foundation
import XCTest

@testable import AnyShareFileProviderCore

final class VersionedCatalogTests: XCTestCase {
  private func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  func testMetadataEnumerationDerivesHierarchyWithoutFetchingContent() throws {
    let reportBytes = Data("report-v2".utf8)
    let reportHash = sha256Hex(reportBytes)
    let reportRecord = sha256Hex(Data("rec-report-v2".utf8))
    let readmeBytes = Data("hello".utf8)
    let readmeHash = sha256Hex(readmeBytes)
    let readmeRecord = sha256Hex(Data("rec-readme".utf8))
    let conflictLeft = sha256Hex(Data("left".utf8))
    let conflictRight = sha256Hex(Data("right".utf8))

    let json = """
      {
        "schema": "anyshare-version-catalog-v1",
        "entries": [
          {
            "record_id": "\(reportRecord)",
            "relative_path": "项目/报告.docx",
            "parent_record_id": null,
            "sha256": "\(reportHash)",
            "size": \(reportBytes.count),
            "record_name": "\(reportRecord).json",
            "content_name": "\(reportRecord).data"
          },
          {
            "record_id": "\(readmeRecord)",
            "relative_path": "docs/readme.txt",
            "parent_record_id": null,
            "sha256": "\(readmeHash)",
            "size": \(readmeBytes.count),
            "record_name": "\(readmeRecord).json",
            "content_name": "\(readmeRecord).data"
          }
        ],
        "conflicts": [
          {
            "relative_path": "shared.txt",
            "head_record_ids": ["\(conflictLeft)", "\(conflictRight)"]
          }
        ]
      }
      """

    var fetchCalls: [String] = []
    let catalog = try VersionedCatalog(snapshotData: Data(json.utf8)) { entry in
      fetchCalls.append(entry.recordID)
      return entry.recordID == reportRecord ? reportBytes : readmeBytes
    }

    let rootChildren = try catalog.children(of: nil)
    XCTAssertEqual(rootChildren.map(\.filename).sorted(), ["docs", "项目"])
    XCTAssertTrue(fetchCalls.isEmpty)

    let projectDir = try XCTUnwrap(rootChildren.first(where: { $0.filename == "项目" }))
    let projectChildren = try catalog.children(of: projectDir.identifier)
    XCTAssertEqual(projectChildren.count, 1)
    let reportItem = projectChildren[0]
    XCTAssertEqual(reportItem.filename, "报告.docx")
    XCTAssertEqual(reportItem.path, "项目/报告.docx")
    XCTAssertEqual(reportItem.documentSize, reportBytes.count)
    XCTAssertEqual(reportItem.contentVersion, "sha256:\(reportHash)")
    XCTAssertTrue(fetchCalls.isEmpty)
    XCTAssertEqual(catalog.conflicts.count, 1)
    XCTAssertEqual(catalog.conflicts[0].relativePath, "shared.txt")

    let fetched = try catalog.verifiedContents(for: reportItem.identifier)
    XCTAssertEqual(fetched, reportBytes)
    XCTAssertEqual(fetchCalls, [reportRecord])
  }

  func testCorruptedContentIsRejectedBeforeWriting() throws {
    let expected = Data("valid-content".utf8)
    let hash = sha256Hex(expected)
    let recordID = sha256Hex(Data("rec-1".utf8))
    let json = """
      {
        "schema": "anyshare-version-catalog-v1",
        "entries": [
          {
            "record_id": "\(recordID)",
            "relative_path": "notes.txt",
            "parent_record_id": null,
            "sha256": "\(hash)",
            "size": \(expected.count),
            "record_name": "\(recordID).json",
            "content_name": "\(recordID).data"
          }
        ],
        "conflicts": []
      }
      """

    let catalog = try VersionedCatalog(snapshotData: Data(json.utf8)) { _ in
      Data("wrong-content".utf8)
    }
    let fileItem = try XCTUnwrap(try catalog.files().first)
    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
      UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    XCTAssertThrowsError(try catalog.writeVerifiedContents(for: fileItem.identifier, to: tempDir)) {
      error in
      XCTAssertEqual(error as? VersionedCatalogError, .integrityMismatch)
    }
    let written = try FileManager.default.contentsOfDirectory(atPath: tempDir.path)
    XCTAssertTrue(written.isEmpty)
  }

  func testRejectsUnsupportedSchemaUnsafePathAndBadDigest() throws {
    let validDigest = String(repeating: "a", count: 64)
    let badSchema = """
      {"schema":"wrong-v0","entries":[],"conflicts":[]}
      """
    XCTAssertThrowsError(try VersionedCatalog.parseSnapshot(from: Data(badSchema.utf8))) { error in
      XCTAssertEqual(error as? VersionedCatalogError, .unsupportedSchema("wrong-v0"))
    }

    let unsafePath = """
      {
        "schema": "anyshare-version-catalog-v1",
        "entries": [{
          "record_id": "\(validDigest)",
          "relative_path": "../escape.txt",
          "parent_record_id": null,
          "sha256": "\(validDigest)",
          "size": 1,
          "record_name": "\(validDigest).json",
          "content_name": "\(validDigest).data"
        }],
        "conflicts": []
      }
      """
    XCTAssertThrowsError(try VersionedCatalog.parseSnapshot(from: Data(unsafePath.utf8))) { error in
      XCTAssertEqual(error as? VersionedCatalogError, .unsafeRelativePath("../escape.txt"))
    }

    let badDigest = """
      {
        "schema": "anyshare-version-catalog-v1",
        "entries": [{
          "record_id": "NOTHEX",
          "relative_path": "ok.txt",
          "parent_record_id": null,
          "sha256": "\(validDigest)",
          "size": 1,
          "record_name": "NOTHEX.json",
          "content_name": "NOTHEX.data"
        }],
        "conflicts": []
      }
      """
    XCTAssertThrowsError(try VersionedCatalog.parseSnapshot(from: Data(badDigest.utf8))) { error in
      XCTAssertEqual(error as? VersionedCatalogError, .invalidDigest("NOTHEX"))
    }
  }
}
