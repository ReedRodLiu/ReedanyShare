import Foundation
import XCTest

#if SWIFT_PACKAGE
  @testable import AnyShareFileProviderCore
#endif

final class ContentMaterializationTests: XCTestCase {
  func testContentIsWrittenToTemporaryDirectoryOnlyOnRequest() throws {
    let welcomeText = "Synthetic file from the native File Provider prototype.\n"
    var contentRequestCount = 0
    let catalog = SyntheticFixtureCatalog { _ in
      contentRequestCount += 1
      return Data(welcomeText.utf8)
    }
    _ = try catalog.children(of: nil)
    XCTAssertEqual(contentRequestCount, 0)

    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(
      at: directory,
      withIntermediateDirectories: true
    )
    defer { try? FileManager.default.removeItem(at: directory) }

    let fileURL = try catalog.writeContents(
      for: "fixture.documents.welcome",
      to: directory
    )

    XCTAssertEqual(contentRequestCount, 1)
    XCTAssertTrue(FileManager.default.fileExists(atPath: fileURL.path))
    XCTAssertEqual(try Data(contentsOf: fileURL), Data(welcomeText.utf8))
  }
}
