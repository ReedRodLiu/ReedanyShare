import XCTest

#if SWIFT_PACKAGE
  @testable import AnyShareFileProviderCore
#endif

final class SyntheticFixtureCatalogTests: XCTestCase {
  func testWelcomeEvictionIdentifierResolvesToTheSyntheticWelcomeFile() throws {
    let item = try SyntheticFixtureCatalog.synthetic().item(
      for: SyntheticFixtureIdentifier.welcome
    )

    XCTAssertEqual(item.path, "Documents/welcome.txt")
    XCTAssertEqual(item.kind, .file)
  }

  func testMetadataEnumerationDoesNotLoadContents() throws {
    var contentRequestCount = 0
    let catalog = SyntheticFixtureCatalog { _ in
      contentRequestCount += 1
      return Data()
    }

    let rootItems = try catalog.children(of: nil)
    XCTAssertEqual(rootItems.map(\.path), ["Documents"])

    let documentItems = try catalog.children(of: "fixture.documents")
    XCTAssertEqual(
      documentItems.map(\.path),
      ["Documents/welcome.txt", "Documents/Nested"]
    )

    let nestedItems = try catalog.children(of: "fixture.documents.nested")
    XCTAssertEqual(nestedItems.map(\.path), ["Documents/Nested/sample.json"])
    XCTAssertEqual(contentRequestCount, 0)
  }
}

extension SyntheticFixtureCatalogTests {
  func testExplicitContentRequestReturnsExpectedBytesAndVersionedHash() throws {
    let welcomeText = "Synthetic file from the native File Provider prototype.\n"
    let sampleJSON = "{\"fixture\":\"nested-sample\",\"version\":1}\n"
    let catalog = SyntheticFixtureCatalog { identifier in
      switch identifier {
      case "fixture.documents.welcome":
        return Data(welcomeText.utf8)
      case "fixture.documents.nested.sample":
        return Data(sampleJSON.utf8)
      default:
        return Data()
      }
    }

    let welcomeData = try catalog.contents(for: "fixture.documents.welcome")
    XCTAssertEqual(String(decoding: welcomeData, as: UTF8.self), welcomeText)

    let welcomeItem = try catalog.item(for: "fixture.documents.welcome")
    XCTAssertEqual(welcomeItem.documentSize, 56)
    XCTAssertEqual(
      welcomeItem.contentVersion,
      "sha256:6f1f05a717dcb7e864fb57b247f13870a01e292f28638595aea02716e7f3d915"
    )

    let sampleData = try catalog.contents(for: "fixture.documents.nested.sample")
    XCTAssertEqual(String(decoding: sampleData, as: UTF8.self), sampleJSON)

    let sampleItem = try catalog.item(for: "fixture.documents.nested.sample")
    XCTAssertEqual(sampleItem.documentSize, 40)
    XCTAssertEqual(
      sampleItem.contentVersion,
      "sha256:ec2490cf95823a4f5799b65b0615aa81df3afbaf8c32d64ee0e7b4774f479a12"
    )

    XCTAssertThrowsError(try catalog.contents(for: "fixture.documents"))
  }
}

extension SyntheticFixtureCatalogTests {
  func testStandardSyntheticCatalogUsesTheDocumentedFixtureBytes() throws {
    let catalog = SyntheticFixtureCatalog.synthetic()

    XCTAssertEqual(
      String(
        decoding: try catalog.contents(for: "fixture.documents.welcome"),
        as: UTF8.self
      ),
      "Synthetic file from the native File Provider prototype.\n"
    )
    XCTAssertEqual(
      String(
        decoding: try catalog.contents(for: "fixture.documents.nested.sample"),
        as: UTF8.self
      ),
      "{\"fixture\":\"nested-sample\",\"version\":1}\n"
    )
  }
}
