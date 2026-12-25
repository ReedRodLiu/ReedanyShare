import FileProvider
import Foundation
import XCTest

#if SWIFT_PACKAGE
  @testable import AnyShareFileProviderCore
#endif

final class DomainAndEnumerationTests: XCTestCase {
  func testSyntheticDomainHasDistinctStableIdentity() {
    let configuration = NativeFileProviderConfiguration.syntheticTest
    let domain = configuration.makeDomain()

    XCTAssertEqual(
      domain.identifier.rawValue,
      "com.reedrodliu.anyshare.native-macos.synthetic-test"
    )
    XCTAssertEqual(domain.displayName, "AnyShare Native macOS Test")
  }

  func testRootEnumeratorPublishesMetadataWithoutLoadingContents() {
    var contentRequestCount = 0
    let catalog = SyntheticFixtureCatalog { _ in
      contentRequestCount += 1
      return Data()
    }
    let observer = RecordingEnumerationObserver()
    let enumerator = FixtureEnumerator(
      catalog: catalog,
      containerIdentifier: .rootContainer
    )

    enumerator.enumerateItems(
      for: observer,
      startingAt: NSFileProviderPage(Data())
    )

    XCTAssertEqual(observer.items.map(\.filename), ["Documents"])
    XCTAssertTrue(observer.finished)
    XCTAssertNil(observer.error)
    XCTAssertEqual(contentRequestCount, 0)
  }

  func testNestedEnumeratorPublishesOriginalChildNames() {
    let catalog = SyntheticFixtureCatalog { _ in Data() }
    let observer = RecordingEnumerationObserver()
    let enumerator = FixtureEnumerator(
      catalog: catalog,
      containerIdentifier: NSFileProviderItemIdentifier("fixture.documents")
    )

    enumerator.enumerateItems(
      for: observer,
      startingAt: NSFileProviderPage(Data())
    )

    XCTAssertEqual(observer.items.map(\.filename), ["welcome.txt", "Nested"])
  }

  func testWorkingSetContainsFilesAcrossNestedFolders() {
    let catalog = SyntheticFixtureCatalog { _ in Data() }
    let observer = RecordingEnumerationObserver()
    let enumerator = FixtureEnumerator(
      catalog: catalog,
      containerIdentifier: .workingSet
    )

    enumerator.enumerateItems(
      for: observer,
      startingAt: NSFileProviderPage(Data())
    )

    XCTAssertEqual(
      observer.items.map(\.filename),
      ["welcome.txt", "sample.json"]
    )
  }

  func testWorkingSetDoesNotAdvertiseActionsWhenPreferenceStoreIsUnavailable() {
    let observer = RecordingEnumerationObserver()
    let enumerator = FixtureEnumerator(
      catalog: SyntheticFixtureCatalog.synthetic(),
      preferences: nil,
      containerIdentifier: .workingSet
    )

    enumerator.enumerateItems(
      for: observer,
      startingAt: NSFileProviderPage(Data())
    )

    XCTAssertFalse(observer.items.isEmpty)
    let fixtureItems = observer.items.compactMap { $0 as? FixtureFileProviderItem }
    XCTAssertEqual(fixtureItems.count, observer.items.count)
    XCTAssertTrue(fixtureItems.allSatisfy { $0.userInfo == nil })
  }

  func testPinningEmitsWorkingSetMetadataUpdateAtNewAnchor() throws {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(
      at: directory,
      withIntermediateDirectories: true
    )
    defer { try? FileManager.default.removeItem(at: directory) }

    let preferences = try ItemDownloadPreferences(
      fileURL: directory.appendingPathComponent("download-preferences.json")
    )
    let enumerator = FixtureEnumerator(
      catalog: SyntheticFixtureCatalog.synthetic(),
      preferences: preferences,
      containerIdentifier: .workingSet
    )
    var initialAnchor: NSFileProviderSyncAnchor?
    enumerator.currentSyncAnchor { initialAnchor = $0 }
    let observer = RecordingChangeObserver()

    try preferences.setPinned(true, for: ["fixture.documents.welcome"])
    enumerator.enumerateChanges(for: observer, from: try XCTUnwrap(initialAnchor))

    let welcome = try XCTUnwrap(
      observer.updatedItems.first { $0.filename == "welcome.txt" }
    )
    XCTAssertEqual(welcome.contentPolicy, .downloadEagerlyAndKeepDownloaded)
    XCTAssertNotEqual(observer.finalAnchor, initialAnchor)
    XCTAssertEqual(observer.moreComing, false)
  }

  func testStaticV1LegacyAnchorMigratesByPublishingChangedFileMetadata() throws {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(
      at: directory,
      withIntermediateDirectories: true
    )
    defer { try? FileManager.default.removeItem(at: directory) }

    let preferences = try ItemDownloadPreferences(
      fileURL: directory.appendingPathComponent("download-preferences.json")
    )
    let enumerator = FixtureEnumerator(
      catalog: SyntheticFixtureCatalog.synthetic(),
      preferences: preferences,
      containerIdentifier: .workingSet
    )
    let observer = RecordingChangeObserver()
    let legacyAnchor = NSFileProviderSyncAnchor(
      Data("synthetic-static-v1".utf8)
    )

    enumerator.enumerateChanges(for: observer, from: legacyAnchor)

    XCTAssertEqual(observer.updatedItems.map(\.filename), ["welcome.txt", "sample.json"])
    XCTAssertNotEqual(observer.finalAnchor, legacyAnchor)
    XCTAssertEqual(observer.moreComing, false)
    let fixtureItems = observer.updatedItems.compactMap { $0 as? FixtureFileProviderItem }
    XCTAssertEqual(fixtureItems.count, observer.updatedItems.count)
    XCTAssertTrue(fixtureItems.allSatisfy { $0.userInfo != nil })
    let welcome = try XCTUnwrap(
      fixtureItems.first { $0.filename == "welcome.txt" }
    )
    XCTAssertEqual(
      welcome.userInfo?[FixtureCustomActions.supportsKeepDownloadedUserInfoKey] as? Bool,
      true
    )
    XCTAssertEqual(
      welcome.userInfo?[FixtureCustomActions.keepDownloadedUserInfoKey] as? Bool,
      false
    )
  }

  func testCurrentMetadataAnchorProducesEmptyChangeSet() throws {
    let enumerator = FixtureEnumerator(
      catalog: SyntheticFixtureCatalog.synthetic(),
      preferences: nil,
      containerIdentifier: .workingSet
    )
    var currentAnchor: NSFileProviderSyncAnchor?
    enumerator.currentSyncAnchor { currentAnchor = $0 }
    let anchor = try XCTUnwrap(currentAnchor)
    let observer = RecordingChangeObserver()

    enumerator.enumerateChanges(for: observer, from: anchor)

    XCTAssertTrue(observer.updatedItems.isEmpty)
    XCTAssertEqual(observer.finalAnchor, anchor)
    XCTAssertEqual(observer.moreComing, false)
  }
}

private final class RecordingEnumerationObserver: NSObject, NSFileProviderEnumerationObserver {
  private(set) var items: [any NSFileProviderItem] = []
  private(set) var finished = false
  private(set) var error: (any Error)?

  func didEnumerate(_ updatedItems: [any NSFileProviderItem]) {
    items.append(contentsOf: updatedItems)
  }

  func finishEnumerating(upTo nextPage: NSFileProviderPage?) {
    finished = true
  }

  func finishEnumeratingWithError(_ error: any Error) {
    self.error = error
  }
}

private final class RecordingChangeObserver: NSObject, NSFileProviderChangeObserver {
  private(set) var updatedItems: [any NSFileProviderItem] = []
  private(set) var deletedIdentifiers: [NSFileProviderItemIdentifier] = []
  private(set) var finalAnchor: NSFileProviderSyncAnchor?
  private(set) var moreComing: Bool?
  private(set) var error: (any Error)?

  func didUpdate(_ updatedItems: [any NSFileProviderItem]) {
    self.updatedItems.append(contentsOf: updatedItems)
  }

  func didDeleteItems(withIdentifiers deletedItemIdentifiers: [NSFileProviderItemIdentifier]) {
    self.deletedIdentifiers.append(contentsOf: deletedItemIdentifiers)
  }

  func finishEnumeratingChanges(
    upTo syncAnchor: NSFileProviderSyncAnchor,
    moreComing: Bool
  ) {
    finalAnchor = syncAnchor
    self.moreComing = moreComing
  }

  func finishEnumeratingWithError(_ error: any Error) {
    self.error = error
  }
}
