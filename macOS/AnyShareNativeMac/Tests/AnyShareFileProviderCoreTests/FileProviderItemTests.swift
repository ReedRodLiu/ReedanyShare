import FileProvider
import Foundation
import UniformTypeIdentifiers
import XCTest

#if SWIFT_PACKAGE
  @testable import AnyShareFileProviderCore
#endif

final class FileProviderItemTests: XCTestCase {
  func testPinnedPreferenceChangesPolicyAndSurvivesRecreation() throws {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(
      at: directory,
      withIntermediateDirectories: true
    )
    defer { try? FileManager.default.removeItem(at: directory) }

    let preferenceURL = directory.appendingPathComponent("download-preferences.json")
    let preferences = try ItemDownloadPreferences(fileURL: preferenceURL)
    let catalog = SyntheticFixtureCatalog { _ in Data() }
    let fixture = try catalog.item(for: "fixture.documents.welcome")

    XCTAssertFalse(preferences.isPinned("fixture.documents.welcome"))
    XCTAssertEqual(
      FixtureFileProviderItem(fixture: fixture, isPinned: false).contentPolicy,
      .downloadLazily
    )

    try preferences.setPinned(true, for: ["fixture.documents.welcome"])

    let reloadedPreferences = try ItemDownloadPreferences(fileURL: preferenceURL)
    XCTAssertTrue(reloadedPreferences.isPinned("fixture.documents.welcome"))
    XCTAssertEqual(
      FixtureFileProviderItem(fixture: fixture, isPinned: true).contentPolicy,
      .downloadEagerlyAndKeepDownloaded
    )
  }

  func testInvalidPreferenceContentsAreRejected() throws {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(
      at: directory,
      withIntermediateDirectories: true
    )
    defer { try? FileManager.default.removeItem(at: directory) }
    let preferenceURL = directory.appendingPathComponent("download-preferences.json")
    try Data("not-json".utf8).write(to: preferenceURL)

    XCTAssertThrowsError(try ItemDownloadPreferences(fileURL: preferenceURL))
  }

  func testKeepAndUnkeepActionsPersistAndCoordinateWithTheSystem() throws {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(
      at: directory,
      withIntermediateDirectories: true
    )
    defer { try? FileManager.default.removeItem(at: directory) }

    let preferenceURL = directory.appendingPathComponent("download-preferences.json")
    let preferences = try ItemDownloadPreferences(fileURL: preferenceURL)
    let identifier = NSFileProviderItemIdentifier("fixture.documents.welcome")
    var signaledIdentifiers: [NSFileProviderItemIdentifier] = []
    var downloadedIdentifiers: [NSFileProviderItemIdentifier] = []
    let fileProvider = FileProviderExtension(
      domain: NativeFileProviderConfiguration.syntheticTest.makeDomain(),
      catalog: SyntheticFixtureCatalog.synthetic(),
      preferences: preferences,
      signalChange: { identifier, completion in
        signaledIdentifiers.append(identifier)
        completion(nil)
      },
      requestDownload: { identifier, completion in
        downloadedIdentifiers.append(identifier)
        completion(nil)
      }
    )

    let keepCompleted = expectation(description: "keep action completed")
    _ = fileProvider.performAction(
      identifier: FixtureCustomActions.keepDownloaded,
      onItemsWithIdentifiers: [identifier]
    ) { error in
      XCTAssertNil(error)
      keepCompleted.fulfill()
    }
    wait(for: [keepCompleted], timeout: 1)

    XCTAssertTrue(preferences.isPinned(identifier.rawValue))
    XCTAssertEqual(signaledIdentifiers, [.workingSet])
    XCTAssertEqual(downloadedIdentifiers, [identifier])

    let reloadedPreferences = try ItemDownloadPreferences(fileURL: preferenceURL)
    let fixture = try SyntheticFixtureCatalog.synthetic()
      .item(for: identifier.rawValue)
    XCTAssertEqual(
      FixtureFileProviderItem(
        fixture: fixture,
        isPinned: reloadedPreferences.isPinned(identifier.rawValue)
      ).contentPolicy,
      .downloadEagerlyAndKeepDownloaded
    )

    let unkeepCompleted = expectation(description: "unkeep action completed")
    _ = fileProvider.performAction(
      identifier: FixtureCustomActions.unkeepDownloaded,
      onItemsWithIdentifiers: [identifier]
    ) { error in
      XCTAssertNil(error)
      unkeepCompleted.fulfill()
    }
    wait(for: [unkeepCompleted], timeout: 1)

    XCTAssertFalse(preferences.isPinned(identifier.rawValue))
    XCTAssertFalse(
      try ItemDownloadPreferences(fileURL: preferenceURL)
        .isPinned(identifier.rawValue)
    )
    XCTAssertEqual(signaledIdentifiers, [.workingSet, .workingSet])
    XCTAssertEqual(downloadedIdentifiers, [identifier])
  }

  func testCancellationCompletesOnceAndStopsPendingDownloads() throws {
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
    let firstIdentifier = NSFileProviderItemIdentifier("fixture.documents.welcome")
    let secondIdentifier = NSFileProviderItemIdentifier("fixture.documents.nested.sample")
    var downloadedIdentifiers: [NSFileProviderItemIdentifier] = []
    var pendingDownloadCompletion: ((any Error?) -> Void)?
    let fileProvider = FileProviderExtension(
      domain: NativeFileProviderConfiguration.syntheticTest.makeDomain(),
      catalog: SyntheticFixtureCatalog.synthetic(),
      preferences: preferences,
      signalChange: { _, completion in completion(nil) },
      requestDownload: { identifier, completion in
        downloadedIdentifiers.append(identifier)
        pendingDownloadCompletion = completion
      }
    )
    var completionCallCount = 0
    var completionError: (any Error)?
    let cancelled = expectation(description: "custom action reported cancellation")
    let duplicateCompletion = expectation(description: "completion was not called twice")
    duplicateCompletion.isInverted = true

    let progress = fileProvider.performAction(
      identifier: FixtureCustomActions.keepDownloaded,
      onItemsWithIdentifiers: [firstIdentifier, secondIdentifier]
    ) { error in
      completionCallCount += 1
      completionError = error
      if completionCallCount == 1 {
        cancelled.fulfill()
      } else {
        duplicateCompletion.fulfill()
      }
    }

    XCTAssertEqual(downloadedIdentifiers, [firstIdentifier])

    progress.cancel()
    wait(for: [cancelled], timeout: 1)

    XCTAssertEqual(completionCallCount, 1)
    let cancellationError = try XCTUnwrap(completionError as NSError?)
    XCTAssertEqual(cancellationError.domain, NSCocoaErrorDomain)
    XCTAssertEqual(cancellationError.code, NSUserCancelledError)

    pendingDownloadCompletion?(nil)
    wait(for: [duplicateCompletion], timeout: 0.1)

    XCTAssertEqual(downloadedIdentifiers, [firstIdentifier])
    XCTAssertEqual(completionCallCount, 1)
  }

  func testUnavailablePreferenceStoreReportsCauseInsteadOfRunningAction() throws {
    let storeError = NSError(
      domain: "com.example.download-preferences",
      code: 17,
      userInfo: [NSLocalizedDescriptionKey: "Preference directory is not writable."]
    )
    var signaledIdentifiers: [NSFileProviderItemIdentifier] = []
    var downloadedIdentifiers: [NSFileProviderItemIdentifier] = []
    let fileProvider = FileProviderExtension(
      domain: NativeFileProviderConfiguration.syntheticTest.makeDomain(),
      catalog: SyntheticFixtureCatalog.synthetic(),
      preferences: nil,
      preferenceStoreError: storeError,
      signalChange: { identifier, _ in signaledIdentifiers.append(identifier) },
      requestDownload: { identifier, _ in downloadedIdentifiers.append(identifier) }
    )
    var completionCallCount = 0
    var completionError: (any Error)?

    _ = fileProvider.performAction(
      identifier: FixtureCustomActions.keepDownloaded,
      onItemsWithIdentifiers: [NSFileProviderItemIdentifier("fixture.documents.welcome")]
    ) { error in
      completionCallCount += 1
      completionError = error
    }

    XCTAssertEqual(completionCallCount, 1)
    let actionError = try XCTUnwrap(completionError as NSError?)
    XCTAssertEqual(actionError.domain, DownloadPreferenceStoreError.domain)
    XCTAssertEqual(actionError.code, DownloadPreferenceStoreError.unavailableCode)
    let underlyingError = try XCTUnwrap(
      actionError.userInfo[NSUnderlyingErrorKey] as? NSError
    )
    XCTAssertEqual(underlyingError.domain, storeError.domain)
    XCTAssertEqual(underlyingError.code, storeError.code)
    XCTAssertTrue(signaledIdentifiers.isEmpty)
    XCTAssertTrue(downloadedIdentifiers.isEmpty)
  }

  func testSignalFailureCompletesActionOnceAndDoesNotRequestDownloads() throws {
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
    let signalError = NSError(
      domain: "com.example.file-provider",
      code: 23,
      userInfo: [NSLocalizedDescriptionKey: "Working set signal failed."]
    )
    var downloadCount = 0
    let fileProvider = FileProviderExtension(
      domain: NativeFileProviderConfiguration.syntheticTest.makeDomain(),
      catalog: SyntheticFixtureCatalog.synthetic(),
      preferences: preferences,
      signalChange: { _, completion in completion(signalError) },
      requestDownload: { _, _ in downloadCount += 1 }
    )
    var completionCallCount = 0
    var completionError: (any Error)?

    _ = fileProvider.performAction(
      identifier: FixtureCustomActions.keepDownloaded,
      onItemsWithIdentifiers: [NSFileProviderItemIdentifier("fixture.documents.welcome")]
    ) { error in
      completionCallCount += 1
      completionError = error
    }

    XCTAssertEqual(completionCallCount, 1)
    let actionError = try XCTUnwrap(completionError as NSError?)
    XCTAssertEqual(actionError.domain, signalError.domain)
    XCTAssertEqual(actionError.code, signalError.code)
    XCTAssertEqual(downloadCount, 0)
  }

  func testKeepStateChangesMetadataVersionAndExposesActionFlags() throws {
    let catalog = SyntheticFixtureCatalog { _ in Data() }
    let file = try catalog.item(for: "fixture.documents.welcome")
    let folder = try catalog.item(for: "fixture.documents.nested")

    let lazyItem = FixtureFileProviderItem(
      fixture: file,
      isPinned: false,
      supportsCustomActions: true
    )
    let keptItem = FixtureFileProviderItem(
      fixture: file,
      isPinned: true,
      supportsCustomActions: true
    )
    let folderItem = FixtureFileProviderItem(fixture: folder)

    XCTAssertNotEqual(
      lazyItem.itemVersion.metadataVersion,
      keptItem.itemVersion.metadataVersion
    )
    XCTAssertEqual(
      lazyItem.userInfo?[FixtureCustomActions.supportsKeepDownloadedUserInfoKey] as? Bool,
      true
    )
    XCTAssertEqual(
      lazyItem.userInfo?[FixtureCustomActions.keepDownloadedUserInfoKey] as? Bool,
      false
    )
    XCTAssertEqual(
      keptItem.userInfo?[FixtureCustomActions.keepDownloadedUserInfoKey] as? Bool,
      true
    )
    XCTAssertNil(folderItem.userInfo)
  }

  func testProviderDeclaresPerFileKeepAndUnkeepCustomActions() throws {
    let testDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    let providerDirectory =
      testDirectory
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .appendingPathComponent("Provider")
    let plistURL = providerDirectory.appendingPathComponent("Info.plist")
    let plistData = try Data(contentsOf: plistURL)
    let plist = try XCTUnwrap(
      PropertyListSerialization.propertyList(from: plistData, format: nil)
        as? [String: Any]
    )
    let extensionDictionary = try XCTUnwrap(plist["NSExtension"] as? [String: Any])
    XCTAssertEqual(
      extensionDictionary["NSExtensionFileProviderAllowsUserControlledEviction"] as? Bool,
      true
    )
    XCTAssertEqual(
      extensionDictionary["NSExtensionFileProviderDocumentGroup"] as? String,
      "$(TeamIdentifierPrefix)com.reedrodliu.anyshare.native-macos"
    )
    let actions = try XCTUnwrap(
      extensionDictionary["NSExtensionFileProviderActions"] as? [[String: Any]]
    )

    XCTAssertEqual(actions.count, 2)
    XCTAssertEqual(
      actions[0]["NSExtensionFileProviderActionIdentifier"] as? String,
      FixtureCustomActions.keepDownloaded.rawValue
    )
    XCTAssertEqual(
      actions[0]["NSExtensionFileProviderActionName"] as? String,
      "ACTION_KEEP_DOWNLOADED"
    )
    XCTAssertEqual(
      actions[1]["NSExtensionFileProviderActionIdentifier"] as? String,
      FixtureCustomActions.unkeepDownloaded.rawValue
    )
    XCTAssertEqual(
      actions[1]["NSExtensionFileProviderActionName"] as? String,
      "ACTION_STOP_KEEPING_DOWNLOADED"
    )
    for action in actions {
      let rule = try XCTUnwrap(
        action["NSExtensionFileProviderActionActivationRule"] as? String
      )
      XCTAssertTrue(rule.contains(FixtureCustomActions.supportsKeepDownloadedUserInfoKey))
      XCTAssertTrue(rule.contains(FixtureCustomActions.keepDownloadedUserInfoKey))
    }

    let providerEntitlementsURL =
      providerDirectory
      .appendingPathComponent("AnyShareNativeMacFileProvider.entitlements")
    let hostEntitlementsURL =
      providerDirectory
      .deletingLastPathComponent()
      .appendingPathComponent("Host/AnyShareNativeMacPrototype.entitlements")
    for entitlementsURL in [providerEntitlementsURL, hostEntitlementsURL] {
      let entitlementsData = try Data(contentsOf: entitlementsURL)
      let entitlements = try XCTUnwrap(
        PropertyListSerialization.propertyList(from: entitlementsData, format: nil)
          as? [String: Any]
      )
      XCTAssertEqual(
        entitlements["com.apple.security.application-groups"] as? [String],
        ["$(TeamIdentifierPrefix)com.reedrodliu.anyshare.native-macos"]
      )
    }
  }

  func testFinderActionsAreSuppressedForMixedSelections() throws {
    let catalog = SyntheticFixtureCatalog { _ in Data() }
    let file = try catalog.item(for: "fixture.documents.welcome")
    let folder = try catalog.item(for: "fixture.documents.nested")
    let unpinnedFile = FixtureFileProviderItem(
      fixture: file,
      isPinned: false,
      supportsCustomActions: true
    )
    let pinnedFile = FixtureFileProviderItem(
      fixture: file,
      isPinned: true,
      supportsCustomActions: true
    )
    let folderItem = FixtureFileProviderItem(
      fixture: folder,
      supportsCustomActions: true
    )

    let testDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    let providerDirectory =
      testDirectory
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .appendingPathComponent("Provider")
    let plistURL = providerDirectory.appendingPathComponent("Info.plist")
    let plistData = try Data(contentsOf: plistURL)
    let plist = try XCTUnwrap(
      PropertyListSerialization.propertyList(from: plistData, format: nil)
        as? [String: Any]
    )
    let extensionDictionary = try XCTUnwrap(plist["NSExtension"] as? [String: Any])
    let actions = try XCTUnwrap(
      extensionDictionary["NSExtensionFileProviderActions"] as? [[String: Any]]
    )
    let activationRules = try Dictionary(
      uniqueKeysWithValues: actions.map { action in
        (
          try XCTUnwrap(
            action["NSExtensionFileProviderActionIdentifier"] as? String
          ),
          try XCTUnwrap(
            action["NSExtensionFileProviderActionActivationRule"] as? String
          )
        )
      }
    )
    let keepRule = try XCTUnwrap(
      activationRules[FixtureCustomActions.keepDownloaded.rawValue]
    )
    let unkeepRule = try XCTUnwrap(
      activationRules[FixtureCustomActions.unkeepDownloaded.rawValue]
    )

    func activates(_ rule: String, for items: [FixtureFileProviderItem]) -> Bool {
      NSPredicate(format: rule).evaluate(
        with: ["fileproviderItems": items] as NSDictionary
      )
    }

    XCTAssertTrue(activates(keepRule, for: [unpinnedFile]))
    XCTAssertFalse(activates(unkeepRule, for: [unpinnedFile]))
    XCTAssertFalse(activates(keepRule, for: [pinnedFile]))
    XCTAssertTrue(activates(unkeepRule, for: [pinnedFile]))
    XCTAssertFalse(activates(keepRule, for: [unpinnedFile, folderItem]))
    XCTAssertFalse(activates(unkeepRule, for: [pinnedFile, folderItem]))
    XCTAssertFalse(activates(keepRule, for: [unpinnedFile, pinnedFile]))
    XCTAssertFalse(activates(unkeepRule, for: [unpinnedFile, pinnedFile]))
  }

  func testFilesArePublishedAsLazyReadableMetadataItems() throws {
    let welcomeText = "Synthetic file from the native File Provider prototype.\n"
    let catalog = SyntheticFixtureCatalog { identifier in
      guard identifier == "fixture.documents.welcome" else {
        return Data()
      }
      return Data(welcomeText.utf8)
    }
    let fixture = try catalog.item(for: "fixture.documents.welcome")

    let item = FixtureFileProviderItem(fixture: fixture)

    XCTAssertEqual(item.itemIdentifier.rawValue, "fixture.documents.welcome")
    XCTAssertEqual(item.parentItemIdentifier.rawValue, "fixture.documents")
    XCTAssertEqual(item.filename, "welcome.txt")
    XCTAssertEqual(item.documentSize, NSNumber(value: 56))
    XCTAssertEqual(item.contentType, .plainText)
    XCTAssertTrue(item.capabilities.contains(.allowsReading))
    XCTAssertFalse(item.capabilities.contains(.allowsWriting))
    XCTAssertEqual(item.contentPolicy, .downloadLazily)
    XCTAssertEqual(
      item.itemVersion.contentVersion,
      Data(
        "sha256:6f1f05a717dcb7e864fb57b247f13870a01e292f28638595aea02716e7f3d915".utf8
      )
    )
    XCTAssertEqual(
      item.itemVersion.metadataVersion,
      Data("metadata:Documents/welcome.txt".utf8)
    )
  }

  func testFileContentTypesComeFromOriginalFilename() throws {
    let catalog = SyntheticFixtureCatalog { _ in Data() }
    let fixture = try catalog.item(for: "fixture.documents.nested.sample")

    let item = FixtureFileProviderItem(fixture: fixture)

    XCTAssertEqual(item.filename, "sample.json")
    XCTAssertEqual(item.contentType, .json)
  }

  func testFoldersArePublishedAsLazyMetadataItems() throws {
    let catalog = SyntheticFixtureCatalog { _ in Data() }
    let fixture = try catalog.item(for: "fixture.documents.nested")

    let item = FixtureFileProviderItem(fixture: fixture)

    XCTAssertEqual(item.filename, "Nested")
    XCTAssertNil(item.documentSize)
    XCTAssertEqual(item.contentType, .folder)
    XCTAssertTrue(item.capabilities.contains(.allowsContentEnumerating))
    XCTAssertEqual(item.contentPolicy, .downloadLazily)
  }
}
