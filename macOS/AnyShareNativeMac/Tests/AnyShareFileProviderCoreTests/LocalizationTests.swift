import Foundation
import XCTest

final class LocalizationTests: XCTestCase {
  private let expectedLabels: [String: [String: String]] = [
    "en": [
      "ACTION_KEEP_DOWNLOADED": "Keep Downloaded",
      "ACTION_STOP_KEEPING_DOWNLOADED": "Stop Keeping Downloaded",
    ],
    "zh-Hans": [
      "ACTION_KEEP_DOWNLOADED": "保留下载",
      "ACTION_STOP_KEEPING_DOWNLOADED": "停止保留下载",
    ],
  ]

  func testActionNamesUseSupportedLocalizationKeysAndLabels() throws {
    let packageRoot = try packageRoot()
    let infoPlist = try propertyListDictionary(
      at: packageRoot.appendingPathComponent("Provider/Info.plist")
    )
    let actionDictionaries = try actionDictionaries(in: infoPlist)

    XCTAssertEqual(
      actionDictionaries.map { $0["NSExtensionFileProviderActionName"] as? String },
      [
        "ACTION_KEEP_DOWNLOADED",
        "ACTION_STOP_KEEPING_DOWNLOADED",
      ]
    )
    for action in actionDictionaries {
      XCTAssertEqual(
        Set(action.keys),
        Set([
          "NSExtensionFileProviderActionIdentifier",
          "NSExtensionFileProviderActionName",
          "NSExtensionFileProviderActionActivationRule",
        ])
      )
    }

    for (language, labels) in expectedLabels {
      let strings = try propertyListDictionary(
        at: packageRoot.appendingPathComponent(
          "Provider/Resources/\(language).lproj/Localizable.strings"
        )
      )
      XCTAssertEqual(strings as? [String: String], labels)
    }
  }

  func testBuiltAppExtensionCopiesBothLocalizationsAndNoActionIconMetadata() throws {
    guard let productsDirectory = ProcessInfo.processInfo.environment["BUILT_PRODUCTS_DIR"] else {
      throw XCTSkip("BUILT_PRODUCTS_DIR is available only from an Xcode test build.")
    }

    let appExtensionURL = URL(
      fileURLWithPath: productsDirectory,
      isDirectory: true
    )
    .appendingPathComponent(
      "AnyShareNativeMacPrototype.app/Contents/PlugIns/AnyShareNativeMacFileProvider.appex",
      isDirectory: true
    )
    let extensionBundle = try XCTUnwrap(Bundle(url: appExtensionURL))
    XCTAssertEqual(Set(extensionBundle.localizations), Set(expectedLabels.keys))

    let infoPlist = try propertyListDictionary(
      at: appExtensionURL.appendingPathComponent("Contents/Info.plist")
    )
    let actionDictionaries = try actionDictionaries(in: infoPlist)
    XCTAssertEqual(actionDictionaries.count, expectedLabels["en"]?.count)
    for action in actionDictionaries {
      XCTAssertFalse(action.keys.contains { $0.localizedCaseInsensitiveContains("icon") })
    }

    for (language, labels) in expectedLabels {
      let strings = try propertyListDictionary(
        at: appExtensionURL.appendingPathComponent(
          "Contents/Resources/\(language).lproj/Localizable.strings"
        )
      )
      XCTAssertEqual(strings as? [String: String], labels)
    }
  }

  private func packageRoot() throws -> URL {
    var directory = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent()
    while directory.path != "/" {
      if FileManager.default.fileExists(
        atPath: directory.appendingPathComponent("Provider/Info.plist").path
      ) {
        return directory
      }
      directory.deleteLastPathComponent()
    }
    throw XCTSkip("Unable to locate the macOS prototype package root.")
  }

  private func actionDictionaries(in infoPlist: [String: Any]) throws -> [[String: Any]] {
    let extensionDictionary = try XCTUnwrap(
      infoPlist["NSExtension"] as? [String: Any]
    )
    return try XCTUnwrap(
      extensionDictionary["NSExtensionFileProviderActions"] as? [[String: Any]]
    )
  }

  private func propertyListDictionary(at url: URL) throws -> [String: Any] {
    let data = try Data(contentsOf: url)
    return try XCTUnwrap(
      PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
    )
  }
}
