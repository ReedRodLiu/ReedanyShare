import CryptoKit
import FileProvider
import Foundation

public final class FixtureEnumerator: NSObject, NSFileProviderEnumerator {
  private static let metadataSyncAnchorVersion = "item-user-info-v2"
  private static let snapshotTokenPrefix = ":snap-"
  private static let snapshotTokenSuffix = ":rw"
  private static let legacyIdentifierSeparator = ":ids:"

  private let catalog: any CatalogProviding
  private let preferences: ItemDownloadPreferences?
  private let containerIdentifier: NSFileProviderItemIdentifier

  public init(
    catalog: any CatalogProviding,
    preferences: ItemDownloadPreferences? = nil,
    containerIdentifier: NSFileProviderItemIdentifier
  ) {
    self.catalog = catalog
    self.preferences = preferences
    self.containerIdentifier = containerIdentifier
    super.init()
  }

  public func invalidate() {}

  public func enumerateItems(
    for observer: any NSFileProviderEnumerationObserver,
    startingAt page: NSFileProviderPage
  ) {
    do {
      let snapshot = try makeSnapshot()
      observer.didEnumerate(snapshot.items.map(makeItem))
      observer.finishEnumerating(upTo: nil)
    } catch {
      observer.finishEnumeratingWithError(error)
    }
  }

  public func enumerateChanges(
    for observer: any NSFileProviderChangeObserver,
    from anchor: NSFileProviderSyncAnchor
  ) {
    do {
      let snapshot = try makeSnapshot()
      let currentAnchor = makeAnchor(items: snapshot.items, catalogTag: snapshot.catalogTag)
      let currentItems = snapshot.items
      let currentItemIdentifiers = Set(currentItems.map(\.identifier))

      if let previousItemIdentifiers = previousItemIdentifiers(from: anchor) {
        if anchor != currentAnchor {
          observer.didUpdate(currentItems.map(makeItem))
        }

        let deletedIdentifiers = previousItemIdentifiers.subtracting(currentItemIdentifiers)
        if !deletedIdentifiers.isEmpty {
          observer.didDeleteItems(
            withIdentifiers: deletedIdentifiers.map { NSFileProviderItemIdentifier(rawValue: $0) }
          )
        }
      } else if catalog is VersionedLoopbackCatalog {
        let error = NSError(
          domain: NSFileProviderErrorDomain,
          code: NSFileProviderError.Code.syncAnchorExpired.rawValue
        )
        observer.finishEnumeratingWithError(error)
        return
      } else if anchor != currentAnchor {
        observer.didUpdate(currentItems.map(makeItem))
      }

      observer.finishEnumeratingChanges(upTo: currentAnchor, moreComing: false)
    } catch {
      observer.finishEnumeratingWithError(error)
    }
  }

  public func currentSyncAnchor(
    completionHandler: @escaping (NSFileProviderSyncAnchor?) -> Void
  ) {
    do {
      let snapshot = try makeSnapshot()
      completionHandler(makeAnchor(items: snapshot.items, catalogTag: snapshot.catalogTag))
    } catch {
      let catalogTag = catalog is VersionedLoopbackCatalog ? ":catalog-unavailable:rw" : ""
      completionHandler(makeAnchor(items: [], catalogTag: catalogTag))
    }
  }

  private func makeAnchor(items: [FixtureItem], catalogTag: String) -> NSFileProviderSyncAnchor {
    let identifiers = items.map(\.identifier)
    let token = snapshotToken(for: identifiers)
    rememberSnapshot(token: token, identifiers: identifiers)
    return NSFileProviderSyncAnchor(
      Data(
        "\(Self.metadataSyncAnchorVersion):download-preferences-v\(preferences?.revision ?? 0)\(catalogTag)\(Self.snapshotTokenPrefix)\(token)\(Self.snapshotTokenSuffix)"
          .utf8
      )
    )
  }

  private func makeSnapshot() throws -> (items: [FixtureItem], catalogTag: String) {
    if let versioned = catalog as? VersionedLoopbackCatalog {
      let snapshot = try versioned.catalogSnapshot()
      let items: [FixtureItem]
      switch containerIdentifier {
      case .rootContainer:
        items = try snapshot.catalog.children(of: nil)
      case .workingSet:
        items = try snapshot.catalog.files()
      case .trashContainer:
        items = []
      default:
        items = try snapshot.catalog.children(of: containerIdentifier.rawValue)
      }
      return (items, ":catalog-\(snapshot.revision):rw")
    }
    return (try itemsForContainer(), "")
  }

  private func itemsForContainer() throws -> [FixtureItem] {
    switch containerIdentifier {
    case .rootContainer:
      return try catalog.children(of: nil)
    case .workingSet:
      return try catalog.files()
    case .trashContainer:
      return []
    default:
      return try catalog.children(of: containerIdentifier.rawValue)
    }
  }

  private func makeItem(_ fixture: FixtureItem) -> FixtureFileProviderItem {
    FixtureFileProviderItem(
      fixture: fixture,
      isPinned: preferences?.isPinned(fixture.identifier) ?? false,
      supportsCustomActions: preferences != nil,
      allowsWriting: catalog is VersionedLoopbackCatalog
    )
  }

  private func snapshotToken(for identifiers: [String]) -> String {
    let joined = containerIdentifier.rawValue + "\0" + identifiers.sorted().joined(separator: "\n")
    let digest = SHA256.hash(data: Data(joined.utf8)).map { String(format: "%02x", $0) }.joined()
    return String(digest.prefix(16))
  }

  private func rememberSnapshot(token: String, identifiers: [String]) {
    if let preferences {
      preferences.recordEnumerationSnapshot(token: token, identifiers: identifiers)
    } else {
      AnchorSnapshotMemoryStore.shared.record(token: token, identifiers: identifiers)
    }
  }

  private func storedSnapshot(for token: String) -> [String]? {
    if let preferences {
      return preferences.enumerationSnapshot(for: token)
    }
    return AnchorSnapshotMemoryStore.shared.identifiers(for: token)
  }

  private func previousItemIdentifiers(from anchor: NSFileProviderSyncAnchor) -> Set<String>? {
    let string = String(data: anchor.rawValue, encoding: .utf8) ?? ""
    if string.hasPrefix("\(Self.metadataSyncAnchorVersion):"),
      let range = string.range(of: Self.snapshotTokenPrefix, options: .backwards)
    {
      var token = String(string[range.upperBound...])
      if token.hasSuffix(Self.snapshotTokenSuffix) {
        token.removeLast(Self.snapshotTokenSuffix.count)
      }
      guard !token.isEmpty, let identifiers = storedSnapshot(for: token) else {
        return nil
      }
      return Set(identifiers)
    }
    guard
      let separatorRange = string.range(of: Self.legacyIdentifierSeparator, options: .backwards),
      let data = Data(base64Encoded: String(string[separatorRange.upperBound...])),
      let identifiers = try? JSONDecoder().decode([String].self, from: data)
    else {
      return nil
    }
    return Set(identifiers)
  }
}

private final class AnchorSnapshotMemoryStore: @unchecked Sendable {
  static let shared = AnchorSnapshotMemoryStore()

  private let lock = NSLock()
  private var snapshots: [String: [String]] = [:]

  func record(token: String, identifiers: [String]) {
    let sorted = Array(Set(identifiers)).sorted()
    lock.lock()
    defer { lock.unlock() }
    if snapshots[token] == sorted {
      return
    }
    if snapshots.count > 32 {
      snapshots = [token: sorted]
    } else {
      snapshots[token] = sorted
    }
  }

  func identifiers(for token: String) -> [String]? {
    lock.lock()
    defer { lock.unlock() }
    return snapshots[token]
  }
}
