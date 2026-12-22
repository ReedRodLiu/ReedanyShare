import FileProvider
import Foundation

public final class FixtureEnumerator: NSObject, NSFileProviderEnumerator {
  private static let metadataSyncAnchorVersion = "item-user-info-v1"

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
      let items = try itemsForContainer()
      observer.didEnumerate(items.map(makeItem))
      observer.finishEnumerating(upTo: nil)
    } catch {
      observer.finishEnumeratingWithError(error)
    }
  }

  public func enumerateChanges(
    for observer: any NSFileProviderChangeObserver,
    from anchor: NSFileProviderSyncAnchor
  ) {
    let currentAnchor = currentSyncAnchor
    do {
      if anchor != currentAnchor {
        observer.didUpdate(try itemsForContainer().map(makeItem))
      }
      observer.finishEnumeratingChanges(upTo: currentAnchor, moreComing: false)
    } catch {
      observer.finishEnumeratingWithError(error)
    }
  }

  public func currentSyncAnchor(
    completionHandler: @escaping (NSFileProviderSyncAnchor?) -> Void
  ) {
    completionHandler(currentSyncAnchor)
  }

  private var currentSyncAnchor: NSFileProviderSyncAnchor {
    let catalogTag: String
    if let versioned = catalog as? VersionedLoopbackCatalog {
      catalogTag = ":catalog-\(versioned.catalogRevision()):rw"
    } else {
      catalogTag = ""
    }
    return NSFileProviderSyncAnchor(
      Data(
        "\(Self.metadataSyncAnchorVersion):download-preferences-v\(preferences?.revision ?? 0)\(catalogTag)"
          .utf8
      )
    )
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
}
