@preconcurrency import FileProvider
import Foundation

enum FixtureCustomActions {
  static let keepDownloaded = NSFileProviderExtensionActionIdentifier(
    rawValue: "com.reedrodliu.anyshare.native-macos.keep-downloaded"
  )
  static let unkeepDownloaded = NSFileProviderExtensionActionIdentifier(
    rawValue: "com.reedrodliu.anyshare.native-macos.unkeep-downloaded"
  )
  static let supportsKeepDownloadedUserInfoKey = "com.reedrodliu.anyshare.supports-keep-downloaded"
  static let keepDownloadedUserInfoKey = "com.reedrodliu.anyshare.keep-downloaded"
}

public final class FileProviderExtension: NSObject, NSFileProviderReplicatedExtension,
  NSFileProviderCustomAction
{
  typealias SignalChange = (
    NSFileProviderItemIdentifier,
    @escaping (any Error?) -> Void
  ) -> Void
  typealias RequestDownload = (
    NSFileProviderItemIdentifier,
    @escaping (any Error?) -> Void
  ) -> Void

  private let domain: NSFileProviderDomain
  private let catalog: any CatalogProviding
  private let preferences: ItemDownloadPreferences?
  private let preferenceStoreError: (any Error)?
  private let signalChange: SignalChange
  private let requestDownload: RequestDownload

  public required init(domain: NSFileProviderDomain) {
    self.domain = domain
    if domain.identifier.rawValue == NativeFileProviderConfiguration.versionedLive.domainIdentifier {
      self.catalog = VersionedLoopbackCatalog()
    } else {
      self.catalog = SyntheticFixtureCatalog.synthetic()
    }

    let manager = NSFileProviderManager(for: domain)
    let preferenceStore = loadDownloadPreferenceStore()
    self.preferences = preferenceStore.preferences
    self.preferenceStoreError = preferenceStore.error
    self.signalChange = { _, completion in
      guard let manager else {
        completion(providerNotFoundError())
        return
      }
      let completionBox = ProviderCompletionBox(completion)
      manager.signalEnumerator(for: .workingSet) { error in
        completionBox.call(error)
      }
    }
    self.requestDownload = { identifier, completion in
      guard let manager else {
        completion(providerNotFoundError())
        return
      }
      manager.requestDownloadForItem(
        withIdentifier: identifier,
        requestedRange: nil,
        completionHandler: completion
      )
    }
    super.init()
  }

  init(
    domain: NSFileProviderDomain,
    catalog: any CatalogProviding,
    preferences: ItemDownloadPreferences?,
    preferenceStoreError: (any Error)? = nil,
    signalChange: @escaping SignalChange,
    requestDownload: @escaping RequestDownload
  ) {
    self.domain = domain
    self.catalog = catalog
    self.preferences = preferences
    self.preferenceStoreError = preferenceStoreError
    self.signalChange = signalChange
    self.requestDownload = requestDownload
    super.init()
  }

  public func invalidate() {}

  public func item(
    for identifier: NSFileProviderItemIdentifier,
    request: NSFileProviderRequest,
    completionHandler: @escaping (NSFileProviderItem?, (any Error)?) -> Void
  ) -> Progress {
    if identifier == .rootContainer {
      completionHandler(FixtureRootFileProviderItem(allowsWriting: catalog is VersionedLoopbackCatalog), nil)
      return Progress()
    }

    do {
      completionHandler(
        makeItem(fixture: try catalog.item(for: identifier.rawValue)),
        nil
      )
    } catch FixtureCatalogError.noSuchItem, VersionedCatalogError.noSuchItem {
      completionHandler(
        nil, NSError.fileProviderErrorForNonExistentItem(withIdentifier: identifier))
    } catch VersionedLoopbackError.catalogUnavailable, VersionedLoopbackError.remoteUnavailable {
      completionHandler(nil, fixtureError(.serverUnreachable))
    } catch {
      completionHandler(nil, error)
    }
    return Progress()
  }

  public func fetchContents(
    for itemIdentifier: NSFileProviderItemIdentifier,
    version requestedVersion: NSFileProviderItemVersion?,
    request: NSFileProviderRequest,
    completionHandler: @escaping (URL?, NSFileProviderItem?, (any Error)?) -> Void
  ) -> Progress {
    let progress = Progress()

    do {
      let fixture = try catalog.item(for: itemIdentifier.rawValue)
      let item = makeItem(fixture: fixture)
      if let requestedVersion,
        requestedVersion.contentVersion != item.itemVersion.contentVersion
      {
        completionHandler(
          nil,
          nil,
          NSError(
            domain: NSFileProviderErrorDomain,
            code: NSFileProviderError.Code.versionNoLongerAvailable.rawValue
          )
        )
        return progress
      }

      guard let manager = NSFileProviderManager(for: domain) else {
        completionHandler(nil, nil, fixtureError(.providerNotFound))
        return progress
      }

      let temporaryDirectory = try manager.temporaryDirectoryURL()
      let contentsURL = try catalog.writeContents(
        for: itemIdentifier.rawValue,
        to: temporaryDirectory
      )
      completionHandler(contentsURL, item, nil)
    } catch FixtureCatalogError.noSuchItem, VersionedCatalogError.noSuchItem {
      completionHandler(
        nil,
        nil,
        NSError.fileProviderErrorForNonExistentItem(withIdentifier: itemIdentifier)
      )
    } catch FixtureCatalogError.notAFile, VersionedCatalogError.notAFile {
      completionHandler(nil, nil, unsupportedOperationError())
    } catch VersionedCatalogError.integrityMismatch,
      VersionedLoopbackError.catalogUnavailable,
      VersionedLoopbackError.remoteUnavailable
    {
      completionHandler(nil, nil, fixtureError(.serverUnreachable))
    } catch {
      completionHandler(nil, nil, error)
    }

    return progress
  }

  public func createItem(
    basedOn itemTemplate: NSFileProviderItem,
    fields: NSFileProviderItemFields,
    contents url: URL?,
    options: NSFileProviderCreateItemOptions = [],
    request: NSFileProviderRequest,
    completionHandler:
      @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, (any Error)?) -> Void
  ) -> Progress {
    guard let writable = catalog as? VersionedLoopbackCatalog else {
      completionHandler(nil, [], false, unsupportedOperationError())
      return Progress()
    }
    do {
      let parentID = itemTemplate.parentItemIdentifier == .rootContainer
        ? nil
        : itemTemplate.parentItemIdentifier.rawValue
      let isDirectory = itemTemplate.contentType == .folder
      let data = isDirectory ? Data() : (try url.map { try Data(contentsOf: $0) } ?? Data())
      let created = try writable.createItem(
        parentIdentifier: parentID,
        filename: itemTemplate.filename,
        isDirectory: isDirectory,
        data: data
      )
      completionHandler(makeItem(fixture: created), [], false, nil)
    } catch VersionedLoopbackError.invalidRelativePath {
      completionHandler(nil, [], false, unsupportedOperationError())
    } catch VersionedLoopbackError.conflict,
      VersionedLoopbackError.publishFailed,
      VersionedLoopbackError.catalogUnavailable,
      VersionedCatalogError.integrityMismatch
    {
      completionHandler(nil, [], false, fixtureError(.serverUnreachable))
    } catch {
      completionHandler(nil, [], false, error)
    }
    return Progress()
  }

  public func modifyItem(
    _ item: NSFileProviderItem,
    baseVersion version: NSFileProviderItemVersion,
    changedFields: NSFileProviderItemFields,
    contents newContents: URL?,
    options: NSFileProviderModifyItemOptions = [],
    request: NSFileProviderRequest,
    completionHandler:
      @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, (any Error)?) -> Void
  ) -> Progress {
    guard let writable = catalog as? VersionedLoopbackCatalog else {
      completionHandler(nil, [], false, unsupportedOperationError())
      return Progress()
    }
    do {
      let parentID = changedFields.contains(.parentItemIdentifier)
        ? (item.parentItemIdentifier == .rootContainer ? nil : item.parentItemIdentifier.rawValue)
        : nil
      let filename = changedFields.contains(.filename) ? item.filename : nil
      let data = changedFields.contains(.contents)
        ? (try newContents.map { try Data(contentsOf: $0) } ?? Data())
        : nil
      let updated = try writable.modifyItem(
        identifier: item.itemIdentifier.rawValue,
        parentIdentifier: parentID,
        filename: filename,
        newContents: data
      )
      completionHandler(makeItem(fixture: updated), [], false, nil)
    } catch VersionedLoopbackError.invalidRelativePath {
      completionHandler(nil, [], false, unsupportedOperationError())
    } catch VersionedLoopbackError.conflict,
      VersionedLoopbackError.publishFailed,
      VersionedLoopbackError.catalogUnavailable,
      VersionedCatalogError.integrityMismatch
    {
      completionHandler(nil, [], false, fixtureError(.serverUnreachable))
    } catch {
      completionHandler(nil, [], false, error)
    }
    return Progress()
  }

  public func deleteItem(
    identifier: NSFileProviderItemIdentifier,
    baseVersion version: NSFileProviderItemVersion,
    options: NSFileProviderDeleteItemOptions = [],
    request: NSFileProviderRequest,
    completionHandler: @escaping ((any Error)?) -> Void
  ) -> Progress {
    if let writable = catalog as? VersionedLoopbackCatalog,
      writable.deleteTempItem(identifier: identifier.rawValue)
    {
      completionHandler(nil)
      return Progress()
    }
    completionHandler(unsupportedOperationError())
    return Progress()
  }

  public func enumerator(
    for containerItemIdentifier: NSFileProviderItemIdentifier,
    request: NSFileProviderRequest
  ) throws -> any NSFileProviderEnumerator {
    if containerItemIdentifier != .rootContainer,
      containerItemIdentifier != .workingSet,
      containerItemIdentifier != .trashContainer
    {
      let item = try catalog.item(for: containerItemIdentifier.rawValue)
      guard item.kind == .directory else {
        throw NSError.fileProviderErrorForNonExistentItem(withIdentifier: containerItemIdentifier)
      }
    }

    return FixtureEnumerator(
      catalog: catalog,
      preferences: preferences,
      containerIdentifier: containerItemIdentifier
    )
  }

  public func performAction(
    identifier actionIdentifier: NSFileProviderExtensionActionIdentifier,
    onItemsWithIdentifiers itemIdentifiers: [NSFileProviderItemIdentifier],
    completionHandler: @escaping ((any Error)?) -> Void
  ) -> Progress {
    let progress = Progress()
    let actionCompletion = ActionCompletionBox(completionHandler)
    progress.cancellationHandler = {
      actionCompletion.call(userCancelledError())
    }
    let pinned: Bool
    switch actionIdentifier {
    case FixtureCustomActions.keepDownloaded:
      pinned = true
    case FixtureCustomActions.unkeepDownloaded:
      pinned = false
    default:
      actionCompletion.call(unsupportedOperationError())
      return progress
    }

    do {
      for identifier in itemIdentifiers {
        guard try catalog.item(for: identifier.rawValue).kind == .file else {
          throw FixtureCatalogError.notAFile
        }
      }
      guard let preferences else {
        throw DownloadPreferenceStoreError.unavailable(underlying: preferenceStoreError)
      }
      try preferences.setPinned(pinned, for: itemIdentifiers.map(\.rawValue))
    } catch {
      actionCompletion.call(error)
      return progress
    }

    guard !progress.isCancelled else {
      return progress
    }

    signalChange(.workingSet) { [weak self] error in
      guard !progress.isCancelled else {
        return
      }
      guard let self else {
        actionCompletion.call(providerNotFoundError())
        return
      }
      if let error {
        actionCompletion.call(error)
        return
      }
      guard pinned else {
        actionCompletion.call(nil)
        return
      }
      self.requestDownloads(
        identifiers: itemIdentifiers,
        nextIndex: 0,
        firstError: nil,
        progress: progress,
        completion: actionCompletion
      )
    }
    return progress
  }

  private func requestDownloads(
    identifiers: [NSFileProviderItemIdentifier],
    nextIndex: Int,
    firstError: (any Error)?,
    progress: Progress,
    completion: ActionCompletionBox
  ) {
    guard !progress.isCancelled else {
      return
    }
    guard nextIndex < identifiers.count else {
      completion.call(firstError)
      return
    }

    requestDownload(identifiers[nextIndex]) { [weak self] error in
      guard !progress.isCancelled else {
        return
      }
      guard let self else {
        completion.call(firstError ?? providerNotFoundError())
        return
      }
      self.requestDownloads(
        identifiers: identifiers,
        nextIndex: nextIndex + 1,
        firstError: firstError ?? error,
        progress: progress,
        completion: completion
      )
    }
  }

  private func makeItem(fixture: FixtureItem) -> FixtureFileProviderItem {
    let protectedFromRelease: Bool
    if let versioned = catalog as? VersionedLoopbackCatalog {
      protectedFromRelease = !versioned.canSafelyEvict(identifier: fixture.identifier)
    } else {
      protectedFromRelease = false
    }
    return FixtureFileProviderItem(
      fixture: fixture,
      isPinned: protectedFromRelease || (preferences?.isPinned(fixture.identifier) ?? false),
      supportsCustomActions: preferences != nil,
      allowsWriting: catalog is VersionedLoopbackCatalog
    )
  }

  private func fixtureError(_ code: NSFileProviderError.Code) -> NSError {
    NSError(domain: NSFileProviderErrorDomain, code: code.rawValue)
  }

  private func unsupportedOperationError() -> NSError {
    NSError(domain: NSCocoaErrorDomain, code: NSFeatureUnsupportedError)
  }
}

private func providerNotFoundError() -> NSError {
  NSError(
    domain: NSFileProviderErrorDomain,
    code: NSFileProviderError.Code.providerNotFound.rawValue
  )
}

private func loadDownloadPreferenceStore() -> (
  preferences: ItemDownloadPreferences?,
  error: (any Error)?
) {
  let groupKey = "NSExtensionFileProviderDocumentGroup"
  guard
    let extensionInfo = Bundle.main.object(forInfoDictionaryKey: "NSExtension")
      as? [String: Any],
    let documentGroupIdentifier = extensionInfo[groupKey] as? String,
    !documentGroupIdentifier.isEmpty
  else {
    let sourceError = NSError(
      domain: DownloadPreferenceStoreError.domain,
      code: NSFileReadNoSuchFileError,
      userInfo: [
        NSLocalizedDescriptionKey:
          "The extension has no NSExtensionFileProviderDocumentGroup identifier."
      ]
    )
    return (nil, sourceError)
  }

  guard
    let containerURL = FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: documentGroupIdentifier
    )
  else {
    let sourceError = NSError(
      domain: DownloadPreferenceStoreError.domain,
      code: NSFileNoSuchFileError,
      userInfo: [
        NSLocalizedDescriptionKey:
          "The File Provider document group container is unavailable for \(documentGroupIdentifier)."
      ]
    )
    return (nil, sourceError)
  }

  do {
    let preferencesURL =
      containerURL
      .appendingPathComponent("File Provider Storage", isDirectory: true)
      .appendingPathComponent("Preferences", isDirectory: true)
      .appendingPathComponent("download-preferences.json")
    return (try ItemDownloadPreferences(fileURL: preferencesURL), nil)
  } catch {
    return (nil, error)
  }
}

private func userCancelledError() -> NSError {
  NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError)
}

private final class ProviderCompletionBox: @unchecked Sendable {
  // FileProvider imports its manager callbacks as sendable while the protocol
  // completion remains a plain escaping callback.
  let call: (any Error?) -> Void

  init(_ call: @escaping (any Error?) -> Void) {
    self.call = call
  }
}

private final class ActionCompletionBox: @unchecked Sendable {
  private let lock = NSLock()
  private var completion: (((any Error)?) -> Void)?

  init(_ completion: @escaping ((any Error)?) -> Void) {
    self.completion = completion
  }

  func call(_ error: any Error?) {
    lock.lock()
    let completion = completion
    self.completion = nil
    lock.unlock()
    completion?(error)
  }
}
