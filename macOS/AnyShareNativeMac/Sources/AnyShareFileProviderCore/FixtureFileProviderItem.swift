import FileProvider
import Foundation
import UniformTypeIdentifiers

public final class FixtureFileProviderItem: NSObject, NSFileProviderItem {
  public let fixture: FixtureItem
  private let isPinned: Bool
  private let supportsCustomActions: Bool
  private let allowsWriting: Bool

  public init(
    fixture: FixtureItem,
    isPinned: Bool = false,
    supportsCustomActions: Bool = false,
    allowsWriting: Bool = false
  ) {
    self.fixture = fixture
    self.isPinned = isPinned
    self.supportsCustomActions = supportsCustomActions
    self.allowsWriting = allowsWriting
    super.init()
  }

  public var itemIdentifier: NSFileProviderItemIdentifier {
    NSFileProviderItemIdentifier(rawValue: fixture.identifier)
  }

  public var parentItemIdentifier: NSFileProviderItemIdentifier {
    guard let parentIdentifier = fixture.parentIdentifier else {
      return .rootContainer
    }
    return NSFileProviderItemIdentifier(rawValue: parentIdentifier)
  }

  public var filename: String {
    fixture.filename
  }

  public var contentType: UTType {
    guard fixture.kind == .file else {
      return .folder
    }
    switch URL(fileURLWithPath: fixture.filename).pathExtension.lowercased() {
    case "txt":
      return .plainText
    case "json":
      return .json
    default:
      return .data
    }
  }

  public var documentSize: NSNumber? {
    fixture.documentSize.map(NSNumber.init(value:))
  }

  public var capabilities: NSFileProviderItemCapabilities {
    if !allowsWriting {
      return fixture.kind == .directory ? [.allowsContentEnumerating] : [.allowsReading]
    }
    if fixture.kind == .directory {
      return [.allowsContentEnumerating, .allowsAddingSubItems]
    }
    if fixture.identifier.hasPrefix("versioned.temp.") {
      return [.allowsReading, .allowsWriting, .allowsRenaming, .allowsDeleting]
    }
    return [.allowsReading, .allowsWriting]
  }

  public var itemVersion: NSFileProviderItemVersion {
    let writeSuffix = allowsWriting ? ":rw" : ""
    let metadataVersion =
      isPinned
      ? "metadata:\(fixture.path):keepDownloaded:true\(writeSuffix)"
      : "metadata:\(fixture.path)\(writeSuffix)"
    return NSFileProviderItemVersion(
      contentVersion: Data((fixture.contentVersion ?? "directory").utf8),
      metadataVersion: Data(metadataVersion.utf8)
    )
  }

  public var contentPolicy: NSFileProviderContentPolicy {
    isPinned ? .downloadEagerlyAndKeepDownloaded : .downloadLazily
  }

  public var userInfo: [AnyHashable: Any]? {
    guard fixture.kind == .file, supportsCustomActions else {
      return nil
    }
    return [
      FixtureCustomActions.supportsKeepDownloadedUserInfoKey: true,
      FixtureCustomActions.keepDownloadedUserInfoKey: isPinned,
    ]
  }
}
