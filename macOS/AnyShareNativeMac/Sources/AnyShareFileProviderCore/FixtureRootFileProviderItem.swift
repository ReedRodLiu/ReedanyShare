import FileProvider
import Foundation
import UniformTypeIdentifiers

public final class FixtureRootFileProviderItem: NSObject, NSFileProviderItem {
  private let allowsWriting: Bool

  public init(allowsWriting: Bool = false) {
    self.allowsWriting = allowsWriting
    super.init()
  }

  public var itemIdentifier: NSFileProviderItemIdentifier {
    .rootContainer
  }

  public var parentItemIdentifier: NSFileProviderItemIdentifier {
    .rootContainer
  }

  public var filename: String {
    allowsWriting ? "AnyShare Versioned Live" : "AnyShare Native Test"
  }

  public var contentType: UTType {
    .folder
  }

  public var capabilities: NSFileProviderItemCapabilities {
    allowsWriting
      ? [.allowsContentEnumerating, .allowsAddingSubItems]
      : [.allowsContentEnumerating]
  }

  public var itemVersion: NSFileProviderItemVersion {
    let version = allowsWriting ? "versioned-root-v2" : "synthetic-root-v1"
    return NSFileProviderItemVersion(
      contentVersion: Data(version.utf8),
      metadataVersion: Data(version.utf8)
    )
  }

  public var contentPolicy: NSFileProviderContentPolicy {
    .downloadLazily
  }
}
