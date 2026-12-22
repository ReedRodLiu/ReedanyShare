import Foundation

enum DownloadPreferenceStoreError {
  static let domain = "com.reedrodliu.anyshare.native-macos.download-preferences"
  static let unavailableCode = 1

  static func unavailable(underlying: (any Error)?) -> NSError {
    var userInfo: [String: Any] = [
      NSLocalizedDescriptionKey:
        "Keep Downloaded actions are unavailable because the extension could not open its preference store."
    ]
    if let underlying {
      userInfo[NSLocalizedFailureReasonErrorKey] = underlying.localizedDescription
      userInfo[NSUnderlyingErrorKey] = underlying
    }
    return NSError(domain: domain, code: unavailableCode, userInfo: userInfo)
  }
}

public final class ItemDownloadPreferences {
  private struct State: Codable {
    var revision: Int
    var pinnedIdentifiers: [String]
  }

  private let fileURL: URL
  private let lock = NSLock()
  private var state: State

  public init(fileURL: URL) throws {
    self.fileURL = fileURL
    try FileManager.default.createDirectory(
      at: fileURL.deletingLastPathComponent(),
      withIntermediateDirectories: true
    )
    if FileManager.default.fileExists(atPath: fileURL.path) {
      let data = try Data(contentsOf: fileURL)
      self.state = try JSONDecoder().decode(State.self, from: data)
    } else {
      self.state = State(revision: 0, pinnedIdentifiers: [])
    }
    try Self.write(state, to: fileURL)
  }

  public var revision: Int {
    lock.lock()
    defer { lock.unlock() }
    return state.revision
  }

  public func isPinned(_ identifier: String) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    return state.pinnedIdentifiers.contains(identifier)
  }

  public func setPinned(_ pinned: Bool, for identifiers: [String]) throws {
    lock.lock()
    defer { lock.unlock() }

    var updatedIdentifiers = Set(state.pinnedIdentifiers)
    for identifier in identifiers {
      if pinned {
        updatedIdentifiers.insert(identifier)
      } else {
        updatedIdentifiers.remove(identifier)
      }
    }
    guard updatedIdentifiers != Set(state.pinnedIdentifiers) else {
      return
    }

    let updatedState = State(
      revision: state.revision + 1,
      pinnedIdentifiers: updatedIdentifiers.sorted()
    )
    try Self.write(updatedState, to: fileURL)
    state = updatedState
  }

  private static func write(_ state: State, to fileURL: URL) throws {
    let data = try JSONEncoder().encode(state)
    try data.write(to: fileURL, options: .atomic)
  }
}
