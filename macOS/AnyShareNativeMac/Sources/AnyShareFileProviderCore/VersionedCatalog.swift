import CryptoKit
import Foundation

public let versionCatalogSchema = "anyshare-version-catalog-v1"

public struct VersionCatalogEntry: Decodable, Equatable, Sendable {
  public let recordID: String
  public let relativePath: String
  public let parentRecordID: String?
  public let sha256: String
  public let size: Int
  public let recordName: String
  public let contentName: String

  enum CodingKeys: String, CodingKey {
    case recordID = "record_id"
    case relativePath = "relative_path"
    case parentRecordID = "parent_record_id"
    case sha256
    case size
    case recordName = "record_name"
    case contentName = "content_name"
  }

  public init(
    recordID: String,
    relativePath: String,
    parentRecordID: String?,
    sha256: String,
    size: Int,
    recordName: String,
    contentName: String
  ) {
    self.recordID = recordID
    self.relativePath = relativePath
    self.parentRecordID = parentRecordID
    self.sha256 = sha256
    self.size = size
    self.recordName = recordName
    self.contentName = contentName
  }
}

public struct VersionCatalogConflict: Decodable, Equatable, Sendable {
  public let relativePath: String
  public let headRecordIDs: [String]

  enum CodingKeys: String, CodingKey {
    case relativePath = "relative_path"
    case headRecordIDs = "head_record_ids"
  }

  public init(relativePath: String, headRecordIDs: [String]) {
    self.relativePath = relativePath
    self.headRecordIDs = headRecordIDs
  }
}

public struct VersionCatalogSnapshot: Decodable, Equatable, Sendable {
  public let schema: String
  public let entries: [VersionCatalogEntry]
  public let conflicts: [VersionCatalogConflict]

  public init(
    schema: String,
    entries: [VersionCatalogEntry],
    conflicts: [VersionCatalogConflict]
  ) {
    self.schema = schema
    self.entries = entries
    self.conflicts = conflicts
  }
}

public enum VersionedCatalogError: Error, Equatable, Sendable {
  case unsupportedSchema(String)
  case invalidDigest(String)
  case invalidSize(Int)
  case unsafeRelativePath(String)
  case caseInsensitiveCollision(String)
  case noSuchItem
  case notAFile
  case integrityMismatch
}

public final class VersionedCatalog: CatalogProviding {
  public typealias ContentProvider = (VersionCatalogEntry) throws -> Data

  public let conflicts: [VersionCatalogConflict]
  private let items: [FixtureItem]
  private let entriesByIdentifier: [String: VersionCatalogEntry]
  private let contentProvider: ContentProvider

  public static func parseSnapshot(from data: Data) throws -> VersionCatalogSnapshot {
    let snapshot = try JSONDecoder().decode(VersionCatalogSnapshot.self, from: data)
    guard snapshot.schema == versionCatalogSchema else {
      throw VersionedCatalogError.unsupportedSchema(snapshot.schema)
    }
    var seenFoldedPaths: [String: String] = [:]
    for entry in snapshot.entries {
      try validateDigest(entry.recordID)
      try validateDigest(entry.sha256)
      if let parent = entry.parentRecordID {
        try validateDigest(parent)
      }
      guard entry.size >= 0 else {
        throw VersionedCatalogError.invalidSize(entry.size)
      }
      try validateRelativePath(entry.relativePath)
      let folded = entry.relativePath.lowercased()
      if let prior = seenFoldedPaths[folded], prior != entry.relativePath {
        throw VersionedCatalogError.caseInsensitiveCollision(entry.relativePath)
      }
      seenFoldedPaths[folded] = entry.relativePath
    }
    for conflict in snapshot.conflicts {
      try validateRelativePath(conflict.relativePath)
      for headID in conflict.headRecordIDs {
        try validateDigest(headID)
      }
    }
    return snapshot
  }

  public convenience init(
    snapshotData: Data,
    contentProvider: @escaping ContentProvider
  ) throws {
    let snapshot = try Self.parseSnapshot(from: snapshotData)
    self.init(snapshot: snapshot, contentProvider: contentProvider)
  }

  public init(
    snapshot: VersionCatalogSnapshot,
    contentProvider: @escaping ContentProvider
  ) {
    self.conflicts = snapshot.conflicts
    self.contentProvider = contentProvider

    var directories: [String: FixtureItem] = [:]
    var builtItems: [FixtureItem] = []
    var entryMap: [String: VersionCatalogEntry] = [:]

    let sortedEntries = snapshot.entries.sorted { $0.relativePath < $1.relativePath }
    for entry in sortedEntries {
      let components = entry.relativePath.split(separator: "/").map(String.init)
      var currentPath = ""
      var parentIdentifier: String? = nil

      if components.count > 1 {
        for component in components.dropLast() {
          currentPath = currentPath.isEmpty ? component : "\(currentPath)/\(component)"
          let directoryID = Self.directoryIdentifier(for: currentPath)
          if directories[currentPath] == nil {
            let dirItem = FixtureItem(
              identifier: directoryID,
              parentIdentifier: parentIdentifier,
              filename: component,
              path: currentPath,
              kind: .directory
            )
            directories[currentPath] = dirItem
            builtItems.append(dirItem)
          }
          parentIdentifier = directoryID
        }
      }

      let filename = components.last ?? entry.relativePath
      let fileID = Self.fileIdentifier(for: entry)
      builtItems.append(
        FixtureItem(
          identifier: fileID,
          parentIdentifier: parentIdentifier,
          filename: filename,
          path: entry.relativePath,
          kind: .file,
          documentSize: entry.size,
          contentVersion: "sha256:\(entry.sha256)"
        )
      )
      entryMap[fileID] = entry
    }

    self.items = builtItems
    self.entriesByIdentifier = entryMap
  }

  public static func directoryIdentifier(for relativePath: String) -> String {
    "versioned.dir.\(relativePath)"
  }

  public static func fileIdentifier(for entry: VersionCatalogEntry) -> String {
    "versioned.file.\(entry.recordID)"
  }

  public func children(of parentIdentifier: String?) throws -> [FixtureItem] {
    items.filter { $0.parentIdentifier == parentIdentifier }
  }

  public func files() throws -> [FixtureItem] {
    items.filter { $0.kind == .file }
  }

  public func item(for identifier: String) throws -> FixtureItem {
    guard let item = items.first(where: { $0.identifier == identifier }) else {
      throw VersionedCatalogError.noSuchItem
    }
    return item
  }

  public func entry(for identifier: String) throws -> VersionCatalogEntry {
    guard let entry = entriesByIdentifier[identifier] else {
      throw VersionedCatalogError.notAFile
    }
    return entry
  }

  /// Fetch and strictly verify size + SHA-256 before returning bytes to File Provider.
  public func verifiedContents(for identifier: String) throws -> Data {
    let item = try item(for: identifier)
    guard item.kind == .file, let entry = entriesByIdentifier[identifier] else {
      throw VersionedCatalogError.notAFile
    }
    let data = try contentProvider(entry)
    guard data.count == entry.size else {
      throw VersionedCatalogError.integrityMismatch
    }
    let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    guard digest == entry.sha256 else {
      throw VersionedCatalogError.integrityMismatch
    }
    return data
  }

  public func writeContents(for identifier: String, to directory: URL) throws -> URL {
    try writeVerifiedContents(for: identifier, to: directory)
  }

  public func writeVerifiedContents(for identifier: String, to directory: URL) throws -> URL {
    let item = try item(for: identifier)
    let data = try verifiedContents(for: identifier)
    let pathExtension = URL(fileURLWithPath: item.filename).pathExtension
    let targetName =
      pathExtension.isEmpty
      ? UUID().uuidString
      : "\(UUID().uuidString).\(pathExtension)"
    let targetURL = directory.appendingPathComponent(targetName)
    let temporaryURL = directory.appendingPathComponent(".\(UUID().uuidString).tmp")
    do {
      try data.write(to: temporaryURL, options: .atomic)
      try FileManager.default.moveItem(at: temporaryURL, to: targetURL)
    } catch {
      try? FileManager.default.removeItem(at: temporaryURL)
      throw error
    }
    return targetURL
  }

  private static func validateDigest(_ value: String) throws {
    guard value.count == 64,
      value.utf8.allSatisfy({ byte in
        (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
      })
    else {
      throw VersionedCatalogError.invalidDigest(value)
    }
  }

  private static func validateRelativePath(_ path: String) throws {
    guard !path.isEmpty,
      !path.hasPrefix("/"),
      !path.hasSuffix("/"),
      !path.contains("\\"),
      !path.utf8.contains(where: { $0 == 0 || $0 < 0x20 })
    else {
      throw VersionedCatalogError.unsafeRelativePath(path)
    }
    let parts = path.split(separator: "/", omittingEmptySubsequences: false)
    for part in parts {
      guard !part.isEmpty, part != ".", part != ".." else {
        throw VersionedCatalogError.unsafeRelativePath(path)
      }
    }
  }
}
