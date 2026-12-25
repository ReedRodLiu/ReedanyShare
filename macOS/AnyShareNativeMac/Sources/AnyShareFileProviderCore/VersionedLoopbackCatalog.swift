import CryptoKit
import Foundation

public enum VersionedLoopbackError: Error, Equatable, Sendable {
  case catalogUnavailable
  case remoteUnavailable
  case publishFailed
  case invalidRelativePath
  case conflict
}

/// File Provider catalog backed by the local loopback helper (`http://127.0.0.1:<port>`).
/// Metadata reads never fetch `.data` blobs; fetched blobs are re-verified against size and
/// SHA-256; writes publish immutable `<record_id>.data`/`.json` pairs while staging OS and
/// editor temporary save files locally without publishing intermediate versions.
public final class VersionedLoopbackCatalog: CatalogProviding {
  public static let defaultBaseURL = URL(string: "http://127.0.0.1:18743")!

  private static let tempSegmentNames: Set<String> = [
    ".DS_Store", ".Spotlight-V100", ".fseventsd", ".Trashes", "Thumbs.db", "desktop.ini",
  ]
  private static let tempSuffixes: [String] = [
    ".tmp", ".temp", ".part", ".partial", ".swp", ".swx", ".swpx", ".bak", ".crdownload",
  ]

  private let baseURL: URL
  private let session: URLSession
  private let timeoutSeconds: TimeInterval
  private let lock = NSLock()
  private var pendingDirs: [String: FixtureItem] = [:]
  private var pendingTempFiles: [String: (item: FixtureItem, data: Data)] = [:]
  private var protectedPaths: [String: String] = [:]
  private var lastErrorStage: [String: String] = [:]

  public init(
    baseURL: URL = VersionedLoopbackCatalog.defaultBaseURL,
    session: URLSession? = nil,
    timeoutSeconds: TimeInterval = 30
  ) {
    self.baseURL = baseURL
    self.timeoutSeconds = timeoutSeconds
    if let session {
      self.session = session
    } else {
      let config = URLSessionConfiguration.ephemeral
      config.timeoutIntervalForRequest = timeoutSeconds
      config.timeoutIntervalForResource = timeoutSeconds
      self.session = URLSession(configuration: config)
    }
  }

  public static func isTempSavePath(_ relativePath: String) -> Bool {
    let normalized = relativePath.replacingOccurrences(of: "\\", with: "/")
    let parts = normalized.split(separator: "/").map(String.init)
    guard !parts.isEmpty else { return true }
    for part in parts {
      if tempSegmentNames.contains(part) { return true }
      if part.hasPrefix("._") || part.hasPrefix("~$") || part.hasPrefix(".as-") { return true }
      if part.contains(".sb-") { return true }
    }
    let name = parts[parts.count - 1]
    let lowered = name.lowercased()
    if name.hasSuffix("~") { return true }
    if tempSuffixes.contains(where: { lowered.hasSuffix($0) }) { return true }
    return false
  }

  public func canSafelyEvict(identifier: String) -> Bool {
    if identifier.hasPrefix("versioned.temp.") {
      return false
    }
    lock.lock()
    defer { lock.unlock() }
    return protectedPaths.isEmpty || !protectedPaths.keys.contains(identifier)
  }

  public func isProtectedFromRelease(relativePath: String) -> Bool {
    if Self.isTempSavePath(relativePath) {
      return true
    }
    lock.lock()
    defer { lock.unlock() }
    return protectedPaths.values.contains(relativePath)
  }

  public func diagnosticStates() -> [String: String] {
    lock.lock()
    defer { lock.unlock() }
    var states: [String: String] = [:]
    for (_, entry) in pendingTempFiles {
      states[entry.item.path] = "pending-temp"
    }
    for (key, rel) in protectedPaths {
      states[rel] = lastErrorStage[key] ?? "pending-reconcile"
    }
    return states
  }

  public func markPendingPublish(identifier: String, relativePath: String, stage: String) {
    lock.lock()
    protectedPaths[identifier] = relativePath
    lastErrorStage[identifier] = stage
    lock.unlock()
  }

  public func clearPendingPublish(identifier: String) {
    lock.lock()
    protectedPaths.removeValue(forKey: identifier)
    lastErrorStage.removeValue(forKey: identifier)
    lock.unlock()
  }

  public func catalogRevision() -> String {
    guard let snapshot = try? catalogSnapshot() else {
      return "unavailable"
    }
    return snapshot.revision
  }

  /// Returns the catalog items and their content revision from one loopback HTTP request.
  /// File Provider invokes `enumerateItems`/`enumerateChanges` and `currentSyncAnchor` within
  /// a short XPC deadline; sharing one snapshot avoids multiplying helper catalog latency.
  public func catalogSnapshot() throws -> (catalog: VersionedCatalog, revision: String) {
    let data = try requestData(method: "GET", path: "catalog", errorType: .catalogUnavailable)
    let catalog = try versionedCatalog(from: data)
    let revision = SHA256.hash(data: data).prefix(8).map { String(format: "%02x", $0) }.joined()
    return (catalog, revision)
  }

  private func loadCatalog() throws -> VersionedCatalog {
    let data = try requestData(method: "GET", path: "catalog", errorType: .catalogUnavailable)
    return try versionedCatalog(from: data)
  }

  private func versionedCatalog(from data: Data) throws -> VersionedCatalog {
    try VersionedCatalog(snapshotData: data) { [weak self] entry in
      guard let self else {
        throw VersionedLoopbackError.remoteUnavailable
      }
      return try self.requestData(
        method: "GET",
        path: "blob/\(entry.recordID)",
        errorType: .remoteUnavailable
      )
    }
  }

  private func requestData(
    method: String,
    path: String,
    queryItems: [URLQueryItem] = [],
    body: Data? = nil,
    errorType: VersionedLoopbackError
  ) throws -> Data {
    guard let rawURL = URL(string: path, relativeTo: baseURL)?.absoluteURL,
      var components = URLComponents(url: rawURL, resolvingAgainstBaseURL: false)
    else {
      throw errorType
    }
    if !queryItems.isEmpty {
      components.queryItems = queryItems
    }
    guard let url = components.url else {
      throw errorType
    }
    var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
    request.httpMethod = method
    request.httpBody = body
    request.timeoutInterval = timeoutSeconds

    let semaphore = DispatchSemaphore(value: 0)
    final class ResponseBox: @unchecked Sendable {
      var data: Data?
      var statusCode: Int?
      var error: Error?
    }
    let box = ResponseBox()
    let task = session.dataTask(with: request) { data, response, error in
      box.data = data
      box.statusCode = (response as? HTTPURLResponse)?.statusCode
      box.error = error
      semaphore.signal()
    }
    task.resume()
    guard semaphore.wait(timeout: .now() + timeoutSeconds + 1) == .success else {
      task.cancel()
      throw errorType
    }
    guard box.error == nil, let status = box.statusCode else {
      throw errorType
    }
    if status == 409 {
      throw VersionedLoopbackError.conflict
    }
    if status == 400 {
      throw VersionedLoopbackError.invalidRelativePath
    }
    guard status == 200, let data = box.data else {
      throw errorType
    }
    return data
  }

  private func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  private func resolveRelativePath(parentIdentifier: String?, filename: String) throws -> String {
    guard !filename.isEmpty,
      !filename.contains("/"),
      !filename.contains("\\"),
      filename != ".",
      filename != ".."
    else {
      throw VersionedLoopbackError.invalidRelativePath
    }
    guard let parentIdentifier else {
      return filename
    }
    let parent = try item(for: parentIdentifier)
    guard parent.kind == .directory else {
      throw VersionedLoopbackError.invalidRelativePath
    }
    return "\(parent.path)/\(filename)"
  }

  private func publish(
    relativePath: String,
    data: Data,
    parentRecordID: String?
  ) throws -> VersionCatalogEntry {
    guard !Self.isTempSavePath(relativePath) else {
      throw VersionedLoopbackError.invalidRelativePath
    }
    var query = [URLQueryItem(name: "path", value: relativePath)]
    if let parentRecordID {
      query.append(URLQueryItem(name: "parent", value: parentRecordID))
    }
    let responseData = try requestData(
      method: "POST",
      path: "publish",
      queryItems: query,
      body: data,
      errorType: .publishFailed
    )
    let entry = try JSONDecoder().decode(VersionCatalogEntry.self, from: responseData)
    let expectedHash = sha256Hex(data)
    guard entry.size == data.count, entry.sha256 == expectedHash, entry.relativePath == relativePath else {
      throw VersionedCatalogError.integrityMismatch
    }
    return entry
  }

  private func fixtureItem(from entry: VersionCatalogEntry, parentIdentifier: String?) -> FixtureItem {
    let filename = entry.relativePath.split(separator: "/").last.map(String.init) ?? entry.relativePath
    return FixtureItem(
      identifier: VersionedCatalog.fileIdentifier(for: entry),
      parentIdentifier: parentIdentifier,
      filename: filename,
      path: entry.relativePath,
      kind: .file,
      documentSize: entry.size,
      contentVersion: "sha256:\(entry.sha256)"
    )
  }

  private func headEntry(forRelativePath relativePath: String, in catalog: VersionedCatalog) -> VersionCatalogEntry? {
    guard let existing = (try? catalog.files())?.first(where: { $0.path == relativePath }) else {
      return nil
    }
    return try? catalog.entry(for: existing.identifier)
  }

  public func createItem(
    parentIdentifier: String?,
    filename: String,
    isDirectory: Bool,
    data: Data
  ) throws -> FixtureItem {
    let relativePath = try resolveRelativePath(parentIdentifier: parentIdentifier, filename: filename)
    if isDirectory {
      let dirID = VersionedCatalog.directoryIdentifier(for: relativePath)
      let dirItem = FixtureItem(
        identifier: dirID,
        parentIdentifier: parentIdentifier,
        filename: filename,
        path: relativePath,
        kind: .directory
      )
      lock.lock()
      pendingDirs[dirID] = dirItem
      lock.unlock()
      return dirItem
    }

    if Self.isTempSavePath(relativePath) {
      let tempID = "versioned.temp.\(UUID().uuidString)"
      let tempItem = FixtureItem(
        identifier: tempID,
        parentIdentifier: parentIdentifier,
        filename: filename,
        path: relativePath,
        kind: .file,
        documentSize: data.count,
        contentVersion: "temp:\(sha256Hex(data))"
      )
      lock.lock()
      pendingTempFiles[tempID] = (tempItem, data)
      lock.unlock()
      return tempItem
    }

    let catalog = try loadCatalog()
    let existingHead = headEntry(forRelativePath: relativePath, in: catalog)
    let pendingKey = "pending:\(relativePath)"
    markPendingPublish(identifier: pendingKey, relativePath: relativePath, stage: "pending-upload")
    do {
      let entry = try publish(
        relativePath: relativePath,
        data: data,
        parentRecordID: existingHead?.recordID
      )
      clearPendingPublish(identifier: pendingKey)
      return fixtureItem(from: entry, parentIdentifier: parentIdentifier)
    } catch VersionedLoopbackError.conflict {
      markPendingPublish(identifier: pendingKey, relativePath: relativePath, stage: "conflict")
      throw VersionedLoopbackError.conflict
    } catch {
      markPendingPublish(identifier: pendingKey, relativePath: relativePath, stage: "pending-reconcile")
      throw error
    }
  }

  public func modifyItem(
    identifier: String,
    parentIdentifier: String?,
    filename: String?,
    newContents: Data?
  ) throws -> FixtureItem {
    lock.lock()
    let tempState = pendingTempFiles[identifier]
    lock.unlock()

    if let tempState {
      let targetParent = parentIdentifier ?? tempState.item.parentIdentifier
      let targetName = filename ?? tempState.item.filename
      let finalData = newContents ?? tempState.data
      let targetPath = try resolveRelativePath(parentIdentifier: targetParent, filename: targetName)

      if Self.isTempSavePath(targetPath) {
        let updated = FixtureItem(
          identifier: identifier,
          parentIdentifier: targetParent,
          filename: targetName,
          path: targetPath,
          kind: .file,
          documentSize: finalData.count,
          contentVersion: "temp:\(sha256Hex(finalData))"
        )
        lock.lock()
        pendingTempFiles[identifier] = (updated, finalData)
        lock.unlock()
        return updated
      }

      // Atomic temp-file rename onto a real logical path publishes final bytes once.
      let catalog = try loadCatalog()
      let existingHead = headEntry(forRelativePath: targetPath, in: catalog)
      let entry = try publish(
        relativePath: targetPath,
        data: finalData,
        parentRecordID: existingHead?.recordID
      )
      lock.lock()
      pendingTempFiles.removeValue(forKey: identifier)
      lock.unlock()
      return fixtureItem(from: entry, parentIdentifier: targetParent)
    }

    let catalog = try loadCatalog()
    let current = try catalog.item(for: identifier)
    guard current.kind == .file else {
      throw VersionedCatalogError.notAFile
    }
    guard let newContents else {
      return current
    }
    let currentEntry = try catalog.entry(for: identifier)
    markPendingPublish(identifier: identifier, relativePath: currentEntry.relativePath, stage: "pending-upload")
    do {
      let entry = try publish(
        relativePath: currentEntry.relativePath,
        data: newContents,
        parentRecordID: currentEntry.recordID
      )
      clearPendingPublish(identifier: identifier)
      return fixtureItem(from: entry, parentIdentifier: current.parentIdentifier)
    } catch VersionedLoopbackError.conflict {
      markPendingPublish(identifier: identifier, relativePath: currentEntry.relativePath, stage: "conflict")
      throw VersionedLoopbackError.conflict
    } catch {
      markPendingPublish(identifier: identifier, relativePath: currentEntry.relativePath, stage: "pending-reconcile")
      throw error
    }
  }

  public func deleteTempItem(identifier: String) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    if pendingTempFiles.removeValue(forKey: identifier) != nil {
      return true
    }
    return false
  }

  public func children(of parentIdentifier: String?) throws -> [FixtureItem] {
    var result = try loadCatalog().children(of: parentIdentifier)
    var seen = Set(result.map(\.identifier))
    lock.lock()
    let extraDirs = pendingDirs.values.filter { $0.parentIdentifier == parentIdentifier }
    let extraTemps = pendingTempFiles.values.map(\.item).filter { $0.parentIdentifier == parentIdentifier }
    lock.unlock()
    for item in extraDirs where seen.insert(item.identifier).inserted {
      result.append(item)
    }
    for item in extraTemps where seen.insert(item.identifier).inserted {
      result.append(item)
    }
    return result
  }

  public func files() throws -> [FixtureItem] {
    try loadCatalog().files()
  }

  public func item(for identifier: String) throws -> FixtureItem {
    lock.lock()
    if let dir = pendingDirs[identifier] {
      lock.unlock()
      return dir
    }
    if let temp = pendingTempFiles[identifier] {
      lock.unlock()
      return temp.item
    }
    lock.unlock()
    return try loadCatalog().item(for: identifier)
  }

  public func writeContents(for identifier: String, to directory: URL) throws -> URL {
    lock.lock()
    let tempState = pendingTempFiles[identifier]
    lock.unlock()
    if let tempState {
      let dest = directory.appendingPathComponent(UUID().uuidString)
      try tempState.data.write(to: dest, options: .atomic)
      return dest
    }
    return try loadCatalog().writeVerifiedContents(for: identifier, to: directory)
  }
}
