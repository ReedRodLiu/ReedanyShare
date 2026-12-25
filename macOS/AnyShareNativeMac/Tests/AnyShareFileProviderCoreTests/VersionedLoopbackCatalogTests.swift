import CryptoKit
import FileProvider
import Foundation
import XCTest

@testable import AnyShareFileProviderCore

private final class StubLoopbackURLProtocol: URLProtocol {
  nonisolated(unsafe) static var handler: ((URLRequest) throws -> (Int, Data))?

  override class func canInit(with request: URLRequest) -> Bool { true }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  override func startLoading() {
    guard let handler = Self.handler else {
      client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
      return
    }
    do {
      let (statusCode, data) = try handler(request)
      let response = HTTPURLResponse(
        url: request.url!,
        statusCode: statusCode,
        httpVersion: "HTTP/1.1",
        headerFields: nil
      )!
      client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
      client?.urlProtocol(self, didLoad: data)
      client?.urlProtocolDidFinishLoading(self)
    } catch {
      client?.urlProtocol(self, didFailWithError: error)
    }
  }

  override func stopLoading() {}
}

private func readBody(_ request: URLRequest) -> Data {
  if let body = request.httpBody {
    return body
  }
  guard let stream = request.httpBodyStream else {
    return Data()
  }
  stream.open()
  defer { stream.close() }
  var result = Data()
  let bufferSize = 4096
  let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: bufferSize)
  defer { buffer.deallocate() }
  while stream.hasBytesAvailable {
    let read = stream.read(buffer, maxLength: bufferSize)
    if read <= 0 { break }
    result.append(buffer, count: read)
  }
  return result
}

final class VersionedLoopbackCatalogTests: XCTestCase {
  private func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  private func makeStubSession() -> URLSession {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [StubLoopbackURLProtocol.self]
    return URLSession(configuration: config)
  }

  private func entryJSON(recordID: String, path: String, parent: String?, payload: Data) -> String {
    let parentLiteral = parent.map { "\"\($0)\"" } ?? "null"
    return """
      {
        "record_id": "\(recordID)",
        "relative_path": "\(path)",
        "parent_record_id": \(parentLiteral),
        "sha256": "\(sha256Hex(payload))",
        "size": \(payload.count),
        "record_name": "\(recordID).json",
        "content_name": "\(recordID).data"
      }
      """
  }

  private func snapshotJSON(entries: [String]) -> Data {
    Data("""
      {
        "schema": "anyshare-version-catalog-v1",
        "entries": [\(entries.joined(separator: ","))],
        "conflicts": []
      }
      """.utf8)
  }

  override func tearDown() {
    StubLoopbackURLProtocol.handler = nil
    super.tearDown()
  }

  func testListingSkipsBlobFetchAndOpenVerifiesPayload() throws {
    let outDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("as-loopback-test-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: outDir) }

    let payload = Data("loopback-verified-v2".utf8)
    let recordID = sha256Hex(Data("rec-loopback".utf8))
    let catalogData = snapshotJSON(entries: [
      entryJSON(recordID: recordID, path: "项目/报告.docx", parent: nil, payload: payload)
    ])
    var blobRequests = 0

    StubLoopbackURLProtocol.handler = { request in
      let path = request.url?.path ?? ""
      if path == "/catalog" { return (200, catalogData) }
      if path == "/blob/\(recordID)" {
        blobRequests += 1
        return (200, payload)
      }
      return (404, Data())
    }

    let catalog = VersionedLoopbackCatalog(
      baseURL: URL(string: "http://127.0.0.1:18743/")!,
      session: makeStubSession(),
      timeoutSeconds: 3
    )

    let items = try catalog.files()
    XCTAssertEqual(items.count, 1)
    XCTAssertEqual(items[0].path, "项目/报告.docx")
    XCTAssertEqual(blobRequests, 0)

    let written = try catalog.writeContents(for: items[0].identifier, to: outDir)
    XCTAssertEqual(blobRequests, 1)
    XCTAssertEqual(try Data(contentsOf: written), payload)
  }

  func testOfflineOrBadBlobFailsWithoutWritingOutput() throws {
    let outDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("as-loopback-err-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: outDir) }

    let payload = Data("expected-bytes".utf8)
    let recordID = sha256Hex(Data("rec-err".utf8))
    let catalogData = snapshotJSON(entries: [
      entryJSON(recordID: recordID, path: "docs/offline.txt", parent: nil, payload: payload)
    ])

    StubLoopbackURLProtocol.handler = { request in
      if request.url?.path == "/catalog" { return (200, catalogData) }
      return (503, Data("ConnectionError".utf8))
    }

    let catalog = VersionedLoopbackCatalog(
      baseURL: URL(string: "http://127.0.0.1:18743/")!,
      session: makeStubSession(),
      timeoutSeconds: 2
    )
    let item = try XCTUnwrap(try catalog.files().first)

    XCTAssertThrowsError(try catalog.writeContents(for: item.identifier, to: outDir)) { error in
      XCTAssertEqual(error as? VersionedLoopbackError, .remoteUnavailable)
    }
    XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: outDir.path).isEmpty)

    StubLoopbackURLProtocol.handler = { request in
      if request.url?.path == "/catalog" { return (200, catalogData) }
      return (200, Data("corrupted-data".utf8))
    }
    XCTAssertThrowsError(try catalog.writeContents(for: item.identifier, to: outDir)) { error in
      XCTAssertEqual(error as? VersionedCatalogError, .integrityMismatch)
    }
    XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: outDir.path).isEmpty)
  }

  func testAtomicTempSavePublishesOnlyFinalTargetAndUpdateSendsParent() throws {
    var publishedCalls: [(path: String, parent: String?, bytes: Data)] = []
    var currentEntries: [String] = []
    var currentRecordID = ""

    StubLoopbackURLProtocol.handler = { request in
      let path = request.url?.path ?? ""
      if path == "/catalog" {
        return (200, self.snapshotJSON(entries: currentEntries))
      }
      if path == "/publish" {
        let components = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)
        let rel = components?.queryItems?.first(where: { $0.name == "path" })?.value ?? ""
        let parent = components?.queryItems?.first(where: { $0.name == "parent" })?.value
        let body = readBody(request)
        publishedCalls.append((rel, parent, body))
        let recID = self.sha256Hex(Data("\(rel)|\(parent ?? "nil")|\(self.sha256Hex(body))".utf8))
        let json = self.entryJSON(recordID: recID, path: rel, parent: parent, payload: body)
        currentEntries = [json]
        currentRecordID = recID
        return (200, Data(json.utf8))
      }
      return (404, Data())
    }

    let catalog = VersionedLoopbackCatalog(
      baseURL: URL(string: "http://127.0.0.1:18743/")!,
      session: makeStubSession(),
      timeoutSeconds: 3
    )

    let dir = try catalog.createItem(parentIdentifier: nil, filename: "项目", isDirectory: true, data: Data())
    // Temp file staged locally — must NOT call /publish.
    let temp = try catalog.createItem(
      parentIdentifier: dir.identifier,
      filename: "~$报告.docx",
      isDirectory: false,
      data: Data("partial".utf8)
    )
    XCTAssertTrue(publishedCalls.isEmpty)

    // Atomic rename onto real target publishes final bytes once with parent=nil.
    let finalV1 = try catalog.modifyItem(
      identifier: temp.identifier,
      parentIdentifier: dir.identifier,
      filename: "报告.docx",
      newContents: Data("complete-v1".utf8)
    )
    XCTAssertEqual(publishedCalls.count, 1)
    XCTAssertEqual(publishedCalls[0].path, "项目/报告.docx")
    XCTAssertNil(publishedCalls[0].parent)
    XCTAssertEqual(publishedCalls[0].bytes, Data("complete-v1".utf8))
    let v1ID = currentRecordID

    // Subsequent edit on published item sends parent = v1 record_id.
    let finalV2 = try catalog.modifyItem(
      identifier: finalV1.identifier,
      parentIdentifier: nil,
      filename: nil,
      newContents: Data("complete-v2".utf8)
    )
    XCTAssertEqual(publishedCalls.count, 2)
    XCTAssertEqual(publishedCalls[1].parent, v1ID)
    XCTAssertEqual(publishedCalls[1].bytes, Data("complete-v2".utf8))
    XCTAssertEqual(finalV2.contentVersion, "sha256:\(sha256Hex(Data("complete-v2".utf8)))")
    // Real files cannot be deleted; temp cleanup returns true.
    XCTAssertFalse(catalog.deleteTempItem(identifier: finalV2.identifier))
  }

  func testSafeReleaseProtectsTempAndPendingOrFailedPublishes() throws {
    var shouldFailPublish = true
    var currentEntries: [String] = []

    StubLoopbackURLProtocol.handler = { request in
      let path = request.url?.path ?? ""
      if path == "/catalog" {
        return (200, self.snapshotJSON(entries: currentEntries))
      }
      if path == "/publish" {
        if shouldFailPublish {
          return (503, Data("ConnectionError".utf8))
        }
        let body = readBody(request)
        let components = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)
        let rel = components?.queryItems?.first(where: { $0.name == "path" })?.value ?? ""
        let recID = self.sha256Hex(Data("\(rel)|\(self.sha256Hex(body))".utf8))
        let json = self.entryJSON(recordID: recID, path: rel, parent: nil, payload: body)
        currentEntries = [json]
        return (200, Data(json.utf8))
      }
      return (404, Data())
    }

    let catalog = VersionedLoopbackCatalog(
      baseURL: URL(string: "http://127.0.0.1:18743/")!,
      session: makeStubSession(),
      timeoutSeconds: 2
    )

    // Temp staging file is always protected from release.
    let temp = try catalog.createItem(
      parentIdentifier: nil,
      filename: "~$draft.docx",
      isDirectory: false,
      data: Data("temp".utf8)
    )
    XCTAssertFalse(catalog.canSafelyEvict(identifier: temp.identifier))

    // Failed publish marks target protected and reports pending-reconcile diagnostics.
    XCTAssertThrowsError(
      try catalog.createItem(
        parentIdentifier: nil,
        filename: "report.txt",
        isDirectory: false,
        data: Data("local-only".utf8)
      )
    )
    XCTAssertTrue(catalog.isProtectedFromRelease(relativePath: "report.txt"))
    XCTAssertEqual(catalog.diagnosticStates()["report.txt"], "pending-reconcile")

    // Once retry succeeds, protection clears so normal eviction is allowed again.
    shouldFailPublish = false
    let published = try catalog.createItem(
      parentIdentifier: nil,
      filename: "report.txt",
      isDirectory: false,
      data: Data("local-only".utf8)
    )
    XCTAssertFalse(catalog.isProtectedFromRelease(relativePath: "report.txt"))
    XCTAssertTrue(catalog.canSafelyEvict(identifier: published.identifier))
    XCTAssertNil(catalog.diagnosticStates()["report.txt"])
  }
}

private final class VersionedLoopbackEnumerationObserver: NSObject, NSFileProviderEnumerationObserver {
  private(set) var items: [any NSFileProviderItem] = []
  private(set) var finished = false
  private(set) var error: (any Error)?

  func didEnumerate(_ updatedItems: [any NSFileProviderItem]) {
    items.append(contentsOf: updatedItems)
  }

  func finishEnumerating(upTo nextPage: NSFileProviderPage?) {
    finished = true
  }

  func finishEnumeratingWithError(_ error: any Error) {
    self.error = error
    finished = true
  }
}

private final class RecordingChangeObserverForLoopback: NSObject, NSFileProviderChangeObserver {
  private(set) var updatedItems: [any NSFileProviderItem] = []
  private(set) var deletedIdentifiers: [NSFileProviderItemIdentifier] = []
  private(set) var finalAnchor: NSFileProviderSyncAnchor?
  private(set) var moreComing: Bool?
  private(set) var error: (any Error)?

  func didUpdate(_ updatedItems: [any NSFileProviderItem]) {
    self.updatedItems.append(contentsOf: updatedItems)
  }

  func didDeleteItems(withIdentifiers deletedItemIdentifiers: [NSFileProviderItemIdentifier]) {
    self.deletedIdentifiers.append(contentsOf: deletedItemIdentifiers)
  }

  func finishEnumeratingChanges(upTo syncAnchor: NSFileProviderSyncAnchor, moreComing: Bool) {
    finalAnchor = syncAnchor
    self.moreComing = moreComing
  }

  func finishEnumeratingWithError(_ error: any Error) {
    self.error = error
  }
}

final class VersionedLoopbackGhostDuplicateTests: XCTestCase {
  private func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
  }

  private func makeStubSession() -> URLSession {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [StubLoopbackURLProtocol.self]
    return URLSession(configuration: config)
  }

  private func entryJSON(recordID: String, path: String, parent: String?, payload: Data) -> String {
    let parentLiteral = parent.map { "\"\($0)\"" } ?? "null"
    return """
      {
        "record_id": "\(recordID)",
        "relative_path": "\(path)",
        "parent_record_id": \(parentLiteral),
        "sha256": "\(sha256Hex(payload))",
        "size": \(payload.count),
        "record_name": "\(recordID).json",
        "content_name": "\(recordID).data"
      }
      """
  }

  private func snapshotJSON(entries: [String]) -> Data {
    Data("""
      {
        "schema": "anyshare-version-catalog-v1",
        "entries": [\(entries.joined(separator: ","))],
        "conflicts": []
      }
      """.utf8)
  }

  override func tearDown() {
    StubLoopbackURLProtocol.handler = nil
    super.tearDown()
  }

  func testSameLogicalPathVersionUpdateEmitsDeletionAndConverges() throws {
    var payloads: [String: Data] = [:]
    let v1Payload = Data("ghost-v1".utf8)
    let v1Record = sha256Hex(Data("rec-ghost-v1".utf8))
    payloads[v1Record] = v1Payload
    var currentEntries = [entryJSON(recordID: v1Record, path: "report.txt", parent: nil, payload: v1Payload)]

    StubLoopbackURLProtocol.handler = { request in
      let path = request.url?.path ?? ""
      if path == "/catalog" {
        return (200, self.snapshotJSON(entries: currentEntries))
      }
      if path.hasPrefix("/blob/") {
        let rid = String(path.dropFirst("/blob/".count))
        if let data = payloads[rid] {
          return (200, data)
        }
      }
      return (404, Data())
    }

    let catalog = VersionedLoopbackCatalog(
      baseURL: URL(string: "http://127.0.0.1:18743/")!,
      session: makeStubSession(),
      timeoutSeconds: 3
    )
    let enumerator = FixtureEnumerator(
      catalog: catalog,
      containerIdentifier: .rootContainer
    )

    var initialAnchor: NSFileProviderSyncAnchor?
    enumerator.currentSyncAnchor { initialAnchor = $0 }
    let initialAnchorValue = try XCTUnwrap(initialAnchor)

    let initialObserver = VersionedLoopbackEnumerationObserver()
    enumerator.enumerateItems(for: initialObserver, startingAt: NSFileProviderPage(Data()))
    XCTAssertEqual(initialObserver.items.map(\.filename), ["report.txt"])
    let oldIdentifier = initialObserver.items[0].itemIdentifier.rawValue

    // Remote updates the same logical path to a new record identity.
    let v2Payload = Data("ghost-v2".utf8)
    let v2Record = sha256Hex(Data("rec-ghost-v2".utf8))
    payloads[v2Record] = v2Payload
    currentEntries = [entryJSON(recordID: v2Record, path: "report.txt", parent: nil, payload: v2Payload)]

    let changeObserver = RecordingChangeObserverForLoopback()
    enumerator.enumerateChanges(for: changeObserver, from: initialAnchorValue)

    XCTAssertEqual(changeObserver.deletedIdentifiers.map(\.rawValue), [oldIdentifier])
    XCTAssertEqual(changeObserver.updatedItems.map(\.filename), ["report.txt"])
    let updatedItem = try XCTUnwrap(changeObserver.updatedItems.first as? FixtureFileProviderItem)
    XCTAssertEqual(updatedItem.fixture.identifier, "versioned.file.\(v2Record)")
    XCTAssertEqual(updatedItem.documentSize?.intValue, v2Payload.count)
    XCTAssertEqual(String(data: updatedItem.itemVersion.contentVersion, encoding: .utf8), "sha256:\(sha256Hex(v2Payload))")

    // Obsolete identifier must not resolve or materialize stale content.
    XCTAssertThrowsError(try catalog.item(for: oldIdentifier))
    XCTAssertThrowsError(try catalog.writeContents(for: oldIdentifier, to: FileManager.default.temporaryDirectory))

    // Listing contains exactly one canonical filename.
    let listObserver = VersionedLoopbackEnumerationObserver()
    enumerator.enumerateItems(for: listObserver, startingAt: NSFileProviderPage(Data()))
    XCTAssertEqual(listObserver.items.map(\.filename), ["report.txt"])
    XCTAssertEqual(listObserver.items.count, 1)

    // Current path resolves to latest version.
    let currentIdentifier = listObserver.items[0].itemIdentifier.rawValue
    let outDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: outDir) }
    let written = try catalog.writeContents(for: currentIdentifier, to: outDir)
    XCTAssertEqual(try Data(contentsOf: written), v2Payload)

    // Repeated refresh converges.
    let finalAnchor = try XCTUnwrap(changeObserver.finalAnchor)
    let secondChangeObserver = RecordingChangeObserverForLoopback()
    enumerator.enumerateChanges(for: secondChangeObserver, from: finalAnchor)
    XCTAssertTrue(secondChangeObserver.updatedItems.isEmpty)
    XCTAssertTrue(secondChangeObserver.deletedIdentifiers.isEmpty)
    XCTAssertEqual(secondChangeObserver.finalAnchor, finalAnchor)
  }

  func testMultipleVersionUpdatesBetweenEnumerationsLeaveNoGhost() throws {
    var payloads: [String: Data] = [:]
    let v1Payload = Data("multi-v1".utf8)
    let v1Record = sha256Hex(Data("rec-multi-v1".utf8))
    payloads[v1Record] = v1Payload
    var currentEntries = [entryJSON(recordID: v1Record, path: "docs/readme.txt", parent: nil, payload: v1Payload)]

    StubLoopbackURLProtocol.handler = { request in
      let path = request.url?.path ?? ""
      if path == "/catalog" {
        return (200, self.snapshotJSON(entries: currentEntries))
      }
      if path.hasPrefix("/blob/") {
        let rid = String(path.dropFirst("/blob/".count))
        if let data = payloads[rid] { return (200, data) }
      }
      return (404, Data())
    }

    let catalog = VersionedLoopbackCatalog(
      baseURL: URL(string: "http://127.0.0.1:18743/")!,
      session: makeStubSession(),
      timeoutSeconds: 3
    )
    let enumerator = FixtureEnumerator(
      catalog: catalog,
      containerIdentifier: .workingSet
    )

    var initialAnchor: NSFileProviderSyncAnchor?
    enumerator.currentSyncAnchor { initialAnchor = $0 }
    let initialAnchorValue = try XCTUnwrap(initialAnchor)

    let initialObserver = VersionedLoopbackEnumerationObserver()
    enumerator.enumerateItems(for: initialObserver, startingAt: NSFileProviderPage(Data()))
    let oldIdentifier = try XCTUnwrap(initialObserver.items.first?.itemIdentifier.rawValue)

    // Two remote updates happen before the client enumerates again.
    let v3Payload = Data("multi-v3".utf8)
    let v3Record = sha256Hex(Data("rec-multi-v3".utf8))
    payloads[v3Record] = v3Payload
    currentEntries = [entryJSON(recordID: v3Record, path: "docs/readme.txt", parent: nil, payload: v3Payload)]

    let changeObserver = RecordingChangeObserverForLoopback()
    enumerator.enumerateChanges(for: changeObserver, from: initialAnchorValue)

    XCTAssertEqual(changeObserver.deletedIdentifiers.map(\.rawValue), [oldIdentifier])
    XCTAssertEqual(changeObserver.updatedItems.map(\.filename), ["readme.txt"])
    let updated = try XCTUnwrap(changeObserver.updatedItems.first as? FixtureFileProviderItem)
    XCTAssertEqual(updated.fixture.identifier, "versioned.file.\(v3Record)")

    // Final listing has one item and resolves to v3.
    let listObserver = VersionedLoopbackEnumerationObserver()
    enumerator.enumerateItems(for: listObserver, startingAt: NSFileProviderPage(Data()))
    XCTAssertEqual(listObserver.items.map(\.filename), ["readme.txt"])
    XCTAssertEqual(listObserver.items.count, 1)
    let currentID = listObserver.items[0].itemIdentifier.rawValue
    let outDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: outDir) }
    let written = try catalog.writeContents(for: currentID, to: outDir)
    XCTAssertEqual(try Data(contentsOf: written), v3Payload)

    // Obsolete v1 identifier is unreadable.
    XCTAssertThrowsError(try catalog.item(for: oldIdentifier))
  }

  func testAnchorRemainsShortForLargeCatalogAndStillDeletesObsoleteIdentifiers() throws {
    var payloads: [String: Data] = [:]
    var currentEntries: [String] = []
    for index in 0..<40 {
      let payload = Data("v1-\(index)".utf8)
      let record = sha256Hex(Data("rec-large-v1-\(index)".utf8))
      payloads[record] = payload
      currentEntries.append(
        entryJSON(recordID: record, path: "file-\(index).txt", parent: nil, payload: payload)
      )
    }

    StubLoopbackURLProtocol.handler = { request in
      let path = request.url?.path ?? ""
      if path == "/catalog" {
        return (200, self.snapshotJSON(entries: currentEntries))
      }
      if path.hasPrefix("/blob/") {
        let rid = String(path.dropFirst("/blob/".count))
        if let data = payloads[rid] { return (200, data) }
      }
      return (404, Data())
    }

    let catalog = VersionedLoopbackCatalog(
      baseURL: URL(string: "http://127.0.0.1:18743/")!,
      session: makeStubSession(),
      timeoutSeconds: 3
    )
    let enumerator = FixtureEnumerator(catalog: catalog, containerIdentifier: .rootContainer)

    var initialAnchor: NSFileProviderSyncAnchor?
    enumerator.currentSyncAnchor { initialAnchor = $0 }
    let initialAnchorValue = try XCTUnwrap(initialAnchor)
    XCTAssertLessThan(initialAnchorValue.rawValue.count, 256)

    let initialObserver = VersionedLoopbackEnumerationObserver()
    enumerator.enumerateItems(for: initialObserver, startingAt: NSFileProviderPage(Data()))
    XCTAssertEqual(initialObserver.items.count, 40)
    let targetItem = try XCTUnwrap(initialObserver.items.first { $0.filename == "file-17.txt" })
    let oldIdentifier = targetItem.itemIdentifier.rawValue

    let oldRecord = sha256Hex(Data("rec-large-v1-17".utf8))
    let newPayload = Data("v2-17".utf8)
    let newRecord = sha256Hex(Data("rec-large-v2-17".utf8))
    payloads[newRecord] = newPayload
    let entryIndex = try XCTUnwrap(
      currentEntries.firstIndex { $0.contains("\"relative_path\": \"file-17.txt\"") })
    currentEntries[entryIndex] = entryJSON(
      recordID: newRecord, path: "file-17.txt", parent: nil, payload: newPayload)
    XCTAssertNotEqual(oldRecord, newRecord)

    let changeObserver = RecordingChangeObserverForLoopback()
    enumerator.enumerateChanges(for: changeObserver, from: initialAnchorValue)
    XCTAssertEqual(changeObserver.deletedIdentifiers.map(\.rawValue), [oldIdentifier])
    XCTAssertEqual(changeObserver.updatedItems.count, 40)
    let finalAnchor = try XCTUnwrap(changeObserver.finalAnchor)
    XCTAssertLessThan(finalAnchor.rawValue.count, 256)

    let secondObserver = RecordingChangeObserverForLoopback()
    enumerator.enumerateChanges(for: secondObserver, from: finalAnchor)
    XCTAssertTrue(secondObserver.updatedItems.isEmpty)
    XCTAssertTrue(secondObserver.deletedIdentifiers.isEmpty)
  }

  func testUnknownLegacyVersionedAnchorExpiresForFullReenumeration() throws {
    let payload = Data("legacy-anchor".utf8)
    let record = sha256Hex(Data("rec-legacy-anchor".utf8))
    let entries = [entryJSON(recordID: record, path: "report.txt", parent: nil, payload: payload)]
    StubLoopbackURLProtocol.handler = { request in
      if request.url?.path == "/catalog" {
        return (200, self.snapshotJSON(entries: entries))
      }
      return (404, Data())
    }
    let catalog = VersionedLoopbackCatalog(
      baseURL: URL(string: "http://127.0.0.1:18743/")!,
      session: makeStubSession(),
      timeoutSeconds: 3
    )
    let enumerator = FixtureEnumerator(catalog: catalog, containerIdentifier: .rootContainer)
    let legacyAnchor = NSFileProviderSyncAnchor(Data("item-user-info-v1:legacy".utf8))
    let observer = RecordingChangeObserverForLoopback()
    enumerator.enumerateChanges(for: observer, from: legacyAnchor)
    let error = try XCTUnwrap(observer.error as NSError?)
    XCTAssertEqual(error.domain, NSFileProviderErrorDomain)
    XCTAssertEqual(error.code, NSFileProviderError.Code.syncAnchorExpired.rawValue)
    XCTAssertTrue(observer.updatedItems.isEmpty)
    XCTAssertTrue(observer.deletedIdentifiers.isEmpty)
  }

  func testAnchorAndChangesEachIssueOneCatalogRequest() throws {
    let payload = Data("single-request".utf8)
    let record = sha256Hex(Data("rec-single-request".utf8))
    let entries = [entryJSON(recordID: record, path: "report.txt", parent: nil, payload: payload)]
    var catalogRequests = 0
    StubLoopbackURLProtocol.handler = { request in
      if request.url?.path == "/catalog" {
        catalogRequests += 1
        return (200, self.snapshotJSON(entries: entries))
      }
      return (404, Data())
    }
    let catalog = VersionedLoopbackCatalog(
      baseURL: URL(string: "http://127.0.0.1:18743/")!,
      session: makeStubSession(),
      timeoutSeconds: 3
    )
    let enumerator = FixtureEnumerator(catalog: catalog, containerIdentifier: .rootContainer)

    var anchor: NSFileProviderSyncAnchor?
    enumerator.currentSyncAnchor { anchor = $0 }
    XCTAssertEqual(catalogRequests, 1)

    let changeObserver = RecordingChangeObserverForLoopback()
    enumerator.enumerateChanges(for: changeObserver, from: try XCTUnwrap(anchor))
    XCTAssertEqual(catalogRequests, 2)
    XCTAssertTrue(changeObserver.updatedItems.isEmpty)
    XCTAssertTrue(changeObserver.deletedIdentifiers.isEmpty)
  }
}
