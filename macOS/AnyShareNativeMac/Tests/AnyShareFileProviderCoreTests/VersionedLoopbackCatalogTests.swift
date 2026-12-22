import CryptoKit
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
}
