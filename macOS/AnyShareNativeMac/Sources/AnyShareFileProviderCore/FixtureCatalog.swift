import Foundation

public enum FixtureItemKind: Sendable {
  case file
  case directory
}

public struct FixtureItem: Equatable, Sendable {
  public let identifier: String
  public let parentIdentifier: String?
  public let filename: String
  public let path: String
  public let kind: FixtureItemKind
  public let documentSize: Int?
  public let contentVersion: String?

  public init(
    identifier: String,
    parentIdentifier: String?,
    filename: String,
    path: String,
    kind: FixtureItemKind,
    documentSize: Int? = nil,
    contentVersion: String? = nil
  ) {
    self.identifier = identifier
    self.parentIdentifier = parentIdentifier
    self.filename = filename
    self.path = path
    self.kind = kind
    self.documentSize = documentSize
    self.contentVersion = contentVersion
  }
}

public enum FixtureCatalogError: Error, Equatable {
  case noSuchItem
  case notAFile
}

public protocol CatalogProviding: AnyObject {
  func children(of parentIdentifier: String?) throws -> [FixtureItem]
  func files() throws -> [FixtureItem]
  func item(for identifier: String) throws -> FixtureItem
  func writeContents(for identifier: String, to directory: URL) throws -> URL
}

public final class SyntheticFixtureCatalog: CatalogProviding {
  public typealias ContentProvider = (String) throws -> Data

  private let items: [FixtureItem]
  private let contentProvider: ContentProvider

  public init(contentProvider: @escaping ContentProvider) {
    self.items = [
      FixtureItem(
        identifier: "fixture.documents",
        parentIdentifier: nil,
        filename: "Documents",
        path: "Documents",
        kind: .directory
      ),
      FixtureItem(
        identifier: SyntheticFixtureIdentifier.welcome,
        parentIdentifier: "fixture.documents",
        filename: "welcome.txt",
        path: "Documents/welcome.txt",
        kind: .file,
        documentSize: 56,
        contentVersion: "sha256:6f1f05a717dcb7e864fb57b247f13870a01e292f28638595aea02716e7f3d915"
      ),
      FixtureItem(
        identifier: "fixture.documents.nested",
        parentIdentifier: "fixture.documents",
        filename: "Nested",
        path: "Documents/Nested",
        kind: .directory
      ),
      FixtureItem(
        identifier: "fixture.documents.nested.sample",
        parentIdentifier: "fixture.documents.nested",
        filename: "sample.json",
        path: "Documents/Nested/sample.json",
        kind: .file,
        documentSize: 40,
        contentVersion: "sha256:ec2490cf95823a4f5799b65b0615aa81df3afbaf8c32d64ee0e7b4774f479a12"
      ),
    ]
    self.contentProvider = contentProvider
  }

  public func children(of parentIdentifier: String?) throws -> [FixtureItem] {
    items.filter { $0.parentIdentifier == parentIdentifier }
  }

  public func files() throws -> [FixtureItem] {
    items.filter { $0.kind == .file }
  }

  public func item(for identifier: String) throws -> FixtureItem {
    guard let item = items.first(where: { $0.identifier == identifier }) else {
      throw FixtureCatalogError.noSuchItem
    }
    return item
  }

  public func contents(for identifier: String) throws -> Data {
    let item = try item(for: identifier)
    guard item.kind == .file else {
      throw FixtureCatalogError.notAFile
    }
    return try contentProvider(identifier)
  }

  public func writeContents(for identifier: String, to directory: URL) throws -> URL {
    let item = try item(for: identifier)
    let data = try contents(for: identifier)
    let pathExtension = URL(fileURLWithPath: item.filename).pathExtension
    let targetName =
      pathExtension.isEmpty
      ? UUID().uuidString
      : "\(UUID().uuidString).\(pathExtension)"
    let targetURL = directory.appendingPathComponent(targetName)
    try data.write(to: targetURL)
    return targetURL
  }
}
