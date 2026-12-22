import Foundation

extension SyntheticFixtureCatalog {
  public static func synthetic() -> SyntheticFixtureCatalog {
    SyntheticFixtureCatalog { identifier in
      switch identifier {
      case SyntheticFixtureIdentifier.welcome:
        return Data("Synthetic file from the native File Provider prototype.\n".utf8)
      case "fixture.documents.nested.sample":
        return Data("{\"fixture\":\"nested-sample\",\"version\":1}\n".utf8)
      default:
        throw FixtureCatalogError.noSuchItem
      }
    }
  }
}
