import FileProvider

public enum SyntheticFixtureIdentifier {
  public static let welcome = "fixture.documents.welcome"
}

public struct NativeFileProviderConfiguration: Sendable {
  public static let syntheticTest = NativeFileProviderConfiguration(
    domainIdentifier: "com.reedrodliu.anyshare.native-macos.synthetic-test",
    displayName: "AnyShare Native macOS Test"
  )

  public static let versionedLive = NativeFileProviderConfiguration(
    domainIdentifier: "com.reedrodliu.anyshare.native-macos.versioned-live",
    displayName: "AnyShare Versioned Live"
  )

  public let domainIdentifier: String
  public let displayName: String

  public func makeDomain() -> NSFileProviderDomain {
    NSFileProviderDomain(
      identifier: NSFileProviderDomainIdentifier(rawValue: domainIdentifier),
      displayName: displayName
    )
  }
}
