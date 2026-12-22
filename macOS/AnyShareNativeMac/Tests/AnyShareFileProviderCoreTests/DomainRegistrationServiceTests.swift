import FileProvider
import XCTest

#if SWIFT_PACKAGE
  @testable import AnyShareFileProviderCore
#endif

final class DomainRegistrationServiceTests: XCTestCase {
  func testEnsureRegistersSyntheticDomainWhenItIsAbsent() {
    let client = RecordingDomainClient(domains: [])
    let service = DomainRegistrationService(
      configuration: .syntheticTest,
      client: client
    )
    var outcome: DomainRegistrationOutcome?

    service.ensureRegistered { outcome = $0 }

    XCTAssertEqual(outcome, .registered)
    XCTAssertEqual(client.addedDomains.count, 1)
    XCTAssertEqual(
      client.addedDomains.first?.identifier.rawValue,
      "com.reedrodliu.anyshare.native-macos.synthetic-test"
    )
  }

  func testEnsureDoesNotMutateExistingSyntheticDomain() {
    let domain = NativeFileProviderConfiguration.syntheticTest.makeDomain()
    let client = RecordingDomainClient(domains: [domain])
    let service = DomainRegistrationService(
      configuration: .syntheticTest,
      client: client
    )
    var outcome: DomainRegistrationOutcome?

    service.ensureRegistered { outcome = $0 }

    XCTAssertEqual(outcome, .alreadyRegistered)
    XCTAssertTrue(client.addedDomains.isEmpty)
  }
}

private final class RecordingDomainClient: FileProviderDomainClient {
  private let domains: [NSFileProviderDomain]
  private(set) var addedDomains: [NSFileProviderDomain] = []

  init(domains: [NSFileProviderDomain]) {
    self.domains = domains
  }

  func getDomains(completion: @escaping ([NSFileProviderDomain], (any Error)?) -> Void) {
    completion(domains, nil)
  }

  func add(
    _ domain: NSFileProviderDomain,
    completion: @escaping ((any Error)?) -> Void
  ) {
    addedDomains.append(domain)
    completion(nil)
  }
}
