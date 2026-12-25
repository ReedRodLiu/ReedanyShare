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

  func testRemoveDomainWhenPresent() {
    let domain = NativeFileProviderConfiguration.syntheticTest.makeDomain()
    let client = RecordingDomainClient(domains: [domain])
    let service = DomainRegistrationService(
      configuration: .syntheticTest,
      client: client
    )
    var outcome: DomainRemovalOutcome?
    service.removeDomain { outcome = $0 }
    XCTAssertEqual(outcome, .removed)
    XCTAssertEqual(client.removedDomains.count, 1)
  }

  func testEnsureUnregisteredWhenAbsent() {
    let client = RecordingDomainClient(domains: [])
    let service = DomainRegistrationService(
      configuration: .syntheticTest,
      client: client
    )
    var outcome: DomainUnregistrationOutcome?
    service.ensureUnregistered { outcome = $0 }
    XCTAssertEqual(outcome, .alreadyUnregistered)
    XCTAssertTrue(client.removedDomains.isEmpty)
  }
}

final class RecordingDomainClient: FileProviderDomainClient {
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

  private(set) var removedDomains: [NSFileProviderDomain] = []

  func removeDomain(
    _ domain: NSFileProviderDomain,
    completion: @escaping ((any Error)?) -> Void
  ) {
    removedDomains.append(domain)
    completion(nil)
  }
}
