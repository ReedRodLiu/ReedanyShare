import XCTest

#if SWIFT_PACKAGE
  @testable import AnyShareFileProviderCore
#endif

final class VersionedDomainRemovalTests: XCTestCase {
  func testAssessmentSafeWhenNoRiskyState() {
    let diagnostics = VersionedDomainRemovalDiagnostics(bridgeReachable: true)
    XCTAssertEqual(VersionedDomainRemovalAssessment.assess(diagnostics), .safe)
  }

  func testAssessmentBlockedForPendingTempFiles() {
    let diagnostics = VersionedDomainRemovalDiagnostics(
      bridgeReachable: true,
      pendingTempFiles: ["Documents/temp.txt"]
    )
    XCTAssertEqual(
      VersionedDomainRemovalAssessment.assess(diagnostics),
      .blocked(reasons: ["Unpublished temporary save files remain: Documents/temp.txt"])
    )
  }

  func testAssessmentBlockedForMultipleRisks() {
    let diagnostics = VersionedDomainRemovalDiagnostics(
      bridgeReachable: true,
      pendingPublishPaths: ["a.txt"],
      conflictPaths: ["b.txt"],
      localOnlyPaths: ["c.txt"]
    )
    let decision = VersionedDomainRemovalAssessment.assess(diagnostics)
    guard case .blocked(let reasons) = decision else {
      return XCTFail("expected blocked")
    }
    XCTAssertEqual(reasons.count, 3)
  }

  func testAssessmentUnavailableWhenBridgeUnreachable() {
    let diagnostics = VersionedDomainRemovalDiagnostics(bridgeReachable: false)
    XCTAssertEqual(
      VersionedDomainRemovalAssessment.assess(diagnostics),
      .unavailable(reason: "Versioned bridge diagnostics are unavailable; removal is blocked until preflight can run.")
    )
  }

  func testAssessmentUnavailableWhenReasonProvided() {
    let diagnostics = VersionedDomainRemovalDiagnostics(
      bridgeReachable: true,
      unavailableReason: "state db missing"
    )
    XCTAssertEqual(
      VersionedDomainRemovalAssessment.assess(diagnostics),
      .unavailable(reason: "state db missing")
    )
  }

  func testControllerRemovesWhenSafeAndConfirmed() {
    let client = RecordingDomainClient(domains: [NativeFileProviderConfiguration.versionedLive.makeDomain()])
    let service = DomainRegistrationService(configuration: .versionedLive, client: client)
    let provider = StaticDiagnosticsProvider(diagnostics: VersionedDomainRemovalDiagnostics(bridgeReachable: true))
    let controller = VersionedDomainRemovalController(service: service, diagnosticsProvider: provider)
    let expectation = expectation(description: "removed")
    controller.removeIfSafe(confirmed: true) { result in
      guard case .removed = result else { return XCTFail("expected removed") }
      XCTAssertEqual(client.removedDomains.count, 1)
      expectation.fulfill()
    }
    wait(for: [expectation], timeout: 2)
  }

  func testControllerRequiresConfirmationWhenSafe() {
    let client = RecordingDomainClient(domains: [NativeFileProviderConfiguration.versionedLive.makeDomain()])
    let service = DomainRegistrationService(configuration: .versionedLive, client: client)
    let provider = StaticDiagnosticsProvider(diagnostics: VersionedDomainRemovalDiagnostics(bridgeReachable: true))
    let controller = VersionedDomainRemovalController(service: service, diagnosticsProvider: provider)
    let expectation = expectation(description: "confirmation")
    controller.removeIfSafe(confirmed: false) { result in
      guard case .confirmationRequired = result else { return XCTFail("expected confirmation") }
      XCTAssertTrue(client.removedDomains.isEmpty)
      expectation.fulfill()
    }
    wait(for: [expectation], timeout: 2)
  }

  func testControllerBlocksBeforeServiceCall() {
    let client = RecordingDomainClient(domains: [NativeFileProviderConfiguration.versionedLive.makeDomain()])
    let service = DomainRegistrationService(configuration: .versionedLive, client: client)
    let provider = StaticDiagnosticsProvider(
      diagnostics: VersionedDomainRemovalDiagnostics(bridgeReachable: true, pendingTempFiles: ["x"])
    )
    let controller = VersionedDomainRemovalController(service: service, diagnosticsProvider: provider)
    let expectation = expectation(description: "blocked")
    controller.removeIfSafe(confirmed: true) { result in
      guard case .blocked = result else { return XCTFail("expected blocked") }
      XCTAssertTrue(client.removedDomains.isEmpty)
      expectation.fulfill()
    }
    wait(for: [expectation], timeout: 2)
  }

  func testControllerUnavailableBeforeServiceCall() {
    let client = RecordingDomainClient(domains: [NativeFileProviderConfiguration.versionedLive.makeDomain()])
    let service = DomainRegistrationService(configuration: .versionedLive, client: client)
    let provider = StaticDiagnosticsProvider(diagnostics: VersionedDomainRemovalDiagnostics(bridgeReachable: false))
    let controller = VersionedDomainRemovalController(service: service, diagnosticsProvider: provider)
    let expectation = expectation(description: "unavailable")
    controller.removeIfSafe(confirmed: true) { result in
      guard case .unavailable = result else { return XCTFail("expected unavailable") }
      XCTAssertTrue(client.removedDomains.isEmpty)
      expectation.fulfill()
    }
    wait(for: [expectation], timeout: 2)
  }
}

private final class StaticDiagnosticsProvider: VersionedDomainDiagnosticsProviding {
  let diagnosticsValue: VersionedDomainRemovalDiagnostics
  init(diagnostics: VersionedDomainRemovalDiagnostics) { self.diagnosticsValue = diagnostics }
  func diagnostics(completion: @escaping (VersionedDomainRemovalDiagnostics) -> Void) {
    completion(diagnosticsValue)
  }
}

final class VersionedDomainDiagnosticsPayloadTests: XCTestCase {
  func testParsesCompleteSafePayload() {
    let json = """
    {
      "ok": true,
      "bridge": "available",
      "remote": {"available": true},
      "local": {"available": true},
      "pending_temp_files": [],
      "pending_publish_paths": [],
      "conflict_paths": [],
      "local_only_paths": []
    }
    """
    let diagnostics = VersionedDomainDiagnosticsPayload.parse(Data(json.utf8))
    XCTAssertTrue(diagnostics.bridgeReachable)
    XCTAssertFalse(diagnostics.hasRiskyLocalState)
    XCTAssertNil(diagnostics.unavailableReason)
    XCTAssertEqual(VersionedDomainRemovalAssessment.assess(diagnostics), .safe)
  }

  func testParsesRiskyPathsAndUnavailableReason() {
    let json = """
    {
      "ok": true,
      "bridge": "available",
      "remote": {"available": true},
      "local": {"available": true},
      "pending_temp_files": ["draft.tmp"],
      "pending_publish_paths": ["pending.txt"],
      "conflict_paths": ["conflict.txt"],
      "local_only_paths": ["local.txt"]
    }
    """
    let diagnostics = VersionedDomainDiagnosticsPayload.parse(Data(json.utf8))
    XCTAssertEqual(diagnostics.pendingTempFiles, ["draft.tmp"])
    XCTAssertEqual(diagnostics.pendingPublishPaths, ["pending.txt"])
    XCTAssertEqual(diagnostics.conflictPaths, ["conflict.txt"])
    XCTAssertEqual(diagnostics.localOnlyPaths, ["local.txt"])
    guard case .blocked(let reasons) = VersionedDomainRemovalAssessment.assess(diagnostics) else {
      return XCTFail("expected blocked")
    }
    XCTAssertEqual(reasons.count, 4)
  }

  func testRejectsMalformedOrUnavailablePayload() {
    XCTAssertEqual(
      VersionedDomainDiagnosticsPayload.parse(Data("not json".utf8)).unavailableReason,
      "Versioned diagnostics response is not valid JSON."
    )
    let unavailable = VersionedDomainDiagnosticsPayload.parse(
      Data("{\"ok\":false,\"unavailable_reason\":\"remote missing\"}".utf8)
    )
    XCTAssertFalse(unavailable.bridgeReachable)
    XCTAssertEqual(unavailable.unavailableReason, "remote missing")
    let missingFields = VersionedDomainDiagnosticsPayload.parse(
      Data("{\"ok\":true,\"bridge\":\"available\",\"local\":{\"available\":true},\"remote\":{\"available\":true}}".utf8)
    )
    XCTAssertEqual(
      missingFields.unavailableReason,
      "Versioned diagnostics response is missing required path fields."
    )
  }
}
