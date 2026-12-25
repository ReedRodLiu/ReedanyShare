import AppKit
import FileProvider
import Foundation

@MainActor
final class AppModel: ObservableObject {
  @Published private(set) var status = "No domain action has run in this session."

  private let configuration = NativeFileProviderConfiguration.syntheticTest
  private let versionedConfiguration = NativeFileProviderConfiguration.versionedLive
  private let service: DomainRegistrationService
  private let versionedService: DomainRegistrationService
  private let versionedDiagnosticsProvider: any VersionedDomainDiagnosticsProviding
  private let versionedRemovalController: VersionedDomainRemovalController

  init(
    service: DomainRegistrationService = DomainRegistrationService(
      configuration: .syntheticTest,
      client: SystemFileProviderDomainClient()
    ),
    versionedService: DomainRegistrationService = DomainRegistrationService(
      configuration: .versionedLive,
      client: SystemFileProviderDomainClient()
    ),
    versionedDiagnosticsProvider: (any VersionedDomainDiagnosticsProviding)? = nil
  ) {
    self.service = service
    self.versionedService = versionedService
    let provider = versionedDiagnosticsProvider ?? LoopbackVersionedDiagnosticsProvider()
    self.versionedDiagnosticsProvider = provider
    self.versionedRemovalController = VersionedDomainRemovalController(
      service: versionedService,
      diagnosticsProvider: provider
    )
  }

  func setStatus(_ message: String) {
    status = message
  }

  func registerTestDomain() {
    status = "Checking for the synthetic test domain..."
    service.ensureRegistered { [weak self] outcome in
      Task { @MainActor in
        guard let self else { return }
        switch outcome {
        case .registered:
          self.status =
            "Registered. Enable the File Provider in System Settings if macOS asks, then open it in Finder."
        case .alreadyRegistered:
          self.status =
            "The synthetic test domain is already registered. Open it in Finder to continue."
        case .failed(let message):
          self.status = "Registration failed: \(message)"
        }
      }
    }
  }

  func openTestDomainInFinder() {
    let domain = configuration.makeDomain()
    guard let manager = NSFileProviderManager(for: domain) else {
      self.status = "The synthetic test domain is not available. Register it first."
      return
    }

    status = "Resolving the test domain in Finder..."
    manager.getUserVisibleURL(for: .rootContainer) { [weak self] url, error in
      Task { @MainActor in
        guard let self else { return }
        if let error {
          self.status = "Finder location unavailable: \(error.localizedDescription)"
          return
        }
        guard let url else {
          self.status = "Finder did not return a user-visible URL."
          return
        }
        NSWorkspace.shared.activateFileViewerSelecting([url])
        self.status = "Opened \(url.path)"
      }
    }
  }

  func signalTestDomainEnumerators() {
    let domain = configuration.makeDomain()
    guard let manager = NSFileProviderManager(for: domain) else {
      self.status = "The synthetic test domain is not available. Register it first."
      return
    }

    status = "Requesting root and working-set re-enumeration..."
    manager.signalEnumerator(for: .workingSet) { [weak self] workingSetError in
      manager.signalEnumerator(for: .rootContainer) { [weak self] rootError in
        Task { @MainActor [weak self] in
          guard let self else { return }
          if let workingSetError {
            self.status =
              "Working-set signal failed: \(workingSetError.localizedDescription)"
            return
          }
          if let rootError {
            self.status =
              "Working set signaled, but the root signal failed: \(rootError.localizedDescription)"
            return
          }
          self.status =
            "Root and working-set signals sent. For this replicated File Provider, macOS applies the working-set signal to refresh cached item metadata."
        }
      }
    }
  }

  func evictSyntheticWelcomeDownload() {
    let domain = configuration.makeDomain()
    guard let manager = NSFileProviderManager(for: domain) else {
      self.status = "The synthetic test domain is not available. Register it first."
      return
    }

    let itemIdentifier = NSFileProviderItemIdentifier(
      rawValue: SyntheticFixtureIdentifier.welcome
    )
    status =
      "Requesting eviction of \(SyntheticFixtureIdentifier.welcome). This action affects only the synthetic welcome file."
    manager.evictItem(identifier: itemIdentifier) { [weak self] error in
      Task { @MainActor in
        guard let self else { return }
        guard let error else {
          self.status =
            "Eviction completed for \(SyntheticFixtureIdentifier.welcome). The system reported no error."
          return
        }

        let nsError = error as NSError
        self.status =
          "Eviction failed for \(SyntheticFixtureIdentifier.welcome). NSError domain=\(nsError.domain), code=\(nsError.code): \(nsError.localizedDescription)"
      }
    }
  }

  func registerVersionedDomain() {
    status = "Checking for the versioned live domain..."
    versionedService.ensureRegistered { [weak self] outcome in
      Task { @MainActor in
        guard let self else { return }
        switch outcome {
        case .registered:
          self.status =
            "Versioned live domain registered. Open it in Finder once the loopback helper is running."
        case .alreadyRegistered:
          self.status = "The versioned live domain is already registered."
        case .failed(let message):
          self.status = "Versioned domain registration failed: \(message)"
        }
      }
    }
  }

  func openVersionedDomainInFinder() {
    let domain = versionedConfiguration.makeDomain()
    guard let manager = NSFileProviderManager(for: domain) else {
      self.status = "The versioned live domain is not available. Register it first."
      return
    }
    manager.getUserVisibleURL(for: .rootContainer) { [weak self] url, error in
      Task { @MainActor in
        guard let self else { return }
        if let error {
          self.status = "Versioned Finder location unavailable: \(error.localizedDescription)"
          return
        }
        guard let url else {
          self.status = "Finder did not return a URL for the versioned domain."
          return
        }
        NSWorkspace.shared.activateFileViewerSelecting([url])
        self.status = "Opened versioned domain at \(url.path)"
      }
    }
  }

  func refreshVersionedDomain() {
    let domain = versionedConfiguration.makeDomain()
    guard let manager = NSFileProviderManager(for: domain) else {
      self.status = "The versioned live domain is not available."
      return
    }
    status = "Requesting versioned root and working-set re-enumeration..."
    manager.signalEnumerator(for: .workingSet) { [weak self] workingSetError in
      manager.signalEnumerator(for: .rootContainer) { [weak self] rootError in
        Task { @MainActor [weak self] in
          guard let self else { return }
          if let workingSetError {
            self.status =
              "Versioned working-set signal failed: \(workingSetError.localizedDescription)"
          } else if let rootError {
            self.status =
              "Versioned root signal failed after working-set signal: \(rootError.localizedDescription)"
          } else {
            self.status = "Versioned root and working-set refresh signals sent."
          }
        }
      }
    }
  }

  func evictVersionedItem(identifier: String) {
    let domain = versionedConfiguration.makeDomain()
    guard let manager = NSFileProviderManager(for: domain) else {
      self.status = "The versioned live domain is not available. Register it first."
      return
    }
    let itemIdentifier = NSFileProviderItemIdentifier(rawValue: identifier)
    status = "Requesting eviction of versioned item \(identifier)..."
    manager.evictItem(identifier: itemIdentifier) { [weak self] error in
      Task { @MainActor in
        guard let self else { return }
        if let error {
          self.status = "Versioned eviction failed for \(identifier): \(error.localizedDescription)"
        } else {
          self.status = "Versioned eviction completed for \(identifier)."
        }
      }
    }
  }

  func assessVersionedDomainRemoval(
    completion: @escaping (VersionedDomainRemovalDecision) -> Void
  ) {
    versionedRemovalController.assessRemoval(completion: completion)
  }

  func removeVersionedDomainIfSafe(
    confirmed: Bool,
    completion: @escaping (VersionedDomainRemovalResult) -> Void
  ) {
    versionedRemovalController.removeIfSafe(confirmed: confirmed, completion: completion)
  }
}

