import FileProvider
import Foundation

public protocol FileProviderDomainClient {
  func getDomains(
    completion: @escaping ([NSFileProviderDomain], (any Error)?) -> Void
  )

  func add(
    _ domain: NSFileProviderDomain,
    completion: @escaping ((any Error)?) -> Void
  )

  func removeDomain(
    _ domain: NSFileProviderDomain,
    completion: @escaping ((any Error)?) -> Void
  )
}

public enum DomainRegistrationOutcome: Equatable {
  case registered
  case alreadyRegistered
  case failed(String)
}

public enum DomainRemovalOutcome: Equatable {
  case removed
  case alreadyUnregistered
  case failed(String)
}

public typealias DomainUnregistrationOutcome = DomainRemovalOutcome
public typealias DomainUnregisterOutcome = DomainRemovalOutcome

public final class DomainRegistrationService {
  private let configuration: NativeFileProviderConfiguration
  private let client: any FileProviderDomainClient

  public init(
    configuration: NativeFileProviderConfiguration,
    client: any FileProviderDomainClient
  ) {
    self.configuration = configuration
    self.client = client
  }

  public func ensureRegistered(
    completion: @escaping (DomainRegistrationOutcome) -> Void
  ) {
    client.getDomains { [configuration, client] domains, error in
      if let error {
        completion(.failed(error.localizedDescription))
        return
      }

      if domains.contains(where: {
        $0.identifier.rawValue == configuration.domainIdentifier
      }) {
        completion(.alreadyRegistered)
        return
      }

      client.add(configuration.makeDomain()) { error in
        if let error {
          completion(.failed(error.localizedDescription))
        } else {
          completion(.registered)
        }
      }
    }
  }

  public func ensureUnregistered(
    completion: @escaping (DomainRemovalOutcome) -> Void
  ) {
    client.getDomains { [configuration, client] domains, error in
      if let error {
        completion(.failed(error.localizedDescription))
        return
      }

      guard let domain = domains.first(where: {
        $0.identifier.rawValue == configuration.domainIdentifier
      }) else {
        completion(.alreadyUnregistered)
        return
      }

      client.removeDomain(domain) { error in
        if let error {
          completion(.failed(error.localizedDescription))
        } else {
          completion(.removed)
        }
      }
    }
  }

  public func removeDomain(
    completion: @escaping (DomainRemovalOutcome) -> Void
  ) {
    ensureUnregistered(completion: completion)
  }
}

public struct VersionedDomainRemovalDiagnostics: Equatable, Sendable {
  public var bridgeReachable: Bool
  public var pendingTempFiles: [String]
  public var pendingPublishPaths: [String]
  public var conflictPaths: [String]
  public var localOnlyPaths: [String]
  public var unavailableReason: String?

  public init(
    bridgeReachable: Bool = false,
    pendingTempFiles: [String] = [],
    pendingPublishPaths: [String] = [],
    conflictPaths: [String] = [],
    localOnlyPaths: [String] = [],
    unavailableReason: String? = nil
  ) {
    self.bridgeReachable = bridgeReachable
    self.pendingTempFiles = pendingTempFiles
    self.pendingPublishPaths = pendingPublishPaths
    self.conflictPaths = conflictPaths
    self.localOnlyPaths = localOnlyPaths
    self.unavailableReason = unavailableReason
  }

  public var hasRiskyLocalState: Bool {
    !pendingTempFiles.isEmpty
      || !pendingPublishPaths.isEmpty
      || !conflictPaths.isEmpty
      || !localOnlyPaths.isEmpty
  }
}

public protocol VersionedDomainDiagnosticsProviding {
  func diagnostics(
    completion: @escaping (VersionedDomainRemovalDiagnostics) -> Void
  )
}

public enum VersionedDomainRemovalDecision: Equatable {
  case safe
  case blocked(reasons: [String])
  case unavailable(reason: String)

  public var isSafe: Bool {
    if case .safe = self { return true }
    return false
  }
}

public enum VersionedDomainRemovalAssessment {
  public static func assess(
    _ diagnostics: VersionedDomainRemovalDiagnostics
  ) -> VersionedDomainRemovalDecision {
    if let reason = diagnostics.unavailableReason, !reason.isEmpty {
      return .unavailable(reason: reason)
    }
    guard diagnostics.bridgeReachable else {
      return .unavailable(
        reason: "Versioned bridge diagnostics are unavailable; removal is blocked until preflight can run."
      )
    }

    var reasons: [String] = []
    if !diagnostics.pendingTempFiles.isEmpty {
      reasons.append(
        "Unpublished temporary save files remain: "
          + diagnostics.pendingTempFiles.sorted().joined(separator: ", ")
      )
    }
    if !diagnostics.pendingPublishPaths.isEmpty {
      reasons.append(
        "Pending publish intents remain: "
          + diagnostics.pendingPublishPaths.sorted().joined(separator: ", ")
      )
    }
    if !diagnostics.conflictPaths.isEmpty {
      reasons.append(
        "Unresolved version conflicts remain: "
          + diagnostics.conflictPaths.sorted().joined(separator: ", ")
      )
    }
    if !diagnostics.localOnlyPaths.isEmpty {
      reasons.append(
        "Local-only modifications that are not published remain: "
          + diagnostics.localOnlyPaths.sorted().joined(separator: ", ")
      )
    }

    return reasons.isEmpty ? .safe : .blocked(reasons: reasons)
  }
}

public enum VersionedDomainRemovalResult: Equatable {
  case removed
  case alreadyUnregistered
  case blocked(reasons: [String])
  case unavailable(reason: String)
  case failed(String)
  case confirmationRequired
}

public final class VersionedDomainRemovalController {
  private let service: DomainRegistrationService
  private let diagnosticsProvider: any VersionedDomainDiagnosticsProviding

  public init(
    service: DomainRegistrationService,
    diagnosticsProvider: any VersionedDomainDiagnosticsProviding
  ) {
    self.service = service
    self.diagnosticsProvider = diagnosticsProvider
  }

  public func assessRemoval(
    completion: @escaping (VersionedDomainRemovalDecision) -> Void
  ) {
    diagnosticsProvider.diagnostics { diagnostics in
      completion(VersionedDomainRemovalAssessment.assess(diagnostics))
    }
  }

  public func removeIfSafe(
    confirmed: Bool,
    completion: @escaping (VersionedDomainRemovalResult) -> Void
  ) {
    assessRemoval { decision in
      switch decision {
      case .unavailable(let reason):
        completion(.unavailable(reason: reason))
      case .blocked(let reasons):
        completion(.blocked(reasons: reasons))
      case .safe:
        guard confirmed else {
          completion(.confirmationRequired)
          return
        }
        self.service.removeDomain { outcome in
          switch outcome {
          case .removed:
            completion(.removed)
          case .alreadyUnregistered:
            completion(.alreadyUnregistered)
          case .failed(let message):
            completion(.failed(message))
          }
        }
      }
    }
  }
}

public enum VersionedDomainDiagnosticsPayload {
  public static func parse(_ data: Data) -> VersionedDomainRemovalDiagnostics {
    guard
      let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else {
      return unavailable("Versioned diagnostics response is not valid JSON.")
    }
    guard (object["ok"] as? Bool) == true, (object["bridge"] as? String) == "available" else {
      let reason = (object["unavailable_reason"] as? String)
        ?? "Versioned bridge reported diagnostics unavailable."
      return unavailable(reason)
    }
    if let reason = object["unavailable_reason"] as? String, !reason.isEmpty {
      return VersionedDomainRemovalDiagnostics(bridgeReachable: true, unavailableReason: reason)
    }
    if let local = object["local"] as? [String: Any], (local["available"] as? Bool) != true {
      return unavailable("Local versioned root diagnostics are unavailable.")
    }
    if let remote = object["remote"] as? [String: Any], (remote["available"] as? Bool) != true {
      return unavailable("Remote versioned catalog diagnostics are unavailable.")
    }
    guard
      let pendingTemp = object["pending_temp_files"] as? [String],
      let pendingPublish = object["pending_publish_paths"] as? [String],
      let conflicts = object["conflict_paths"] as? [String],
      let localOnly = object["local_only_paths"] as? [String]
    else {
      return unavailable("Versioned diagnostics response is missing required path fields.")
    }
    return VersionedDomainRemovalDiagnostics(
      bridgeReachable: true,
      pendingTempFiles: pendingTemp,
      pendingPublishPaths: pendingPublish,
      conflictPaths: conflicts,
      localOnlyPaths: localOnly,
      unavailableReason: nil
    )
  }

  private static func unavailable(_ reason: String) -> VersionedDomainRemovalDiagnostics {
    VersionedDomainRemovalDiagnostics(bridgeReachable: false, unavailableReason: reason)
  }
}

public final class LoopbackVersionedDiagnosticsProvider: VersionedDomainDiagnosticsProviding {
  private let diagnosticsURL: URL
  private let session: URLSession
  private let timeout: TimeInterval

  public init(
    baseURL: URL = URL(string: "http://127.0.0.1:18743")!,
    session: URLSession = .shared,
    timeout: TimeInterval = 30
  ) {
    self.diagnosticsURL = baseURL.appendingPathComponent("diagnostics")
    self.session = session
    self.timeout = timeout
  }

  public func diagnostics(
    completion: @escaping (VersionedDomainRemovalDiagnostics) -> Void
  ) {
    var request = URLRequest(url: diagnosticsURL)
    request.timeoutInterval = timeout
    request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    session.dataTask(with: request) { data, response, error in
      if let error {
        completion(
          VersionedDomainRemovalDiagnostics(
            bridgeReachable: false,
            unavailableReason: "Versioned diagnostics request failed: \(type(of: error)) (\((error as NSError).domain) \((error as NSError).code))"
          )
        )
        return
      }
      guard let http = response as? HTTPURLResponse, http.statusCode == 200, let data else {
        completion(
          VersionedDomainRemovalDiagnostics(
            bridgeReachable: false,
            unavailableReason: "Versioned diagnostics endpoint did not return HTTP 200."
          )
        )
        return
      }
      completion(VersionedDomainDiagnosticsPayload.parse(data))
    }.resume()
  }
}
