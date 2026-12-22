import FileProvider

public protocol FileProviderDomainClient {
  func getDomains(
    completion: @escaping ([NSFileProviderDomain], (any Error)?) -> Void
  )

  func add(
    _ domain: NSFileProviderDomain,
    completion: @escaping ((any Error)?) -> Void
  )
}

public enum DomainRegistrationOutcome: Equatable {
  case registered
  case alreadyRegistered
  case failed(String)
}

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
}
