@preconcurrency import FileProvider

final class SystemFileProviderDomainClient: FileProviderDomainClient {
  func getDomains(
    completion: @escaping ([NSFileProviderDomain], (any Error)?) -> Void
  ) {
    let completionBox = SendableCompletionBox(completion)
    NSFileProviderManager.getDomainsWithCompletionHandler { domains, error in
      completionBox.value(domains, error)
    }
  }

  func add(
    _ domain: NSFileProviderDomain,
    completion: @escaping ((any Error)?) -> Void
  ) {
    let completionBox = SendableCompletionBox(completion)
    NSFileProviderManager.add(domain) { error in
      completionBox.value(error)
    }
  }

  func removeDomain(
    _ domain: NSFileProviderDomain,
    completion: @escaping ((any Error)?) -> Void
  ) {
    let completionBox = SendableCompletionBox(completion)
    NSFileProviderManager.remove(domain) { error in
      completionBox.value(error)
    }
  }
}

/// FileProvider's legacy callbacks are bridged explicitly; callers still route UI work to the main actor.
private struct SendableCompletionBox<Value>: @unchecked Sendable {
  let value: Value

  init(_ value: Value) {
    self.value = value
  }
}
