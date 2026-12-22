import Foundation

public struct VersionedCatalogBridgeConfiguration: Sendable {
  public let pythonExecutable: URL
  public let workingDirectory: URL
  public let localVersionRoot: URL?
  public let configPath: URL?
  public let extraPythonPath: URL?
  public let timeoutSeconds: TimeInterval

  public init(
    pythonExecutable: URL,
    workingDirectory: URL,
    localVersionRoot: URL? = nil,
    configPath: URL? = nil,
    extraPythonPath: URL? = nil,
    timeoutSeconds: TimeInterval = 30
  ) {
    self.pythonExecutable = pythonExecutable
    self.workingDirectory = workingDirectory
    self.localVersionRoot = localVersionRoot
    self.configPath = configPath
    self.extraPythonPath = extraPythonPath
    self.timeoutSeconds = timeoutSeconds
  }
}

public enum VersionedCatalogBridgeError: Error, Equatable, Sendable {
  case invalidConfiguration(String)
  case launchFailed(String)
  case timedOut
  case commandFailed(exitCode: Int32)
  case missingFetchedFile
}

public final class VersionedCatalogBridge {
  private let configuration: VersionedCatalogBridgeConfiguration

  public init(configuration: VersionedCatalogBridgeConfiguration) {
    self.configuration = configuration
  }

  public func fetchCatalog() throws -> VersionedCatalog {
    var arguments = ["-m", "anyshare_bidir_sync"]
    if let configPath = configuration.configPath {
      arguments.append(contentsOf: ["--config", configPath.path])
    }
    arguments.append("version-list")
    if let localRoot = configuration.localVersionRoot {
      arguments.append(contentsOf: ["--local-version-root", localRoot.path])
    }

    let stdout = try runCommand(arguments: arguments)
    let snapshot = try VersionedCatalog.parseSnapshot(from: stdout)
    return VersionedCatalog(snapshot: snapshot) { [weak self] entry in
      guard let self else {
        throw VersionedCatalogBridgeError.launchFailed("bridge deallocated")
      }
      return try self.fetchVerifiedBytes(for: entry)
    }
  }

  public func fetchVerifiedBytes(for entry: VersionCatalogEntry) throws -> Data {
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("as-vfetch-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let outputURL = tempDir.appendingPathComponent("\(entry.recordID).bin")
    var arguments = ["-m", "anyshare_bidir_sync"]
    if let configPath = configuration.configPath {
      arguments.append(contentsOf: ["--config", configPath.path])
    }
    arguments.append(contentsOf: [
      "version-fetch",
      "--record-id", entry.recordID,
      "--output", outputURL.path,
    ])
    if let localRoot = configuration.localVersionRoot {
      arguments.append(contentsOf: ["--local-version-root", localRoot.path])
    }

    _ = try runCommand(arguments: arguments)
    guard FileManager.default.fileExists(atPath: outputURL.path) else {
      throw VersionedCatalogBridgeError.missingFetchedFile
    }
    let data = try Data(contentsOf: outputURL)
    return data
  }

  private func runCommand(arguments: [String]) throws -> Data {
    guard configuration.timeoutSeconds > 0 else {
      throw VersionedCatalogBridgeError.invalidConfiguration("timeoutSeconds must be positive")
    }

    let process = Process()
    process.executableURL = configuration.pythonExecutable
    process.currentDirectoryURL = configuration.workingDirectory
    process.arguments = arguments

    var environment = ProcessInfo.processInfo.environment
    environment["PYTHONIOENCODING"] = "utf-8"
    if let extraPythonPath = configuration.extraPythonPath {
      let existing = environment["PYTHONPATH"] ?? ""
      environment["PYTHONPATH"] =
        existing.isEmpty ? extraPythonPath.path : "\(extraPythonPath.path):\(existing)"
    }
    process.environment = environment

    let stdoutPipe = Pipe()
    let stderrPipe = Pipe()
    process.standardOutput = stdoutPipe
    process.standardError = stderrPipe

    let exited = DispatchSemaphore(value: 0)
    process.terminationHandler = { _ in
      exited.signal()
    }

    do {
      try process.run()
    } catch {
      throw VersionedCatalogBridgeError.launchFailed(String(describing: error))
    }

    let drainGroup = DispatchGroup()
    final class DataBox: @unchecked Sendable {
      var data = Data()
    }
    let stdoutBox = DataBox()
    drainGroup.enter()
    DispatchQueue.global(qos: .utility).async {
      stdoutBox.data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
      drainGroup.leave()
    }
    drainGroup.enter()
    DispatchQueue.global(qos: .utility).async {
      _ = stderrPipe.fileHandleForReading.readDataToEndOfFile()
      drainGroup.leave()
    }

    let waitResult = exited.wait(timeout: .now() + configuration.timeoutSeconds)
    if waitResult == .timedOut {
      process.terminate()
      _ = exited.wait(timeout: .now() + 2)
      throw VersionedCatalogBridgeError.timedOut
    }

    drainGroup.wait()
    guard process.terminationStatus == 0 else {
      throw VersionedCatalogBridgeError.commandFailed(exitCode: process.terminationStatus)
    }
    return stdoutBox.data
  }
}
