import SwiftUI

@main
struct AnyShareNativeMacPrototypeApp: App {
  @StateObject private var model = AppModel()
  @State private var pendingVersionedDomainRemoval = false

  var body: some Scene {
    WindowGroup {
      VStack(alignment: .leading, spacing: 16) {
        Text("AnyShare native macOS File Provider prototype")
          .font(.title2.bold())

        Text(
          "The synthetic test domain uses local fixtures. The versioned live domain uses the loopback bridge on 127.0.0.1:18743."
        )
        .foregroundStyle(.secondary)

        Text("Domain: com.reedrodliu.anyshare.native-macos.synthetic-test")
          .font(.system(.body, design: .monospaced))
          .textSelection(.enabled)

        HStack {
          Button("Register / Verify Test Domain") {
            model.registerTestDomain()
          }
          Button("Open Test Domain in Finder") {
            model.openTestDomainInFinder()
          }
          Button("Signal Root + Working Set Re-enumeration") {
            model.signalTestDomainEnumerators()
          }
          Button("Test Eviction for Synthetic Welcome File") {
            model.evictSyntheticWelcomeDownload()
          }
        }

        Text(
          "The re-enumeration signal refreshes cached synthetic test metadata without removing, resetting, or re-registering the domain."
        )
        .font(.caption)
        .foregroundStyle(.secondary)

        Text(
          "The eviction test calls NSFileProviderManager.evictItem for fixture.documents.welcome only. It does not remove or reset the domain, change keep state, or affect the root, group, or other files."
        )
        .font(.caption)
        .foregroundStyle(.secondary)

        Text(model.status)
          .fixedSize(horizontal: false, vertical: true)
          .padding()
          .frame(maxWidth: .infinity, alignment: .leading)
          .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))

        Divider()

        Text("Versioned Live Domain (loopback bridge)")
          .font(.headline)
        Text("Domain: com.reedrodliu.anyshare.native-macos.versioned-live")
          .font(.system(.caption, design: .monospaced))
          .textSelection(.enabled)
        HStack {
          Button("Register Versioned Domain") {
            model.registerVersionedDomain()
          }
          Button("Open Versioned Domain in Finder") {
            model.openVersionedDomainInFinder()
          }
          Button("Refresh Versioned Metadata") {
            model.refreshVersionedDomain()
          }
          Button("Remove Versioned Domain (Safe Preflight)") {
            model.assessVersionedDomainRemoval { decision in
              Task { @MainActor in
                switch decision {
                case .safe:
                  pendingVersionedDomainRemoval = true
                case .blocked(let reasons):
                  model.setStatus("Versioned domain removal blocked: " + reasons.joined(separator: " "))
                case .unavailable(let reason):
                  model.setStatus("Versioned domain removal unavailable: " + reason)
                }
              }
            }
          }
        }

        Divider()

        Text("Finder check")
          .font(.headline)
        Text(
          "Use Finder's Keep Downloaded / Stop Keeping Downloaded / Remove Download actions, or the host app's safe-preflight removal flow, to verify real File Provider behavior."
        )
        .fixedSize(horizontal: false, vertical: true)

        Spacer()
      }
      .padding(24)
      .frame(minWidth: 720, minHeight: 360)
      .alert("Remove versioned live domain?", isPresented: $pendingVersionedDomainRemoval) {
        Button("Cancel", role: .cancel) {}
        Button("Remove", role: .destructive) {
          model.removeVersionedDomainIfSafe(confirmed: true) { result in
            Task { @MainActor in
              switch result {
              case .removed:
                model.setStatus("Versioned domain removed after safe preflight.")
              case .alreadyUnregistered:
                model.setStatus("Versioned domain was already unregistered.")
              case .blocked(let reasons):
                model.setStatus("Versioned domain removal blocked: " + reasons.joined(separator: " "))
              case .unavailable(let reason):
                model.setStatus("Versioned domain removal unavailable: " + reason)
              case .failed(let message):
                model.setStatus("Versioned domain removal failed: " + message)
              case .confirmationRequired:
                model.setStatus("Versioned domain removal requires explicit confirmation.")
              }
            }
          }
        }
      } message: {
        Text("Preflight passed. This unregisters the versioned live File Provider domain and removes its local provider storage. Protected local changes block removal.")
      }
      .onOpenURL { url in
        guard url.scheme == "anyshare-native" else { return }
        switch url.host {
        case "refresh":
          model.refreshVersionedDomain()
        case "evict":
          let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
          if let identifier = components?.queryItems?.first(where: { $0.name == "id" })?.value {
            model.evictVersionedItem(identifier: identifier)
          } else {
            model.setStatus("Versioned eviction requires an item identifier query parameter.")
          }
        default:
          break
        }
      }
    }
  }
}
