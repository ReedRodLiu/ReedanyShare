import SwiftUI

@main
struct AnyShareNativeMacPrototypeApp: App {
  @StateObject private var model = AppModel()

  var body: some Scene {
    WindowGroup {
      VStack(alignment: .leading, spacing: 16) {
        Text("AnyShare native macOS File Provider prototype")
          .font(.title2.bold())

        Text(
          "This build uses only synthetic fixtures. It does not contact AnyShare or read credentials."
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

        Text("Versioned Live Domain (read-only loopback bridge)")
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
        }

        Divider()

        Text("Finder check")
          .font(.headline)
        Text(
          "Open Documents/welcome.txt or Documents/Nested/sample.json. Use Keep Downloaded to pin a file, then Stop Keeping Downloaded to restore user-controlled eviction. The system's Remove Download action is available only after unpinning."
        )
        .fixedSize(horizontal: false, vertical: true)

        Spacer()
      }
      .padding(24)
      .frame(minWidth: 720, minHeight: 360)
    }
  }
}
