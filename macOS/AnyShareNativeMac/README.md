# AnyShare native macOS File Provider prototype

This directory contains a macOS-only File Provider prototype using Apple's replicated File Provider API with a distinct synthetic domain and small nested fixtures. It does not contain AnyShare transport code, credentials, production paths, or production-domain IDs.

## Built surface

- `AnyShareNativeMacPrototype.app`: host app that registers the synthetic domain only after an explicit button press and opens the resulting user-visible location in Finder.
- `AnyShareNativeMacFileProvider.appex`: replicated `NSFileProviderReplicatedExtension`.
- Synthetic domain identifier: `com.reedrodliu.anyshare.native-macos.synthetic-test`.
- Synthetic fixtures:
  - `Documents/welcome.txt`
  - `Documents/Nested/sample.json`
- Files return `NSFileProviderContentPolicy.downloadEagerlyAndKeepDownloaded` when the user pins them and `NSFileProviderContentPolicy.downloadLazily` otherwise. Enumeration supplies metadata only. `fetchContents(for:version:request:completionHandler:)` generates a temporary content file only when the system requests materialization.
- The provider exposes `Keep Downloaded` and `Stop Keeping Downloaded` as public `NSFileProviderCustomAction` context-menu actions. Their action names are localization keys backed by `en` and `zh-Hans` `Localizable.strings` resources. Their activation rules use per-item flags so they are shown only for files in the corresponding state. The public File Provider action schema documents the identifier, name, and activation rule. This investigation found no verified public key or API for an action-specific icon, so the plist does not emit one.
- The host exposes an explicit root and working-set re-enumeration button. It only calls `NSFileProviderManager.signalEnumerator` for the existing synthetic domain, without removing, resetting, or registering the domain. The installed SDK applies the working-set signal for replicated extensions and ignores other container signals.
- The host exposes a synthetic-only eviction test button for `fixture.documents.welcome`. It calls `NSFileProviderManager.evictItem(identifier:completionHandler:)` for that file only and reports the returned `NSError` domain and code in the app status. It does not remove or reset the domain, change the keep state, or target the root, group, or other files.
- The sync anchor includes an item metadata generation. Updating from the previous anchor therefore publishes the existing files again with their new action `userInfo` before advancing to the current anchor.
- Per-file keep state is stored in the extension's `NSExtensionFileProviderDocumentGroup` container under `File Provider Storage/Preferences` and survives extension relaunches. The document group uses the macOS `$(TeamIdentifierPrefix)com.reedrodliu.anyshare.native-macos` form rather than an unauthorized `group.*` identifier. The provider verifies that the store can be written before advertising either custom action and reports the underlying store error if an action is invoked while storage is unavailable. Pinning signals the working set, changes the item's metadata version, updates the content policy, and requests a download. Unpinning restores the lazy policy without evicting content; after that change, the system's `Remove Download` action controls user-initiated eviction. `NSExtensionFileProviderAllowsUserControlledEviction` remains enabled.

`NSFileProviderManager.documentStorageURL` is unavailable on macOS in the installed SDK, so the extension reads its document-group identifier from its own `Info.plist` and resolves it with `FileManager.containerURL(forSecurityApplicationGroupIdentifier:)`.

## Apple platform basis

The implementation follows the SDK 27.2 declarations in:

- `FileProvider.framework/Headers/NSFileProviderReplicatedExtension.h`
- `FileProvider.framework/Headers/NSFileProviderItem.h`
- `FileProvider.framework/Headers/NSFileProviderManager.h`

Relevant Apple documentation:

- [Synchronizing the File Provider Extension](https://developer.apple.com/documentation/FileProvider/synchronizing-the-file-provider-extension)
- [fetchContents(for:version:request:completionHandler:)](https://developer.apple.com/documentation/fileprovider/nsfileproviderreplicatedextension/fetchcontents%28for%3Aversion%3Arequest%3Acompletionhandler%3A%29)
- [NSFileProviderManager evictItem(identifier:completionHandler:)](https://developer.apple.com/documentation/fileprovider/nsfileprovidermanager/evictitem%28identifier%3Acompletionhandler%3A%29)
- [NSFileProviderCustomAction](https://developer.apple.com/documentation/fileprovider/nsfileprovidercustomaction)
- [Adding Actions to the Context Menu](https://developer.apple.com/documentation/fileproviderui/adding-actions-to-the-context-menu)
- [NSExtensionFileProviderActions](https://developer.apple.com/documentation/bundleresources/information-property-list/nsextension/nsextensionfileprovideractions)
- [NSFileProviderManager.requestDownloadForItem(withIdentifier:requestedRange:completionHandler:)](https://developer.apple.com/documentation/fileprovider/nsfileprovidermanager/requestdownloadforitem%28withidentifier%3Arequestedrange%3Acompletionhandler%3A%29)
- [App Extension Programming Guide: Creating an App Extension](https://developer.apple.com/library/archive/documentation/General/Conceptual/ExtensibilityPG/ExtensionCreation.html)

`NSFileProviderContentPolicy.downloadEagerlyAndKeepDownloaded` is Apple's provider-facing policy for an item: download eagerly, keep remote updates downloading, and prevent eviction. Finder's visible pin state and the diagnostic field `isKeepDownloaded`, observed through `fileproviderctl evaluate`, are system-side state. The diagnostic field is not declared in the public `NSFileProviderItem` SDK, so it is distinct from the provider's public content policy. The SDK does not establish that `isKeepDownloaded` must be `1` whenever the provider reports content policy `3`; that relationship remains unresolved without an Apple primary source or native acceptance evidence.

## Offline verification

```sh
env CLANG_MODULE_CACHE_PATH="$PWD/macOS/AnyShareNativeMac/.build/module-cache" \
  SWIFTPM_MODULECACHE_OVERRIDE="$PWD/macOS/AnyShareNativeMac/.build/module-cache" \
  swift test --disable-sandbox \
  --package-path macOS/AnyShareNativeMac \
  --scratch-path "$PWD/macOS/AnyShareNativeMac/.build"

xcodebuild \
  -project macOS/AnyShareNativeMac/AnyShareNativeMacPrototype.xcodeproj \
  -scheme AnyShareNativeMacPrototype \
  -configuration Release \
  -derivedDataPath "$PWD/macOS/AnyShareNativeMac/DerivedData" \
  -destination 'platform=macOS' \
  CODE_SIGNING_ALLOWED=NO \
  build
```

The release app is written to `DerivedData/Build/Products/Release/AnyShareNativeMacPrototype.app`. After a Debug test build, the XCTest runner may be invoked directly when `xcodebuild test` is blocked by the environment's sandboxed `testmanagerd` service. Set `BUILT_PRODUCTS_DIR` explicitly so the built-app extension check runs instead of skipping:

```sh
env BUILT_PRODUCTS_DIR="$PWD/macOS/AnyShareNativeMac/DerivedData/Build/Products/Debug" \
  xcrun xctest \
  "$PWD/macOS/AnyShareNativeMac/DerivedData/Build/Products/Debug/AnyShareFileProviderCoreTests.xctest"
```

## Native install and Finder acceptance

Compilation and platform-level unit tests are complete. On the requested host, macOS 27.2.1 build 26B131 arm64, Xcode 27.2 build 27B52, and macOS SDK 27.2, the app was signed with a Personal Team identity. The synthetic domain was registered and enabled for Finder acceptance.

Finder acceptance checks that passed:

1. Opening the synthetic domain in Finder browsed metadata without materializing file data.
2. A demand download of `Documents/welcome.txt` completed.
3. With the file pinned as Keep Downloaded, Test Eviction for Synthetic Welcome File returned `-2008` and did not evict the file.
4. After choosing Stop Keeping Downloaded, Test Eviction for Synthetic Welcome File succeeded. The file remained visible, and a reread matched SHA256 `6f1f05a717dcb7e864fb57b247f13870a01e292f28638595aea02716e7f3d915`.

Host app restart, Finder re-entry into the synthetic directory, and a pinned-file recheck passed. The file remained pinned with provider content policy `3`, and its SHA256 matched `6f1f05a717dcb7e864fb57b247f13870a01e292f28638595aea02716e7f3d915`.

On 2026-12-04, a second user-disconnected offline read succeeded. Independent HTTPS checks against Apple and Microsoft both failed while IPv4 and IPv6 default routes remained present. The file reported 8 blocks before and after the read, and its SHA256 matched the existing value. This observation does not independently prove that every network path was down.

A blank icon remains under investigation.
