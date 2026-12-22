# AnyShare native Windows Cloud Files prototype

This directory is an isolated Windows prototype using Microsoft's native Cloud Files API, Cloud Filter API, standard Explorer hydration state, and Shell integration for a synthetic-only sync root. It contains no AnyShare transport, AnyShare login, network client, credentials, real folder identifiers, or operations on an existing sync root.

## Prototype boundary

- Fixed root: `%LOCALAPPDATA%\AnyShareNativeWindowsSynthetic\CloudRoot`.
- The executable accepts no arbitrary sync-root path. It refuses symbolic-link roots, non-NTFS volumes, unexpected files, and recognized files whose placeholder identity does not match this prototype.
- Synthetic tree:
  - `Documents\`
  - `Documents\welcome.txt` (62 bytes)
  - `Documents\Nested\`
  - `Documents\Nested\sample.json` (40 bytes)
- Shell registration uses `Windows.Storage.Provider.StorageProviderSyncRootManager.Register`, the official API that adds the navigation-pane entry and standard `Always keep on this device` / `Free up space` actions. The packaged manifest declares `windows.cloudFiles` and `runFullTrust`.
- Placeholder creation uses `CfCreatePlaceholders`. Directory entries disable on-demand population because this synthetic namespace is complete.
- Explorer/application reads enter the `CF_CALLBACK_TYPE_FETCH_DATA` callback. The provider validates the fixture identity and requested byte range before returning bytes through `CF_OPERATION_TYPE_TRANSFER_DATA`.
- `Always keep on this device` and `Free up space` use Explorer's standard attributes. The provider observes `FILE_ATTRIBUTE_PINNED` and `FILE_ATTRIBUTE_UNPINNED` without reading content, then starts a cancellable overlapped `CfHydratePlaceholder` or `CfDehydratePlaceholder` operation. Both operations use `CfOpenFileWithOplock`; dehydration requests `CF_OPEN_FILE_FLAG_EXCLUSIVE` so it receives the required share-none handle with an RH oplock. Win32 cancellation and completion calls use a temporary `CfReferenceProtectedHandle` reference to the protected handle.
- Pin operations retry at most three times with the normal 250 ms monitor interval. Ctrl+C or an unexpected `WAIT_FAILED` wakes the main provider thread, cancels the pending I/O, and waits at most five seconds for completion. If Windows cannot prove that the operation settled, the provider exits with failure, wakes the main thread, and deliberately retains the pending `OVERLAPPED`, protected handle, and completion event instead of freeing resources that may still be in use.
- Ctrl+C disconnects the provider and leaves the Shell sync-root registration intact. Launching the registered package again reconnects to the same root ID and placeholders. The explicit unregister command first verifies the complete synthetic tree and placeholder identities.

Expected SHA-256 values:

| Relative path | SHA-256 |
| --- | --- |
| `Documents\welcome.txt` | `B16DC2E0D515CDF842BB41B1B4749FA3CFC57A8A14FACF4DC01AE161A894F36F` |
| `Documents\Nested\sample.json` | `EC2490CF95823A4F5799B65B0615AA81DF3AFBAF8C32D64EE0E7B4774F479A12` |

## Windows build

Requirements:

- Windows 10 version 1809 or later, x64.
- An NTFS volume for `%LOCALAPPDATA%`.
- Visual Studio 2022 or newer Build Tools with Desktop development with C++ and the x64 toolchain.
- Windows 10/11 SDK. The project links `cldapi.lib`, `windowsapp.lib`, and the SDK's C++/WinRT headers.
- CMake 3.20 or later and Ninja. `build.ps1` prefers the copies bundled with the selected Visual Studio installation and falls back to `PATH` only after entering that developer environment.
- Windows Developer Mode enabled for per-user registration of the unsigned loose development package.

From `windows\AnyShareNativeWindows`:

```powershell
.\scripts\build.ps1
```

`build.ps1` discovers installed Visual Studio versions, enters the newest x64 developer environment through `Launch-VsDevShell.ps1`, and configures the CMake 3.20+ compatible `Ninja` generator. This deliberately avoids CMake generators tied to a specific Visual Studio version; CMake 3.29, for example, does not list the Visual Studio 18 generator. The script then compiles the provider, runs the native core tests, runs the source/package contract tests and package activation unit tests, and stages `build\package` with `AppxManifest.xml`, assets, and the executable.

For a machine with multiple installations, paths can be made explicit:

```powershell
.\scripts\build.ps1 `
  -VisualStudioPath "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools" `
  -CMakePath "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe" `
  -NinjaPath "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
```

Build, test, and package staging do not register a package, create a sync root, or release content. Registration remains a separate reviewed action. `register-package.ps1` registers the staged layout so the process receives package identity and StorageProvider Shell registration can work. Registration and launch helpers match the development package by exact name, publisher, x64 architecture, and staged install path. They fail instead of falling back to another registered package. The installed process also computes the expected package family from the fixed manifest name and publisher, then rejects any launch whose current package family is different.

On 2026-12-04 the source compiled with Windows 10.0.26300.10075 AMD64, Visual Studio Build Tools 18.8.12009.203, MSVC 14.51.36248.0, and Windows SDK 10.0.26100.0 on NTFS. The native core tests, 23 source/package contract tests, and package activation unit tests passed. Package registration, launch, CFAPI callbacks, dehydration, and Explorer acceptance were not run.

## Run

```powershell
.\scripts\launch.ps1
```

Launching through the registered package activates the executable with package identity. With no command-line arguments, it:

1. Creates only the fixed synthetic root if absent.
2. Refuses unexpected or non-placeholder entries if it already exists.
3. Registers or updates the fixed root with `StorageProviderSyncRootManager.Register`.
4. Connects `FETCH_DATA` callbacks with `CfConnectSyncRoot`.
5. Creates and verifies the four synthetic placeholders.
6. Opens the fixed root in Explorer.
7. Keeps serving metadata and hydration until Ctrl+C.

Ctrl+C only disconnects. The Shell registration remains. Run `launch.ps1` again to reconnect after a provider restart.

After validation, stop the provider with Ctrl+C and remove only its exact Shell registration:

```powershell
.\scripts\unregister-provider.ps1
```

The helper verifies the exact development package and invokes its executable through `Invoke-CommandInDesktopPackage`. Activation is bound to the verified package family and fixed application ID rather than a globally colliding app execution alias. The helper waits for the child process, checks its exit code, and leaves both the package registration and fixed synthetic root in place. The packaged process rechecks its exact package family before it validates the synthetic tree and calls `StorageProviderSyncRootManager.Unregister`.

This removes only the verified Shell sync-root registration. It does not unregister the package or delete `%LOCALAPPDATA%\AnyShareNativeWindowsSynthetic\CloudRoot`.

## Explorer acceptance procedure

Do not point this prototype at any existing AnyShare or other sync root. Use only the fixed path printed by `path` or `acceptance.ps1`.

1. Register and launch the package with `scripts\register-package.ps1` and `scripts\launch.ps1`.
2. Record `scripts\acceptance.ps1` output without `-VerifyFileHashes`, then browse the fixed root in Explorer. Confirm `Documents\welcome.txt` and `Documents\Nested\sample.json` appear at their original relative paths and show cloud-only state. Browsing must not invoke `FETCH_DATA`; the console should not report any file-content read.
3. Open `Documents\welcome.txt` and `Documents\Nested\sample.json`. Confirm their contents and then run `.\scripts\acceptance.ps1 -VerifyFileHashes` to verify both hashes.
4. Select `Documents\welcome.txt`, choose **Always keep on this device**, wait for the cloud-only icon to clear, disconnect networking, and open the file. Verify the same SHA-256.
5. Reconnect networking. Select **Free up space**, wait for cloud-only state to return, and confirm the file remains visible. Open it again and verify the same SHA-256.
6. Press Ctrl+C. Confirm the provider process stops. Run `scripts\launch.ps1` again. Confirm the existing root reconnects and both files open with the expected hashes.
7. Record the actual Windows product/version, build, architecture, NTFS volume, registration command, and whether each step passed.

## Official implementation basis

The implementation was written from the official API documentation and checked against Microsoft's official `Windows-classic-samples` CloudMirror sample. The sample is MIT licensed. No AnyShare code or external sample source files were copied.

- [Build a Cloud Sync Engine that Supports Placeholder Files](https://learn.microsoft.com/en-us/windows/win32/cfapi/build-a-cloud-file-sync-engine)
- [`StorageProviderSyncRootManager`](https://learn.microsoft.com/en-us/uwp/api/windows.storage.provider.storageprovidersyncrootmanager)
- [`StorageProviderSyncRootInfo`](https://learn.microsoft.com/en-us/uwp/api/windows.storage.provider.storageprovidersyncrootinfo)
- [`CfConnectSyncRoot`](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfconnectsyncroot)
- [`CfCreatePlaceholders`](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfcreateplaceholders)
- [`CF_CALLBACK_TYPE`](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/ne-cfapi-cf_callback_type)
- [`CF_CALLBACK_INFO`](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/ns-cfapi-cf_callback_info)
- [`CF_OPERATION_INFO`](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/ns-cfapi-cf_operation_info)
- [`CfHydratePlaceholder`](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfhydrateplaceholder)
- [`CfOpenFileWithOplock`](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfopenfilewithoplock)
- [`CfGetWin32HandleFromProtectedHandle`](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfgetwin32handlefromprotectedhandle)
- [`CancelIoEx`](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex)
- [`GetOverlappedResult`](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresult)
- [Canceling pending I/O operations](https://learn.microsoft.com/en-us/windows/win32/fileio/canceling-pending-i-o-operations)
- [`Invoke-CommandInDesktopPackage`](https://learn.microsoft.com/en-us/powershell/module/appx/invoke-commandindesktoppackage)
- [Package identity overview](https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/package-identity-overview)
- [Microsoft CloudMirror sample](https://github.com/microsoft/Windows-classic-samples/tree/main/Samples/CloudMirror)
