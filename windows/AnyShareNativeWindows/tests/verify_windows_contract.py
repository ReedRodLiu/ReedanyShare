from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "src" / "cfapi_provider.cpp").read_text(encoding="utf-8")
MAIN = (ROOT / "src" / "main.cpp").read_text(encoding="utf-8")
CMAKE = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
BUILD_SCRIPT = (ROOT / "scripts" / "build.ps1").read_text(encoding="utf-8")
MANIFEST = (ROOT / "package" / "AppxManifest.xml").read_text(encoding="utf-8")
PACKAGE_IDENTITY = (ROOT / "scripts" / "package-identity.ps1").read_text(encoding="utf-8")
REGISTER_SCRIPT = (ROOT / "scripts" / "register-package.ps1").read_text(encoding="utf-8")
LAUNCH_SCRIPT = (ROOT / "scripts" / "launch.ps1").read_text(encoding="utf-8")
UNREGISTER_SCRIPT = (ROOT / "scripts" / "unregister-provider.ps1").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
VERSIONED_HEADER = (ROOT / "src" / "versioned_catalog.h").read_text(encoding="utf-8")
VERSIONED_SOURCE = (ROOT / "src" / "versioned_catalog.cpp").read_text(encoding="utf-8")
VERSIONED_BRIDGE_HEADER = (ROOT / "src" / "versioned_bridge.h").read_text(encoding="utf-8")
VERSIONED_BRIDGE_SOURCE = (ROOT / "src" / "versioned_bridge.cpp").read_text(encoding="utf-8")


def strip_cpp_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//.*", "", text)


class WindowsCfapiContractTests(unittest.TestCase):
    def test_uses_official_shell_registration_and_cfapi_lifecycle(self):
        required = [
            "StorageProviderSyncRootInfo",
            "StorageProviderSyncRootManager::Register",
            "StorageProviderSyncRootManager::Unregister",
            "CfGetPlatformInfo",
            "CfConnectSyncRoot",
            "CfCreatePlaceholders",
            "CfGetPlaceholderInfo",
            "CfExecute",
            "CfHydratePlaceholder",
            "CfDehydratePlaceholder",
            "CfDisconnectSyncRoot",
        ]
        for symbol in required:
            with self.subTest(symbol=symbol):
                self.assertIn(symbol, SOURCE)

    def test_package_declares_cloud_files_extension_and_full_trust(self):
        self.assertIn('Category="windows.cloudFiles"', MANIFEST)
        self.assertIn("<desktop3:CloudFiles", MANIFEST)
        self.assertIn('Name="runFullTrust"', MANIFEST)
        self.assertIn('Executable="AnyShareNativeWindows.exe"', MANIFEST)
        self.assertIn('ProcessorArchitecture="x64"', MANIFEST)

    def test_package_assets_exist_and_are_png(self):
        ET.fromstring(MANIFEST)
        assets = sorted((ROOT / "package" / "Assets").glob("*.png"))
        self.assertEqual(len(assets), 4)
        for asset in assets:
            with self.subTest(asset=asset.name):
                data = asset.read_bytes()
                self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
                self.assertTrue(data.endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82"))

    def test_uses_standard_explorer_pin_and_free_space_attributes(self):
        self.assertIn("FILE_ATTRIBUTE_PINNED", SOURCE)
        self.assertIn("FILE_ATTRIBUTE_UNPINNED", SOURCE)
        self.assertIn("FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS", SOURCE)
        self.assertIn("StorageProviderHydrationPolicyModifier::AutoDehydrationAllowed", SOURCE)

    def test_platform_info_uses_the_sdk_three_dword_layout(self):
        start = SOURCE.index("CF_PLATFORM_INFO platform_info")
        end = SOURCE.index("CfGetPlatformInfo", start)
        self.assertNotIn("StructSize", SOURCE[start:end])
        self.assertIn("CfGetPlatformInfo(&platform_info)", SOURCE[start:end + 40])

    def test_placeholder_and_hydration_policies_are_narrow(self):
        self.assertIn("StorageProviderHydrationPolicy::Full", SOURCE)
        self.assertIn("StorageProviderHydrationPolicyModifier::AutoDehydrationAllowed", SOURCE)
        self.assertIn("StorageProviderPopulationPolicy::AlwaysFull", SOURCE)
        self.assertIn("AllowPinning(true)", SOURCE)
        self.assertIn("CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC", SOURCE)
        self.assertIn("CF_PLACEHOLDER_CREATE_FLAG_DISABLE_ON_DEMAND_POPULATION", SOURCE)
        self.assertIn("CF_CALLBACK_TYPE_FETCH_DATA", SOURCE)
        self.assertIn("CF_OPERATION_TYPE_TRANSFER_DATA", SOURCE)

    def test_transfer_operation_preserves_callback_request_identity(self):
        start = SOURCE.index("static void CompleteTransfer")
        end = SOURCE.index("void FetchData", start)
        body = SOURCE[start:end]

        self.assertIn("operation_info.CorrelationVector = callback_info->CorrelationVector;", body)
        self.assertIn("operation_info.RequestKey = callback_info->RequestKey;", body)
        self.assertLess(
            body.index("operation_info.CorrelationVector = callback_info->CorrelationVector;"),
            body.index("CfExecute(&operation_info, &operation_parameters)"),
        )
        self.assertLess(
            body.index("operation_info.RequestKey = callback_info->RequestKey;"),
            body.index("CfExecute(&operation_info, &operation_parameters)"),
        )

    def test_shell_registration_requires_package_identity(self):
        start = SOURCE.index("void RequirePackageIdentity")
        end = SOURCE.index("std::wstring HResultText", start)
        package_identity = SOURCE[start:end]

        self.assertIn("GetCurrentPackageFullName", package_identity)
        self.assertIn("APPMODEL_ERROR_NO_PACKAGE", package_identity)
        self.assertIn("The provider must be launched from the registered development package", package_identity)
        self.assertIn("GetCurrentPackageFamilyName", SOURCE)
        self.assertIn("PackageFamilyNameFromId", SOURCE)
        self.assertIn('kPackageName[] = L"AnyShareNativeWindowsSynthetic"', SOURCE)
        self.assertIn('kPackagePublisher[] = L"CN=AnyShareNativeWindowsSynthetic"', SOURCE)
        self.assertIn("CurrentPackageFamilyName()", package_identity)
        self.assertIn("ExpectedPackageFamilyName()", package_identity)
        self.assertIn("_wcsicmp(current_family.c_str(), expected_family.c_str())", package_identity)
        self.assertIn(
            "The provider is running under an unexpected Windows package family",
            package_identity,
        )

    def test_root_is_fixed_below_current_user_local_app_data(self):
        self.assertIn("FOLDERID_LocalAppData", SOURCE)
        self.assertIn("AnyShareNativeWindowsSynthetic", SOURCE)
        self.assertIn("CloudRoot", SOURCE)
        self.assertNotIn("--root", MAIN)
        self.assertNotIn("wmain(argc", MAIN)

    def test_cli_stdout_uses_utf8_for_non_ascii_paths(self):
        self.assertIn("SetConsoleOutputCP(CP_UTF8)", MAIN)
        self.assertIn("_setmode(_fileno(stdout), _O_U8TEXT)", MAIN)

    def test_existing_or_unexpected_content_is_refused(self):
        self.assertIn("ValidateExistingSyntheticTree", SOURCE)
        self.assertIn("unexpected entries", SOURCE)
        self.assertIn("non-placeholder or mismatched", SOURCE)
        self.assertIn("StorageProviderSyncRootManager::Unregister", SOURCE)

        start = SOURCE.index("int UnregisterSyntheticProvider")
        unregister = SOURCE[start:]
        self.assertLess(
            unregister.index("ValidateExistingSyntheticTree(root)"),
            unregister.index("StorageProviderSyncRootManager::Unregister"),
        )
        self.assertNotIn("std::filesystem::remove", unregister)

    def test_runtime_has_no_network_or_credential_path(self):
        forbidden = [
            r"https?://",
            r"\bWinHttp\b",
            r"\bWinInet\b",
            r"\bInternetOpen",
            r"\bWSAStartup",
            r"\bcurl_",
            r"\bpassword\b",
            r"\bcredential\b",
            r"\bcookie\b",
            r"\bsecret\b",
        ]
        for pattern in forbidden:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, SOURCE, re.IGNORECASE))

    def test_pin_operations_are_cancellable_overlapped_with_bounded_retry(self):
        start = SOURCE.index("bool RunPinStateMonitor")
        end = SOURCE.index("class ProviderRuntime", start)
        monitor = SOURCE[start:end]

        self.assertIn("constexpr DWORD kPinPollMilliseconds = 250;", SOURCE)
        self.assertIn("constexpr DWORD kPinReapMilliseconds = 5000;", SOURCE)
        self.assertIn("constexpr int kPinOperationMaxAttempts = 3;", SOURCE)
        self.assertIn("CfOpenFileWithOplock", monitor)
        self.assertIn("CF_OPEN_FILE_FLAG_EXCLUSIVE", monitor)
        self.assertIn("struct PinOverlappedOperation", monitor)
        self.assertIn("OVERLAPPED overlapped{};", monitor)
        self.assertIn("auto operation = std::make_unique<PinOverlappedOperation>();", monitor)
        self.assertEqual(monitor.count("&operation->overlapped);"), 2)
        self.assertIn("WaitForMultipleObjects(", monitor)
        self.assertIn("WAIT_OBJECT_0 + 1", monitor)
        self.assertIn("CancelIoEx(win32_handle.get(), &operation.overlapped)", monitor)
        self.assertIn("GetOverlappedResult(", monitor)
        self.assertNotIn("&bytes_transferred, TRUE", monitor)
        self.assertIn("operation->completion_event.get(),", monitor)
        self.assertIn("kPinReapMilliseconds", monitor)
        self.assertIn("ERROR_NOT_FOUND", monitor)
        self.assertIn("request.completed", monitor)
        self.assertIn("request.failed_attempts >= kPinOperationMaxAttempts", monitor)
        self.assertIn("WaitForSingleObject(stop_event, kPinPollMilliseconds)", monitor)
        self.assertIn("RunPinStateMonitor(root_, stopping_, stop_event_)", SOURCE)
        self.assertIn("operation.release();", monitor)
        self.assertIn("completion_error == ERROR_IO_PENDING", monitor)
        self.assertIn("completion_error == ERROR_IO_INCOMPLETE", monitor)
        self.assertIn("Refusing to free pending OVERLAPPED resources", monitor)
        self.assertIn("return false;", monitor)
        self.assertIn("bool RunPinStateMonitor", SOURCE)
        self.assertIn("pin_monitor_reaped_ = RunPinStateMonitor", SOURCE)
        self.assertNotIn("INFINITE", monitor)
        self.assertNotIn("std::this_thread::sleep_for", monitor)

    def test_dehydration_uses_exclusive_oplock_protected_handle(self):
        start = SOURCE.index("bool RunPinStateMonitor")
        end = SOURCE.index("class ProviderRuntime", start)
        monitor = SOURCE[start:end]

        self.assertIn("CfOpenFileWithOplock(", monitor)
        self.assertIn("CF_OPEN_FILE_FLAG_EXCLUSIVE", monitor)
        self.assertIn("CfCloseHandle(", SOURCE)
        self.assertIn("CfReferenceProtectedHandle(", SOURCE)
        self.assertIn("CfGetWin32HandleFromProtectedHandle(", SOURCE)
        self.assertIn("CfReleaseProtectedHandle(", SOURCE)
        self.assertIn("ReferencedWin32Handle win32_handle", monitor)
        self.assertNotIn("CreateFileW(", monitor)
        self.assertLess(
            monitor.index("CfOpenFileWithOplock("),
            monitor.index("CfDehydratePlaceholder("),
        )

    def test_shutdown_skips_cleanup_when_cancelled_io_cannot_be_reaped(self):
        start = SOURCE.index("if (!pin_monitor_reaped_)")
        end = SOURCE.index("DisconnectCallbacks();", start)
        shutdown = SOURCE[start:end]

        self.assertIn("Provider shutdown stopped without releasing pending pin resources", shutdown)
        self.assertIn("return 1;", shutdown)
        self.assertNotIn("CloseHandle", shutdown)

    def test_monitor_failure_wakes_the_main_provider_thread(self):
        start = SOURCE.index("void MonitorPinState()")
        end = SOURCE.index("void RegisterSyncRoot()", start)
        monitor = SOURCE[start:end]

        self.assertIn("pin_monitor_reaped_ = RunPinStateMonitor", monitor)
        self.assertIn("if (!pin_monitor_reaped_)", monitor)
        self.assertIn("SetEvent(stop_event_)", monitor)

    def test_package_scripts_bind_name_publisher_architecture_and_install_path(self):
        manifest_root = ET.fromstring(MANIFEST)
        identity = manifest_root.find("{http://schemas.microsoft.com/appx/manifest/foundation/windows10}Identity")
        self.assertIsNotNone(identity)
        self.assertEqual(identity.attrib["Name"], "AnyShareNativeWindowsSynthetic")
        self.assertEqual(identity.attrib["Publisher"], "CN=AnyShareNativeWindowsSynthetic")
        self.assertEqual(identity.attrib["ProcessorArchitecture"].upper(), "X64")
        self.assertIn('$script:SyntheticPackageName = "AnyShareNativeWindowsSynthetic"', PACKAGE_IDENTITY)
        self.assertIn(
            '$script:SyntheticPackagePublisher = "CN=AnyShareNativeWindowsSynthetic"',
            PACKAGE_IDENTITY,
        )
        self.assertIn('$script:SyntheticPackageArchitecture = "X64"', PACKAGE_IDENTITY)
        self.assertIn("$_.Publisher -ceq $script:SyntheticPackagePublisher", PACKAGE_IDENTITY)
        self.assertIn(
            "$_.Architecture.ToString() -ceq $script:SyntheticPackageArchitecture",
            PACKAGE_IDENTITY,
        )
        self.assertIn("[StringComparer]::OrdinalIgnoreCase.Equals(", PACKAGE_IDENTITY)
        self.assertIn("Get-SyntheticPackage", REGISTER_SCRIPT)
        self.assertIn("Get-SyntheticPackage", LAUNCH_SCRIPT)
        self.assertIn("Get-SyntheticPackage", UNREGISTER_SCRIPT)
        self.assertNotIn("Sort-Object", REGISTER_SCRIPT + LAUNCH_SCRIPT + UNREGISTER_SCRIPT)

    def test_manifest_does_not_rely_on_a_colliding_execution_alias(self):
        manifest_root = ET.fromstring(MANIFEST)
        namespace = "http://schemas.microsoft.com/appx/manifest/uap/windows10/5"
        aliases = [
            extension
            for extension in manifest_root.iter(f"{{{namespace}}}Extension")
            if extension.attrib.get("Category") == "windows.appExecutionAlias"
        ]
        self.assertEqual(aliases, [])
        self.assertNotIn("SyntheticExecutionAlias", PACKAGE_IDENTITY)

    def test_unregister_activates_the_verified_package_identity_without_cleanup(self):
        combined_scripts = PACKAGE_IDENTITY + REGISTER_SCRIPT + LAUNCH_SCRIPT + UNREGISTER_SCRIPT
        self.assertIn("Invoke-SyntheticPackageCommand", UNREGISTER_SCRIPT)
        self.assertIn("-Arguments \"unregister\"", UNREGISTER_SCRIPT)
        self.assertIn("Invoke-CommandInDesktopPackage", PACKAGE_IDENTITY)
        self.assertIn("-PackageFamilyName $Package.PackageFamilyName", PACKAGE_IDENTITY)
        self.assertIn("-AppId $script:SyntheticAppId", PACKAGE_IDENTITY)
        self.assertIn("-Command $Command", PACKAGE_IDENTITY)
        self.assertIn("-Args $Arguments", PACKAGE_IDENTITY)
        self.assertIn("-PreventBreakaway", PACKAGE_IDENTITY)
        self.assertIn("$Process.WaitForExit()", PACKAGE_IDENTITY)
        self.assertIn("$ExitCode = $Process.ExitCode", PACKAGE_IDENTITY)
        self.assertIn("StorageProviderSyncRootManager", UNREGISTER_SCRIPT)
        self.assertIn("$type::Unregister(`$id)", UNREGISTER_SCRIPT)
        self.assertIn("powershell.exe -NoProfile", UNREGISTER_SCRIPT)
        self.assertIn("0x80070490", UNREGISTER_SCRIPT)
        self.assertIn("-2147023728", UNREGISTER_SCRIPT)
        self.assertNotIn("-2147024752", UNREGISTER_SCRIPT)
        self.assertIn("GetCurrentSyncRoots()", UNREGISTER_SCRIPT)
        self.assertIn("Where-Object { `$_.Id -eq '$SyncRootId' }", UNREGISTER_SCRIPT)
        self.assertIn("Write-Output ('FOUND|' + `$root.Id + '|' + `$root.Path.Path)", UNREGISTER_SCRIPT)
        self.assertIn("Get-SyncRootRegistration -SyncRootId $SyncRootId", UNREGISTER_SCRIPT)
        self.assertIn("RegistrationAfter", UNREGISTER_SCRIPT)
        self.assertIn("NOTFOUND", UNREGISTER_SCRIPT)
        self.assertIn("ReparsePoint", UNREGISTER_SCRIPT)
        self.assertIn("CloudRoot", UNREGISTER_SCRIPT)
        self.assertIn("if ($DirectResult -notin @('UNREGISTERED', 'ALREADY_UNREGISTERED')) {", UNREGISTER_SCRIPT)
        self.assertIn("The package and fixed synthetic files were preserved.", UNREGISTER_SCRIPT)
        self.assertNotIn("AliasPath", UNREGISTER_SCRIPT)
        self.assertNotIn("Remove-AppxPackage", UNREGISTER_SCRIPT)
        self.assertNotIn("Remove-Item", UNREGISTER_SCRIPT)
        self.assertIn("verified package family", README.lower())

    def test_launch_uses_exact_packaged_application_identity(self):
        self.assertIn('$Aumid = "$($Package.PackageFamilyName)!$script:SyntheticAppId"', LAUNCH_SCRIPT)
        self.assertIn('Start-Process -FilePath "explorer.exe" -ArgumentList "shell:AppsFolder\\$Aumid"', LAUNCH_SCRIPT)
        self.assertNotIn("Invoke-CommandInDesktopPackage", LAUNCH_SCRIPT)

    def test_windows_build_links_cfapi_and_shell_libraries(self):
        self.assertIn("cldapi", CMAKE)
        self.assertIn("windowsapp", CMAKE)
        self.assertIn("shell32", CMAKE)
        self.assertIn("advapi32", CMAKE)
        self.assertIn("/W4", CMAKE)
        self.assertIn("/permissive-", CMAKE)

    def test_build_discovers_installed_visual_studio_and_uses_ninja(self):
        self.assertNotIn("Visual Studio 17 2022", BUILD_SCRIPT)
        self.assertIn("Launch-VsDevShell.ps1", BUILD_SCRIPT)
        self.assertIn("-VsInstallationPath", BUILD_SCRIPT)
        self.assertIn("-Arch x64", BUILD_SCRIPT)
        self.assertIn("-HostArch x64", BUILD_SCRIPT)
        self.assertIn('-G "Ninja"', BUILD_SCRIPT)
        self.assertIn("CMAKE_MAKE_PROGRAM", BUILD_SCRIPT)
        self.assertIn("VisualStudioPath", BUILD_SCRIPT)
        self.assertIn("CMakePath", BUILD_SCRIPT)
        self.assertIn("NinjaPath", BUILD_SCRIPT)
        self.assertIn("package_identity_tests.ps1", BUILD_SCRIPT)
        self.assertNotIn("register-package.ps1", BUILD_SCRIPT)

    def test_build_uses_the_developer_shell_sdk_environment(self):
        self.assertNotIn("$ENV{ProgramFiles(x86)}", CMAKE)
        self.assertIn("WindowsSdkDir", CMAKE)
        self.assertIn("WindowsSDKVersion", CMAKE)

    def test_vs18_build_uses_sdk_status_types_and_suppresses_retired_coroutines(self):
        self.assertIn("WIN32_NO_STATUS", SOURCE)
        self.assertIn("#include <winternl.h>", SOURCE)
        self.assertIn("#include <ntstatus.h>", SOURCE)
        self.assertIn("_SILENCE_EXPERIMENTAL_COROUTINE_DEPRECATION_WARNINGS", CMAKE)


class VersionedCatalogContractTests(unittest.TestCase):
    def test_versioned_catalog_module_is_wired_into_cmake(self):
        self.assertIn("versioned_catalog.cpp", CMAKE)
        self.assertTrue((ROOT / "src" / "versioned_catalog.h").is_file())
        self.assertTrue((ROOT / "src" / "versioned_catalog.cpp").is_file())

    def test_schema_and_identity_contract_are_present(self):
        self.assertIn('anyshare-version-catalog-v1', VERSIONED_SOURCE)
        self.assertIn('L"dir|"', VERSIONED_SOURCE)
        self.assertIn('L"file|"', VERSIONED_SOURCE)
        self.assertIn("VersionCatalog::Parse", VERSIONED_SOURCE)
        self.assertIn("VerifyAndReadRange", VERSIONED_SOURCE)

    def test_utf8_non_ascii_paths_are_converted_to_utf16(self):
        self.assertIn("Utf8ToWide", VERSIONED_SOURCE)
        self.assertIn("WideToUtf8", VERSIONED_SOURCE)
        self.assertIn("std::wstring", VERSIONED_SOURCE)

    def test_verified_reads_reject_bad_size_and_hash(self):
        self.assertIn("version content length does not match", VERSIONED_SOURCE)
        self.assertIn("SHA-256 does not match", VERSIONED_SOURCE)
        self.assertIn("throw std::invalid_argument", VERSIONED_SOURCE)

    def test_relative_path_and_identity_validation_are_strict(self):
        for forbidden in ["..", "/", "\\\\", "\\0"]:
            with self.subTest(forbidden=forbidden):
                self.assertIn(forbidden, VERSIONED_SOURCE)
        self.assertIn("IsControlCodePoint", VERSIONED_SOURCE)
        self.assertIn("WindowsReservedNames", VERSIONED_SOURCE)

    def test_conflicts_are_preserved(self):
        self.assertIn("conflicts_", VERSIONED_SOURCE)
        self.assertIn("conflicts()", VERSIONED_HEADER)
        self.assertIn("VersionCatalogConflict", VERSIONED_HEADER)

    def test_versioned_runtime_has_no_network_or_credential_path(self):
        forbidden = [
            r"https?://",
            r"\bWinHttp\b",
            r"\bWinInet\b",
            r"\bInternetOpen",
            r"\bWSAStartup",
            r"\bcurl_",
            r"\bpassword\b",
            r"\bcredential\b",
            r"\bcookie\b",
            r"\bsecret\b",
        ]
        for pattern in forbidden:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, VERSIONED_SOURCE, re.IGNORECASE))


class VersionedBridgeContractTests(unittest.TestCase):
    def test_versioned_bridge_module_is_wired_into_cmake(self):
        self.assertIn("versioned_bridge.cpp", CMAKE)
        self.assertTrue((ROOT / "src" / "versioned_bridge.h").is_file())
        self.assertTrue((ROOT / "src" / "versioned_bridge.cpp").is_file())

    def test_bridge_uses_createprocess_without_shell(self):
        self.assertIn("CreateProcessW", VERSIONED_BRIDGE_SOURCE)
        self.assertNotIn("system(", VERSIONED_BRIDGE_SOURCE)
        self.assertNotIn("ShellExecute", VERSIONED_BRIDGE_SOURCE)

    def test_bridge_exposes_catalog_and_verified_bytes(self):
        self.assertIn("FetchCatalog", VERSIONED_BRIDGE_SOURCE)
        self.assertIn("FetchVerifiedBytes", VERSIONED_BRIDGE_SOURCE)
        self.assertIn("VersionCatalog::Parse", VERSIONED_BRIDGE_SOURCE)
        self.assertIn("VerifyAndReadRange", VERSIONED_BRIDGE_SOURCE)

    def test_bridge_cleans_temp_files(self):
        self.assertIn("std::filesystem::remove", VERSIONED_BRIDGE_SOURCE)

    def test_bridge_passes_global_config_before_version_subcommand(self):
        source = strip_cpp_comments(VERSIONED_BRIDGE_SOURCE)
        for function_name, subcommand in (
            ("FetchCatalog", "version-list"),
            ("FetchVerifiedBytes", "version-fetch"),
            ("PublishFile", "version-publish"),
        ):
            with self.subTest(function=function_name):
                start = source.index(f"VersionedBridge::{function_name}(")
                next_start = source.find("\nVersionedBridge::", start + 1)
                body = source[start:] if next_start == -1 else source[start:next_start]
                config_position = body.index('L"--config"')
                subcommand_position = body.index(f'L"{subcommand}"')
                self.assertLess(config_position, subcommand_position)

    def test_cfapi_maps_bridge_failures_to_explicit_statuses(self):
        source = strip_cpp_comments(SOURCE)
        versioned_source = strip_cpp_comments(VERSIONED_SOURCE)
        self.assertIn("NtStatusForVersionedFailure", source)
        self.assertIn("RunVersionedProvider", source)
        self.assertIn("CF_CALLBACK_TYPE_FETCH_DATA", source)
        self.assertIn("VersionedBridge", source)
        self.assertIn("FetchCatalog", source)
        self.assertIn("FetchVerifiedBytes", source)
        self.assertIn("VerifyAndReadRange", versioned_source)
        self.assertIn("STATUS_CLOUD_FILE_NETWORK_UNAVAILABLE", versioned_source)
        self.assertIn("STATUS_FILE_CORRUPT_ERROR", versioned_source)

    def test_versioned_publish_scans_hydrated_files_and_skips_temp_or_online_only_entries(self):
        source = strip_cpp_comments(SOURCE)
        runtime_start = source.index("class VersionedProviderRuntime")
        runtime_end = source.index("VersionedProviderRuntime* VersionedProviderRuntime::active_", runtime_start)
        runtime = source[runtime_start:runtime_end]

        scan_start = runtime.index("ScanHydratedLocalFiles()")
        scan_end = runtime.index("UpdatePublishedPlaceholder(", scan_start)
        scan = runtime[scan_start:scan_end]
        self.assertIn("FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS", scan)
        self.assertIn("IsTempSavePath(normalized)", scan)
        self.assertLess(
            scan.index("IsTempSavePath(normalized)"),
            scan.index("signatures[normalized] = signature;"),
        )
        self.assertLess(
            scan.index("FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS"),
            scan.index("signatures[normalized] = signature;"),
        )
        self.assertIn("ReadHydratedLocalFile", runtime)
        self.assertIn("Refusing to read an online-only placeholder", runtime)
        self.assertIn("WaitForSingleObject(stop_event_, kPublishPollMilliseconds)", runtime)
        self.assertIn("bridge_.PublishFile(", runtime)
        self.assertIn("ComputeSha256Hex(local_bytes)", runtime)
        self.assertIn("catalog_.UpsertEntry(published_entry)", runtime)
        self.assertIn("CfConvertToPlaceholder(", runtime)
        self.assertIn("CfUpdatePlaceholder(", runtime)
        self.assertIn("CF_CONVERT_FLAG_MARK_IN_SYNC", runtime)
        self.assertIn("CF_UPDATE_FLAG_MARK_IN_SYNC", runtime)
        self.assertIn("LogPublishFailure(stage, relative_path, error.what())", runtime)
        self.assertIn("std::flush", runtime)

    def test_bridge_runtime_has_no_network_or_credential_path(self):
        forbidden = [
            r"https?://",
            r"\bWinHttp\b",
            r"\bWinInet\b",
            r"\bInternetOpen",
            r"\bWSAStartup",
            r"\bcurl_",
            r"\bpassword\b",
            r"\bcredential\b",
            r"\bcookie\b",
            r"\bsecret\b",
        ]
        for pattern in forbidden:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, VERSIONED_BRIDGE_SOURCE, re.IGNORECASE))


    def test_versioned_safe_release_protects_unsynced_files(self):
        source = strip_cpp_comments(SOURCE)
        start = source.index("bool RunPinStateMonitorPaths")
        end = source.index("bool RunPinStateMonitor(", start)
        monitor = source[start:end]
        self.assertIn("std::function<bool(const std::wstring&)>", monitor)
        self.assertIn("can_dehydrate", monitor)
        self.assertIn("Skipped dehydration (unsynced/protected):", monitor)
        self.assertLess(
            monitor.index("can_dehydrate"),
            monitor.index("CfDehydratePlaceholder"),
        )

        runtime_start = source.index("class VersionedProviderRuntime")
        runtime_end = source.index(
            "VersionedProviderRuntime* VersionedProviderRuntime::active_",
            runtime_start,
        )
        runtime = source[runtime_start:runtime_end]
        self.assertIn("unsynced_paths_", runtime)
        self.assertIn("std::set<std::wstring>", runtime)
        self.assertIn("CanDehydrate", runtime)
        self.assertIn("catalog_mutex_", runtime)

    def test_versioned_runtime_supports_offline_cache_reconcile_and_retry(self):
        self.assertIn("LoadCatalogCache(cache_path)", SOURCE)
        self.assertIn("SaveCatalogCacheAtomic(cache_path, catalog_payload", SOURCE)
        self.assertIn("LoadUnsyncedPaths(ResolveVersionedUnsyncedStatePath", SOURCE)
        self.assertIn("PersistUnsyncedPaths", SOURCE)
        self.assertIn("IsRetryableVersionedFetchFailure(first_error.what(), 0)", SOURCE)
        self.assertIn("failed_signatures_.clear()", SOURCE)
        self.assertIn("NtStatusForVersionedFailure(error.what())", SOURCE)

    def test_versioned_single_placeholder_mismatch_is_isolated(self):
        self.assertIn("ClassifyExistingVersionedPlaceholder(", SOURCE)
        self.assertIn("ExistingPlaceholderAction::IsolateIdentityMismatch", SOURCE)
        start = SOURCE.index("void CreateVersionedPlaceholders()")
        end = SOURCE.index("\n    void ", start)
        body = SOURCE[start:end]
        self.assertIn("catch (const std::exception& error)", body)
        self.assertIn("LogPublishFailure(L\"placeholder\", placeholder.relative_path", body)
        self.assertIn("unsynced_paths_.insert(placeholder.relative_path)", body)
        self.assertIn("PersistUnsyncedPaths();", body)

    def test_versioned_free_up_space_acknowledges_dehydration_without_losing_identity(self):
        self.assertIn("CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE", SOURCE)
        start = SOURCE.index("void AcknowledgeDehydration(")
        end = SOURCE.index("\n    void FetchData(", start)
        handler = SOURCE[start:end]
        self.assertIn("CF_OPERATION_TYPE_ACK_DEHYDRATE", handler)
        self.assertIn("CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE", handler)
        self.assertIn("AckDehydrate.FileIdentity =", handler)
        self.assertIn("callback_info->FileIdentityLength", handler)
        self.assertIn("STATUS_CLOUD_FILE_DEHYDRATION_DISALLOWED", handler)
        self.assertIn("DecideDehydrationAcknowledgement(", handler)

    def test_versioned_runtime_refreshes_catalog_every_30_seconds(self):
        source = (ROOT / "src" / "versioned_resilience.cpp").read_text(encoding="utf-8")
        header = (ROOT / "src" / "versioned_resilience.h").read_text(encoding="utf-8")
        provider = SOURCE
        self.assertIn("kVersionedCatalogRefreshInterval{30000}", header)
        self.assertIn("IsCatalogRefreshDue", source)
        self.assertIn("RunVersionedCatalogRefreshMonitor", provider)
        self.assertIn("refresh_thread_", provider)
        self.assertIn("RefreshCatalogFromRemote", provider)
        self.assertIn("kPublishPollMilliseconds", provider)
        self.assertIn("IsCatalogRefreshDue(now, last_attempt)", provider)

    def test_versioned_conflicts_are_materialized_and_presented_locally(self):
        source = strip_cpp_comments(SOURCE)
        resilience = (ROOT / "src" / "versioned_resilience.cpp").read_text(encoding="utf-8")
        header = (ROOT / "src" / "versioned_resilience.h").read_text(encoding="utf-8")

        self.assertIn("BuildVersionedConflictNoticeText", header)
        self.assertIn("BuildVersionedConflictNoticeText", resilience)
        self.assertIn("检测到 AnyShare 同步冲突", resilience)
        self.assertIn(".anyshare-sync-conflicts", resilience)
        self.assertIn("ConflictCopyRelativePath(relative_path, record_id)", resilience)

        runtime_start = source.index("class VersionedProviderRuntime")
        runtime_end = source.index(
            "VersionedProviderRuntime* VersionedProviderRuntime::active_",
            runtime_start,
        )
        runtime = source[runtime_start:runtime_end]
        self.assertIn("MaterializeVersionedConflicts();", runtime)
        self.assertIn("bridge_.FetchVerifiedRecord(head_id, fetch_temp)", runtime)
        self.assertIn("BuildVersionedConflictNoticeText(", runtime)
        self.assertIn("WriteConflictFileAtomic(copy_full, verified)", runtime)
        self.assertIn("WriteConflictFileAtomic(notice_full, desired_notice)", runtime)
        self.assertIn("SaveVersionedConflictStateAtomic(", runtime)
        self.assertIn("LoadVersionedConflictState(state_path)", runtime)
        self.assertIn("retained_reserved_paths", runtime)
        self.assertIn("IsReservedConflictPath(*it)", runtime)

        scan_start = runtime.index("ScanHydratedLocalFiles()")
        scan_end = runtime.index("UpdatePublishedPlaceholder(", scan_start)
        scan = runtime[scan_start:scan_end]
        self.assertIn("IsReservedConflictPath(normalized)", scan)

        dehydrate_start = runtime.index("CanDehydrate(")
        dehydrate_end = runtime.index("AcknowledgeDehydration(", dehydrate_start)
        self.assertIn("IsReservedConflictPath", runtime[dehydrate_start:dehydrate_end])

        materialize_start = runtime.index("void MaterializeVersionedConflicts()")
        materialize_end = runtime.index("void RefreshCatalogFromRemote()", materialize_start)
        materialize = runtime[materialize_start:materialize_end]
        self.assertNotIn("gsn://", materialize)
        self.assertNotIn("docid", materialize.lower())
        self.assertIn("anyshare-windows-conflicts-v2", resilience)


if __name__ == "__main__":
    unittest.main()
