// register_login_item.swift
//
// Registers / unregisters the bundled core LaunchAgent
// (Contents/Library/LaunchAgents/com.reedrodliu.anyshare.core.plist)
// through SMAppService (macOS 13+).
//
// Build (done automatically by build_unified_app.sh):
//   swiftc -O -o anyshare-login-item register_login_item.swift -framework ServiceManagement
//
// Usage:
//   anyshare-login-item status
//   anyshare-login-item register        # SMAppService.agent(plistName:).register()
//   anyshare-login-item unregister
//   anyshare-login-item open-settings   # opens Login Items & Extensions settings
//
// SMAppService only accepts (and only sees) the helper's own bundle's LaunchAgents,
// so run the copy inside ReedAnyshare.app/Contents/MacOS.

import Foundation
import ServiceManagement

let agentPlistName = "com.reedrodliu.anyshare.core.plist"

@available(macOS 13.0, *)
func statusDescription(_ status: SMAppService.Status) -> String {
    switch status {
    case .enabled: return "enabled"
    case .notRegistered: return "not_registered"
    case .requiresApproval: return "requires_approval"
    case .notFound: return "not_found"
    @unknown default: return "unknown"
    }
}

@available(macOS 13.0, *)
func run(_ arguments: [String]) -> Int32 {
    let service = SMAppService.agent(plistName: agentPlistName)
    let command = arguments.count > 1 ? arguments[1] : "status"
    switch command {
    case "status":
        let status = service.status
        print("agent \(agentPlistName): \(statusDescription(status))")
        // requires_approval still means registration succeeded; the user must
        // approve the background item in System Settings > General > Login Items.
        return 0
    case "register":
        do {
            try service.register()
            let status = service.status
            print("agent \(agentPlistName): \(statusDescription(status))")
            if status == .requiresApproval {
                print("Approve ReedAnyshare in System Settings > General > Login Items & Extensions.")
            }
            return 0
        } catch {
            fputs("register failed: \(error.localizedDescription)\n", stderr)
            return 1
        }
    case "unregister":
        do {
            try service.unregister()
            print("agent \(agentPlistName): \(statusDescription(service.status))")
            return 0
        } catch {
            fputs("unregister failed: \(error.localizedDescription)\n", stderr)
            return 1
        }
    case "open-settings":
        SMAppService.openSystemSettingsLoginItems()
        return 0
    case "-h", "--help", "help":
        fputs("usage: anyshare-login-item <status|register|unregister|open-settings>\n", stderr)
        return 0
    default:
        fputs("unknown command: \(command)\nusage: anyshare-login-item <status|register|unregister|open-settings>\n", stderr)
        return 2
    }
}

if #available(macOS 13.0, *) {
    exit(run(CommandLine.arguments))
} else {
    fputs("SMAppService requires macOS 13.0 or later; register a LaunchAgent manually.\n", stderr)
    exit(2)
}
