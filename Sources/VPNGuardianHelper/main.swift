import Foundation
import VPNGuardianCore

// Root LaunchDaemon started on demand by launchd for its MachService. Activation does no privileged work:
// it checks its own launch, then waits for the owner's single no-argument repair request.
guard geteuid() == 0, getppid() == 1, let owner = HelperContract.ownerUID(CommandLine.arguments) else { exit(1) }
umask(0o077)
guard chdir("/") == 0 else { exit(1) }

let helper = RouteRepairHelper(ownerUID: owner)
let listener = NSXPCListener(machServiceName: HelperContract.machServiceName)
listener.delegate = helper // weak reference; `helper` is a global and lives as long as the process
listener.resume()
dispatchMain()
