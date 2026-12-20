# Windows Home Edition 3.1.7 – review and verification

This version is derived from the complete Home 3.1.6 source archive. It is not a verified production release. The Enterprise repository, project, binaries, data and live installations are not changed. The user must approve a new baseline separately.

## Findings and changes

| Finding in 3.1.6 | Treatment in 3.1.7 |
|---|---|
| CLEAN rejected a managed retained policy due to inverted comparison | Validate retained managed policy and update only locally confirmed flags before enrollment; preserve device and replay state. Restricted always requires independent review. |
| Code redemption preceded local task, runtime and Guard preparation | Prepare local protected components and disabled task first; stage credential file, persist credentials before enabling. Clean up this attempt's unused local files on failed enrollment. |
| Partial registration with no task was not repairable | Verify stored build and local flags, recreate a missing disabled task; recover valid private `runner.json.new` without another code. |
| Repair could enable a task without validating action and principal | Verify exact SYSTEM task, executable, arguments, working directory, private files and matching Guard policy. |
| Failed uninstall could leave a previously enabled task disabled | Restore preflight-paused tasks if removal does not commit; block pending-job removal. Serialize lifecycle actions with a local mutex. |
| Revoked token could prevent local uninstall | Store a pinned offline uninstaller and helper. Manual trusted ZIP remains the fallback for older versions. |
| Inventory channel could leave stale dormant policy during upgrade | Re-pin validated dormant history without changing its flags or identity. |
| Native Guard only checked path/file type, while ACL checks relied on the PowerShell caller | Check native private ACLs, owner, reparse points, corresponding local runtime and active manifest on Windows; runner checks secrets, runtime, logs and journals before loading. |
| Existing transport settings could not be repaired conveniently | Explicit local Repair option to use the verified download's TLS policy with .NET; upgrade preserves existing TLS settings. No certificate bypass. |

Windows Update and system WinGet are the supported Home Windows channels. The project still requires x64 Windows and the standard `C:\Program Files` path; all lifecycle actions are local administrative actions. Existing independent signing/approval requirements, if configured, are not relaxed. A revoked enrollment response that never reached the host cannot be reconstructed; confirm registration in Home and issue a new code. An intact but incomplete older registered runtime can be upgraded without creating missing Guard state; it stays inactive until Repair. A partial filesystem change following power or process loss is not a guaranteed automatically rolled-back transaction. Conflicting histories, tampered files, pending jobs and unsafe paths/ACLs deliberately fail closed.

## Executed in the development environment (Linux)

- Node.js 26.15.0 regression suite: **106 passed, 0 failed** with the exact locked third-party dependencies and `PATCHPLAN_TIMEZONE=Etc/UTC`.
- Six Python test scripts: fixture package and launcher hashes, 23 unit tests (enrollment, online download, Linux package managers, local Guard policy), plus isolated simulated Linux install/remove/recover/clean/upgrade and tamper tests. The Linux isolated test requires the system Python in its chroot fixture.
- Go 1.27.5: `go test` and `go vet` in all three Go modules on Linux. Native Windows Guard and Windows inventory helper built for amd64. Windows-targeted `go vet` completed and the Guard Windows test executable cross-compiled; Windows-only tests were not run.
- Actual production-style native builds for Linux amd64, Linux arm64 and Windows amd64. `packaging/build.py` produced all three real agent archives and both hash-pinned launchers. ZIP integrity and checksum validation performed. These build products are **not** prepackaged in the source ZIP; the complete Docker build generates them locally.
- Actual compiled Linux Guard smoke test in a disposable chroot: integrity and selected patch allowed, bulk/reboot denied, job admission succeeds once, replay and expired job rejected, tampered runtime rejected.

## Windows acceptance still required

No Windows VM, Windows PowerShell, PowerShell 7 or Docker daemon was available in the development environment. The PowerShell parser, scheduled tasks, .NET TLS requests, native Win32 ACL calls and Windows update APIs were not executed here. Cross-compilation is not an end-to-end Windows test. The tests below are included for execution on disposable Windows test machines, before approving this version as the baseline.

### 1. Non-destructive source tests

From the source root, in Windows PowerShell 5.1 and PowerShell 7:

```powershell
.\scripts\home-windows-lifecycle.test.ps1
.\scripts\home-tls.test.ps1
.\scripts\home-guard.test.ps1
```

### 2. Disposable Windows VM lifecycle exercise

Build the image from this exact source and independently read its Windows ZIP SHA-256 from `/app/home-packages/SHA256SUMS`. Copy the matching Windows ZIP to a fresh Windows x64 VM. Run the acceptance test in elevated Windows PowerShell 5.1 from the source root (not on an existing agent). It simulates enrollment and scheduler activation while using the real local task registration, private files, Guard binary, and installer/uninstaller; it does not install real updates. It deliberately leaves protected retired history on the disposable VM. Reset the VM snapshot afterwards.

```powershell
.\scripts\home-windows-acceptance.ps1 -Package 'C:\Test\patchplan-home-3.1.7-windows-amd64.zip' -SHA256 '<independent SHA256>' -DisposableVm
```

### 3. Actual end-to-end Home server and Windows VM

- Build/deploy Home 3.1.7 on the test Docker server, preserving its existing data volume.
- Test clean Windows Update Inventory, Managed and Full separately; check reported flags and `Last contact`, and verify that the task runs as SYSTEM every minute.
- Test the original TLS scenario through the Synology reverse proxy with an appropriate valid certificate. Verify TLS1.3 download, enrollment, inventory, job claim and report. Also check expired/invalid code, incorrect server certificate, and lost response (no automatic POST replay).
- Test an actual permitted Windows Update package (e.g. a currently offered Defender KB) and denied bulk/reboot under Managed; test Full bulk/restart only on a disposable VM. Verify Guard return codes and protected logs.
- Test supported system WinGet on a VM with PowerShell 7 and Microsoft.WinGet.Client installed for AllUsers; check a permitted system application update, no user-scope installation, and no WinGet reboot. Test both independent channels together.
- Upgrade a VM installed with 3.1.6 with active Windows Update and WinGet, then check credentials, pins, policies, replay markers and task state; simulate a denied upgrade while a job is pending.
- Test Repair after successful enrollment, removal with offline/revoked token, task-only/partial state, standard and full removal, and CLEAN/RECOVER with lower and higher **locally confirmed** rights. Ensure pending jobs always block removal and other channel continues unaffected.
- Test ACL tampering on a disposable VM: ordinary users must not be able to read credentials/logs, or write policy, manifests, executables, or task actions. A mismatched build, unexpected task principal and unsafe paths must not activate maintenance. Restore a VM snapshot rather than deleting protected replay state.

No keys, live credentials, environment files, node_modules, built executables, or Enterprise source accompany the delivered source archive. No external publication has been performed.
