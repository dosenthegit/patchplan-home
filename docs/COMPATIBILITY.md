# Patchplan Home 3.3.0 – compatibility (H-09)

Applies only to Patchplan Home Edition.

## Versions in this release

| Component | Version | Location |
|---|---|---|
| Server (container) | 3.3.0 | `package.json` `version` |
| Agent packages (release) | 3.2.3 | `package.json` `agentVersion`, `release.json` |
| Linux agent (Go) | 3.2.0 | `components.linux` and binary (`--version`) |
| Windows agent (Runner.ps1 + Go engine) | 3.2.0 | `components.windows` |
| Local Guard | 3.2.0 | `components.guard`, `patchplan-guard version`. `build.py` checks `guard/main.go` matches |
| Agent API | 1 | `components.api`, sent by agent as `agentApi` |
| Release schema | `patchplan-home-release-v2` | `release.json`, verified by launcher, `setup.sh`/`Setup.ps1`, maint and Guard |
| Trust store schema | `patchplan-home-trust-v1` | `/etc/patchplan-home-release-trust/release-keys.json` and `C:\Program Files\Patchplan Home Release Trust\release-keys.json` |
| Job journal | schema 2 (`mutationStarted`, `executorLaunched`) | Agent state directories. Schema 1 is read and migrated. |
| Release contents | `patchplan-home-release-contents-v1` | `packaging/release-contents.json`. Installed verifiers require minimum contents, permitting additions in future releases; the gate requires exact contents. |
| Acceptance evidence | `patchplan-home-acceptance-evidence-v2` (requirements `patchplan-home-acceptance-requirements-v2`); v1 explicitly rejected and must be recorded again (K-13) | `release/acceptance-requirements.json`, `docs/RELEASE-ACCEPTANCE.md` |
| Windows task | no execution limit (PT0S), IgnoreNew | Pre-3.3.0 tasks normalized during upgrade and repair. |

The RC5 package version increments independently because the signed deployment and maintenance tool bytes changed to correct full removal. The actual runtime and Guard component versions remain 3.2.0.

## Server 3.3.0 with agents

| Agent version | Status | Behaviour |
|---|---|---|
| 3.2.0 (this release) | **Supported, minimum version for maintenance jobs** | All 3.3.0 protections apply: local holds, journal schema 2, no killing package operations, delivery classes, local release verification, offline maintenance. |
| 2.2.0–3.1.x (including 3.1.9/3.1.10 from 3.2.3) | **Inventory only until the host is upgraded** | Server accepts polling, inventory and reports (API 1). It offers no maintenance jobs (patch/reboot); claims are rejected with 403. Agent status displays *Update required* and *Inventory only*. Older agents lack 3.3.0 protections (H-10, H-04, H-07, N-03, N-13 and N-14) and must not bypass them. Jobs already active during server upgrade may still report. Upgrade via the verifying launcher; scheduled jobs resume with existing enrollment. Minimum maintenance agent version is `minimumMutatingAgent` in `schedule.mjs`. |
| 2.0.158–2.1.x | Migration only | Server returns 403 for claim, Trivy data and removal. Local upgrade required. |
| Older than 2.0.158 or unknown version | Blocked | 426 `Agent 2.0.158 or later required`. |
| `agentApi` other than 1 | Blocked | 426 `Unsupported agent API`. |

The server can never remotely upgrade an agent. `agent-update`, `agent-check`, `go-stage` and runner download return 410. Upgrades are local: via launcher (3.2.3 hosts) or `patchplan-home-maint upgrade` / `Maint-Windows.ps1 -Operation Upgrade` (hosts with 3.3.0 tools).

## Agent with local Guard

| Combination | Status | Comment |
|---|---|---|
| Agent 3.2.0 + Guard 3.2.0 | **Supported** | Always installed and upgraded together from the same signed release. |
| Agent 3.2.0 + Guard 3.1.x | Unsupported | Can only occur after interrupted upgrade. Agent reports `GUARD_VERSION_UNKNOWN`; `patchplan-home-maint repair` (or `Maint-Windows -Operation Repair`) restores a consistent release. Guard 3.1.x lacks `release-verify`, `rotation-verify` and persistent replay boundary. |
| Agent 3.1.x + Guard 3.2.0 | Unsupported | Does not arise during normal installation. |

Local maintenance never passes unknown flags to runtimes older than 3.2.0. `--maintenance-check` is used only with agents reporting 3.2.0 or later; the launcher legacy path handles older hosts.

## Server 3.2.3 with agents 3.2.0

Unsupported and untested. Upgrade the server first, then hosts. Between steps hosts receive inventory only, no maintenance jobs. If the server is rolled back to 3.2.3, agents 3.2.0 retain local holds. However, the old server does not understand `localHold`, `deliveryDiagnostic` or `lateReport`, and its unsigned packages are refused by verifying tools.

## Database and configuration

- 3.3.0 schema changes are additive only: `schedule_result.late_report` and `schedule_runner.local_hold`. Created automatically on startup. Existing data, profiles and schedules retained.
- A 3.2.3 server ignores new columns. Safe server rollback nevertheless restores the pre-upgrade backup (see MIGRATION-ROLLBACK).
- New mandatory configuration: `PATCHPLAN_BACKEND_TRANSPORT` (`tls`, `loopback-proxy` or `isolated-http`; Compose defaults to `loopback-proxy`) and, for `isolated-http`, `PATCHPLAN_TRUSTED_PROXIES`. Without a valid choice or TLS certificate, the server refuses startup. No silent plaintext fallback.
- Restore requires explicit `--tokens=revoke|keep`. `keep` retains only tokens still valid in the current database and is rejected if the database is unavailable.

## Platforms

Agent packages are built for `linux-amd64`, `linux-arm64` and `windows-amd64`. apt, dnf/dnf5, zypper and apk are supported (see SECURITY-MODEL.md). Native verification on individual distributions and Windows was not conducted in the 3.3.0 development environment (see TEST-MATRIX).
