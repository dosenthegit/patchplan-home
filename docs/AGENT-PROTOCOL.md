# Agent protocol, version 1

The complete contract between the server and an agent. There is one variant. Source: `schedule.mjs`, `home-packages.mjs`, `agents/go`, `agents/windows`.

## Transport

- HTTPS only, certificate verified against the system trust store (or a locally configured CA). The agent does not follow redirects.
- `POST` with a JSON object. Limits: poll 1 MiB, other calls 64 KiB, replies 256 KiB.
- `Authorization: Bearer <token>`. An agent token is 64 hexadecimal characters and is stored hashed on the server. It belongs to one host and one channel: `linux`, `windows-update` or `winget`.
- The agent always starts the contact. The server cannot connect to a host.

## Calls

| Call | Credential | Purpose |
|---|---|---|
| `POST /api/runner/enroll` | one-time code `home-<64 hex>`, valid 5 minutes, one use | `{channel}` returns `{channel, token}` |
| `POST /api/runner/poll` | token | status, inventory, job offer and claim |
| `POST /api/runner/report` | token | result of a claimed job |
| `POST /api/runner/uninstall` | token | the channel was removed locally; the token is revoked |
| `GET /install/release-index.json`, `.sig` | none | signed release index |
| `GET /install/launcher/<name>` | none | launcher named in the index |
| `GET /install/package/<platform>/<name>` | token or one-time code | signed package |

Every other path under `/api/runner/` and `/install/` is 404. The server has no call that changes local rights, replaces agent code or removes an agent.

### Poll

Sent by the agent: `agentVersion`, `agentApi: 1`, `agentProfile`, `guardProfile`, `guardVersion` or `guardStatus`, `permissions {account, patch, bulk, reboot}`, `localHold`, optional `inventory`, `trivyEvidence` and `deliveryDiagnostic`. All of it is information for the administrator; the server cannot send it back as policy.

Reply: `inventoryDue`, `inventoryAccepted`, optional `job`, optional `trivyDue`.

A job is offered as `{id, reservation, action, packages, excluded, deadline}` with `action` equal to the channel or `reboot`. An empty `packages` list means all updates. A job is started only by a claim, a second poll with `claim: {id, reservation}` answered by `{accepted: true}`:

1. offer received and checked against the local settings
2. journal `claiming` written and synced
3. claim accepted by the server
4. Guard admits exactly this job (`admit`, once per job ID)
5. journal `executing`, then the operation
6. journal `result`, then report until the server confirms

An interruption before step 4 ends as `CLAIM_ABANDONED`: nothing was executed. After step 5 a recorded result is reported; without one the outcome is `unknown` and the host holds itself (`OUTCOME_UNKNOWN`). Nothing is run twice. A restart is requested at most once and is verified by a new boot identity. Without one after ten minutes the job is `unknown` with `RESTART_NOT_OBSERVED`. The restart may still come, so the host holds itself: no job and no local upgrade, repair or removal until it has started again or a local administrator releases the hold.

### Report

`{id, state, code?, message, …}` with state `running`, `installed`, `verified`, `noop`, `failed`, `action` or `unknown`. The agent keeps the result until it is confirmed.

| Answer | Agent |
|---|---|
| 200 | closes the journal |
| 401, 403, 408, 425, 429, 5xx, no answer | keeps the result and tries again |
| other 4xx | archives the result as rejected evidence and reports that once |

Rejected results are bounded to 50 files and 16 MiB per host; files that belong to an unresolved hold are never removed automatically.

## Errors

| Status | Meaning |
|---|---|
| 400 | invalid message; unknown jobs or states are never guessed |
| 401 | unknown, revoked or expired credential |
| 403 | not HTTPS |
| 409 | conflict, for example host removal pending |
| 426 | agent older than 3.3.0 or another `agentApi` |

## Tokens

- **Create:** an administrator creates a one-time code for a host and channel. Enrollment replaces the previous token of that channel, so enrolling again is the rotation.
- **Revoke:** in Agent management, by local removal, or by restoring a snapshot with `--tokens=revoke`. A revoked token never becomes valid again; `--tokens=keep` compares with the current database.
- Enrollment never changes an approved local policy. On a host that kept its Guard, the administrator chooses RECOVER (same rights) or CLEAN (new rights) locally.

## Validation

Agent and Guard decode with the same strict rules (`shared_strict.go`): one JSON value, valid UTF-8, no duplicate keys, exact key names, size limits. Guard refuses unknown fields; the agent ignores unknown fields in server replies so that the protocol can grow, but never acts on them.
