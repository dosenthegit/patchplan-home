# Agent protocol, version 1

The complete contract between the server and an agent. There is one variant with one optional addition, attempts (3.4.1). Source: `schedule.mjs`, `home-packages.mjs`, `agents/go`, `agents/windows`.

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

Sent by the agent: `agentVersion`, `agentApi: 1`, `agentProfile`, `guardProfile`, `guardVersion` or `guardStatus`, `permissions {account, patch, bulk, reboot}`, `localHold`, optional `jobAttemptsV1`, `inventory`, `trivyEvidence` and `deliveryDiagnostic`. All of it is information for the administrator; the server cannot send it back as policy.

Reply: `inventoryDue`, `inventoryAccepted`, optional `job`, optional `trivyDue`. The report of a failed scan (`inventoryFailure`) is only confirmed, with `inventoryFailureRecorded: true`: since server 3.4.2 it never gets a job, a reservation or a Trivy scan, because an agent may discard that reply. The next normal poll gets them.

A job is offered as `{id, reservation, action, packages, excluded, deadline}` with `action` equal to the channel or `reboot`. An empty `packages` list means all updates. A job is started only by a claim, a second poll with `claim: {id, reservation}` answered by `{accepted: true}`:

1. offer received and checked against the local settings
2. journal `claiming` written and synced
3. claim accepted by the server
4. Guard admits exactly this job (`admit`, once per job ID)
5. journal `executing`, then the operation
6. journal `result`, then report until the server confirms

The Linux agent writes more than that, and earlier. It saves `executing` and an active marker **before** it asks Guard, so that an interruption during the admission can never lead to a second start. `mutationStarted` is set and saved right before the separate executor is launched, although that one still scans, asks APK for its plan and takes the last look (start window, settings, Guard's status and hours, other package operations) before it starts the package manager. Both marks are careful assumptions for the recovery, no statement that a package was changed: what the result says comes from the executor, and a refusal by it is reported as one. The Windows engine journals in the order above, and its worker takes the last look before the first license, download or installation.

Before step 4 a Linux agent asks Guard for its status (nothing is used up) and looks for other package operations. An interruption before step 4 ends as `CLAIM_ABANDONED`: nothing was executed. After step 5 a recorded result is reported; without one the outcome is `unknown` and the host holds itself (`OUTCOME_UNKNOWN`). Nothing is run twice. A restart is requested at most once and is verified by a new boot identity. Without one after ten minutes the job is `unknown` with `RESTART_NOT_OBSERVED`. The restart may still come, so the host holds itself: no job and no local upgrade, repair or removal until it has started again or a local administrator releases the hold.

### Attempts

An agent that can prove that a refused job started nothing sends `jobAttemptsV1: true` with `reserveJob: true`; the server repeats it in the reply. Its jobs then also have `attempt` (1–6), and `id` is a new UUID for every attempt instead of the ID of the run. An agent that gets no `attempt` behaves as 3.3.0. An agent with the *restricted* profile does not send it: the local signature is bound to an ID that is known beforehand.

- One attempt belongs to one run, host, channel and reservation. The report must contain the `reservation`; without the right one the answer is 404.
- An offer that is not claimed within two minutes lapses. The attempt keeps its ID and gets a new reservation. A claimed ID is never offered again.
- The same report again gets the same answer and changes nothing. Another report for an attempt that has ended is kept as evidence (`stale: true`) and changes nothing.
- The mode of a target is fixed with its first attempt. An agent that no longer sends `jobAttemptsV1` gets no further attempt of it.

Only this result is tried again: `state: "action"`, `code: "PACKAGE_MANAGER_BUSY"`, `retryDisposition: "SAFE_PRE_MUTATION_BUSY"`, `mutationStarted: false`, no `installed`, no `packageOutput`, no `reboot`, for a claimed attempt of a package job. The server alone decides about the next attempt: 60, 120, 240, 300 and 300 seconds plus up to ten percent, at most 330, at most six claimed attempts, thirty minutes after the first busy result, never past the start window, never after a cancellation. With `mutationStarted` other than `false` the result is unknown. Without `mutationStarted` and `retryDisposition` it is a refusal: nothing was started, and it is not tried again. That is what every agent sends for a job that must not be retried, and what agent 3.3.0 always sends. `deadline` of a retry is the end of its half hour or of the start window, whichever comes first; the host starts nothing after it.

**Intent.** An agent that sends `jobIntentV1: true` gets `intent` in every offer of a package job; the server repeats the flag in the reply. The agent refuses a job without it from such a server, and any job whose fields do not fit:

| `intent` | `packages` | `versions` | `sources` |
|---|---|---|---|
| `latest` | at least one | none | one text for every package |
| `exact` | at least one | one for every package | Linux: one text for every package |
| `all` | empty | none | none |

A server never sends `latest` to an agent without the flag; it ends that target with `INTENT_UNSUPPORTED`. An offer without `intent` comes from an older server and means what it did there.

**Sources.** What may not change. For `latest` an empty text means that the package was proven current when the terms were fixed; when it is offered after all, the agent starts nothing and the server fixes its terms with the next offer. They never change once they are fixed for a run.

| Channel | Value |
|---|---|
| `linux` | One line for every offered architecture, sorted: name with architecture, tab, repositories as the package manager names them, tab, `origin` |
| `winget` | Name of the catalog source |
| `windows-update` | The UpdateIDs of the KB without revision, sorted, separated by line feeds |

`origin` is up to sixteen fingerprints, separated by commas: the first 32 hexadecimal digits of SHA-256 over the address of a repository without user name and password. The inventory has it for every Linux offer; it is empty when the address is not known. For `exact` the text has to be the same. For `latest` every architecture has to be an approved one and come from an approved repository: with APT and APK one of several is enough, because they join the same file; with DNF and Zypper all of them have to be. The name of a repository counts only when neither side knows an address.

**Versions.** An agent that sends `jobVersionsV1: true` gets `versions` in every offer for exact versions, from the first attempt on, with or without attempts: an object with one text for every package of the job, never for a part of them. They are the same for all attempts of one run on one host. The agent compares them with its own fresh scan and ends the job with `CANDIDATE_CHANGED` or `CANDIDATE_UNCLEAR` before anything is started when the host offers something else, cannot say, has only some of the versions or cannot install an exact one. The values are only compared. What a command contains comes from the scan of the agent. An offer for the latest version or for all updates has no `versions`.

| Channel | Value |
|---|---|
| `linux` | The version |
| `winget` | Version, line feed, name of the catalog source |
| `windows-update` | `<UpdateID>.<revision>` of every offered update with that KB, sorted, separated by line feeds |

An installed package can have `current: true` (the package manager itself confirms that nothing newer is allowed, and a repository or catalog has this version) and `held: true` (a local lock). The Windows Update inventory has `updateIdentities: true` and `identity` for every offered and installed update; it is left empty when Windows Update does not give one.

Before every offer and again at every claim the server checks the inventory of hosts, removal, a hold of any agent of the host, reported rights, maintenance window, the ordered versions, exceptions, pilot, limits and a complete inventory from after the busy result.

### Report

`{id, state, code?, message, …}`, for an attempt also `reservation` and, if nothing was started because the package manager was busy, `retryDisposition` and `mutationStarted`. The state is `installed`, `verified`, `noop`, `failed`, `action` or `unknown`. The agent keeps the result until it is confirmed. 

Two more fields are evidence for the server. The text in `installed` is only for people.

- `changes`: `{complete, rows}`, at most 500 rows and 28,000 bytes. Linux: `{id, to}` for every package that differs before and after the job, named as in the inventory; an empty `to` is a removal. WinGet: `{id, to, source}`. Windows Update: `{id, identity}`, the KB numbers as in the inventory. A list that is too long is sent as `complete: false` without rows. One row that identifies nothing, or a name twice, makes the server treat it as not complete.
- `outcomes`: for each named package `{id, state, from?, to?}` with the state `updated`, `current`, `unchanged`, `other`, `offered`, `missing`, `held`, `source` or `unknown`. A list with a package that the job did not name is not stored.

`packageOutput` is stored when the package manager has run: with a result without a code, and with `PACKAGE_MANAGER_FAILED`, `VERSION_NOT_CONFIRMED`, `SOURCE_NOT_CONFIRMED`, `PARTIAL_RESULT`, `PLAN_NOT_ALLOWED`, `PLAN_NOT_USABLE`, `LOCAL_POLICY_CHANGED`, `OUTCOME_UNKNOWN` and `LOCAL_OPERATION_FAILED`. For the two `PLAN_` codes it is the answer of a simulation: nothing was changed. The server removes control characters, addresses, values after words like password or token, bearer values and hexadecimal strings of 32 characters or more, and keeps the last 16,000 characters. With any other code it stores only that there was output.

The pages, mails and reports translate state and code in one place (`jobStatus` in `public/model.js`). The stored values stay as they were sent.

| Shown | State and code |
|---|---|
| Queued, Running | `waiting`, `running` |
| Completed | `installed`, `verified`, `noop` |
| Blocked | `action` with a code that is sent only before a package changes, or a job that never started; `missed` with the addition *start window missed* |
| Failed | `failed` |
| Result requires review | `action` with `PARTIAL_RESULT`, `VERSION_NOT_CONFIRMED`, `LOCAL_POLICY_CHANGED` or `SOURCE_NOT_CONFIRMED` |
| Action required | every other `action`: the report does not say whether the package manager had run |
| Unknown · verification required | `unknown` |
| Cancelled | `cancelled` |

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
