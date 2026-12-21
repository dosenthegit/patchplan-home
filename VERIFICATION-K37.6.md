# K37.6 — constrained BuildKit metadata and MiniZip review

**NOT RELEASE-APPROVED.** RC5 application, agent packages, runtime, local Guard,
Dockerfile, pinned public trust roots and mandatory acceptance requirements are
unchanged. Server 3.3.0; agent package 3.2.3; runtime and Guard 3.2.0; API 1.
The official baseline remains Patchplan Home 3.2.3.

## Evidence from K37.5

The supplied GitHub candidate run (commit
`3012a68f6c3e0593e3d62efead72e3dc993de782`, run 50844623550) passed protected
CI verification, signing, pristine-source checks, the verified OCI
index/manifest/config/pull chain, strict runtime smoke and digest-bound Trivy
scan. Its gate reported two unexpected frontend parameters, one publicly
identified as `frontend.caps`, and one withheld. The candidate remained
unapproved and no successful candidate evidence/attestation was produced.
CVE-2023-45853 remained CRITICAL on the Debian Bookworm zlib1g package.

## Changes

- The gate now recognises only the following paired, constrained named-context
  options when they accompany the exact `context:release-input=local:release-input`:
  - `frontend.caps` must equal `moby.buildkit.frontend.contexts+forward`.
  - `sharedkey:localdir:release-input` must have the form
    `release-input:` followed by exactly 16 lowercase hex digits, the
    Buildx node identifier format.
- Both absent remains compatible with the earlier provenance shape; one
  present alone, incorrect values, a wrong context or any other shared-key
  name remains a failure. The exact local inventory, Dockerfile, source,
  resolved base digests, signed index hash, package signature, image identity
  and scan rules remain mandatory. No wildcard or generic shared-key prefix
  is allowlisted. Both candidate and publication use the same gate.
- The second name is an upstream-supported hypothesis, **not an observed
  value from K37.5**. The production signed-input path now has the exact
  basename `release-input`, outside the clean checkout. A real, synthetic
  Git-backed named-context OCI build runs in ordinary Linux CI, and again
  with the production job's actual builder before signing. It requires both
  reviewed option values and the exact local context inventory. If the
  runner's format differs, it fails before using the protected signing key.
  The actual candidate is checked again. No registry push or key is needed
  by the probe.
- Safe diagnostics report the fixed names and match states (absent,
  accepted, invalid-value, invalid-binding), not arbitrary key names or
  values. A syntactically valid arbitrary name could contain personal data;
  the suggested blanket grammar-based disclosure is deliberately not used.
- All active upload-artifact references use
  [v7.0.2](https://github.com/actions/upload-artifact/releases/tag/v7.0.2),
  full commit `cf430e030ddbb5b0abf93d22962f4752f3646cd9`.
  The download uses
  [v8.0.2](https://github.com/actions/download-artifact/releases/tag/v8.0.2),
  full commit `9000827ccba6bdab643e8b6fd33ac0654aef8333`, with explicit
  `digest-mismatch: error`. These pins were checked against upstream
  release tags. Existing permissions and protected environments are unchanged.

## CVE-2023-45853

K37.5 reported Trivy's Debian zlib1g finding at
`1:1.2.13.dfsg-1+deb12u1`, status `will_not_fix`. The MiniZip and
libminizip packages were absent in the reported package inventory.
The [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2023-45853)
identifies vulnerable MiniZip code and explains the Bookworm zlib source
package's ignored status (its contrib/minizip is not built). A separately
bundled copy could still be present, including pyminizip.

In addition to the selected dpkg inventory, K37.6 conditionally creates
a stopped, immutable-reference container without pulls, network, capabilities
or writable root. It confirms the verified local ID and absence of mounts,
exports its flattened filesystem to an anonymous runner-local temporary file,
never starts that container and never extracts archive paths to disk.
The scanner reviews path/name and fixed MiniZip content indicators in regular
files, and examines bounded ZIP archives (including bundled agent packages),
including member names and uncompressed bytes. The scan records only counts,
status and limit markers, with no arbitrary paths or raw content. Container
cleanup is attempted even after failure. The extra review cannot authorise an
exception. Bounds: 3 GiB export/member data, 250,000 tar members, 64 MiB per ZIP,
256 MiB total declared ZIP expansion and 20,000 ZIP members; unsupported or
nested archives are counted, not recursively extracted. It does not prove
absence of stripped, obfuscated, renamed or otherwise unrecognisable vulnerable
code and may report unrelated string matches. A partial/failed review is not
evidence of absence.

Review the exact immutable candidate, its package and source classification,
scan report and static results. If affected, fix and rebuild. If adjudicated
inapplicable using sufficient independent evidence, sign a specific documented
exception under the existing acceptance policy. No finding is suppressed or
automatically excepted. Publication still requires all 274 mandatory platform
test pairs on 12 platforms and an eligible scan no older than seven days.

## Local verification and outstanding gates

- PASS: 12 Python suites: release-gate, production-pipeline, home-build,
  home-online, home-enrollment, uninstall-receipt, local-guard-policy,
  ci-migration, ci-workflow, windows-task-policy, agent-menu, docker-build-sim.
- PASS: full signed-evidence gate regression accepts the exact paired options
  and rejects changed capabilities, malformed or additional shared-key names.
  Candidate inspector, probe fixture, negative metadata, raw diagnostic
  redaction, static MiniZip/ZIP detection, exact stopped-container identity,
  cleanup ordering and critical-review regressions pass.
- PASS: Bash syntax, shared strict-source/contents checks and PowerShell
  structural checks. These are not native execution.
- BLOCKED: release-verify and reproducible-build could not complete because
  the required Go toolchain is unavailable in this environment. Real BuildKit,
  Docker, Windows and GitHub protected workflows cannot be exercised locally.
  All mandatory CI tests remain enabled. The actual probe result, new
  candidate, fresh scan and native acceptance remain outstanding.
- The ZIP is source only. No signing key, runtime credential, private
  acceptance evidence, raw logs or repository history is included.
  The source and its local Git objects are privacy-scanned; no assertion is
  made about remote unreachable objects, private registries or GitHub caches.

## Operator next steps

Commit the complete source snapshot to main, wait for the full ordinary CI
(including the new probe) to pass, then run **K37 production candidate
(private, not release-approved)** for that exact numeric CI run ID. If the
candidate passes, inspect the safe diagnostics and complete independent
acceptance/CRITICAL review. Do not run production publication prematurely.
No new PAT, signing key, environment variable or registry configuration is
required by K37.6.
