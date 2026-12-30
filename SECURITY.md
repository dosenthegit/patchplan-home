# Security policy

Patchplan Home 3.3.0 is an approved production release (26 December 2026). 3.4.0 is a published server release of the same generation (28 December 2026). 3.4.1 (server and agents) is a published release of the same generation (30 December 2026). 3.4.2 is a published server release of the same generation (31 December 2026) and the latest one. The supported generation starts with 3.3.0; use the latest published release. Earlier generations and release candidates receive no fixes. See the [official releases](https://github.com/dosenthegit/patchplan-home/releases) and [version compatibility](docs/COMPATIBILITY.md).

## Report a vulnerability

Please use GitHub's private vulnerability reporting feature in this repository's Security tab if enabled. Otherwise contact the maintainer through an independently verified private communication channel. Do not post exploit details, credentials, tokens, private keys, internal hostnames, addresses, databases or unredacted logs in a public issue or workflow.

Include the affected release and component, platform, reproducible steps using synthetic data, expected and actual behavior, possible impact and a safe redacted log. Do not run destructive tests against systems you do not own or have permission to test.

## Release verification

See [production release procedure](docs/PRODUCTION-RELEASE.md) and [public trust roots](release/trust-roots.json). Verify the independently published public key fingerprint before trusting installers. Never disable certificate verification, signature verification, the local Guard, seccomp or the production release gate. Signing alone is not release approval.

Before committing, reviewing an archive, or publishing, check source, hidden files, Git history (including branches and tags), CI logs, and generated artifacts for credentials, real deployment identifiers and personal data. Use synthetic fixtures, documentation-reserved addresses and reviewed public release verification keys only. Keep native evidence in private storage. Enable secret scanning and push protection where available. Rotate any exposed secret; deleting files or rewriting history alone cannot invalidate a leaked credential.
