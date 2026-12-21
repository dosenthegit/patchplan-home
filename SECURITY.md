# Security policy

Patchplan Home 3.2.3 is the current official baseline. The 3.3.0 RC5/K37.4 source is a development candidate, not an approved production release. The Synology lab and future Legacy edition are not production releases. This statement does not promise a support term or response time for any version.

## Report a vulnerability

Please use GitHub's private vulnerability reporting feature in this repository's Security tab if enabled. Otherwise contact the maintainer through an independently verified private communication channel. Do not post exploit details, credentials, tokens, private keys, internal hostnames, addresses, databases or unredacted logs in a public issue or workflow.

Include the affected release and component, platform, reproducible steps using synthetic data, expected and actual behavior, possible impact and a safe redacted log. Do not run destructive tests against systems you do not own or have permission to test.

## Release verification

See [production release procedure](docs/PRODUCTION-RELEASE.md) and [public trust roots](release/trust-roots.json). Verify the independently published public key fingerprint before trusting installers. Never disable certificate verification, signature verification, the local Guard, seccomp or the production release gate. Signing alone is not release approval.

Before committing, reviewing an archive, or publishing, check source, hidden files, Git history (including branches and tags), CI logs, and generated artifacts for credentials, real deployment identifiers and personal data. Use synthetic fixtures, documentation-reserved addresses and reviewed public release verification keys only. Keep native evidence in private storage. Enable secret scanning and push protection where available. Rotate any exposed secret; deleting files or rewriting history alone cannot invalidate a leaked credential.
