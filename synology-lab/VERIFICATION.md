# Synology Lab verification — NOT RELEASE APPROVED

- Input: sanitized RC2 commit 2ab338ca1000adf5d5e4a70c78cd3bda5630b066.
- Original 259 tracked files: byte-for-byte identical; no production files changed.
- Local Node 24: strict server-lock (three existing cases) and overlay test passed.
  The overlay case verifies missing fields, explicit zero seccomp, denial of
  explicit zero NoNewPrivs, positive capabilities, elevated UID, invalid fields,
  writable mounts, acknowledgement, browser page marking and non-HTML asset
  equality. It uses the actual frozen source and generated frontend.
- Original CI static consistency test passed.
- Separate workflow YAML and Bash syntax validated.
- Separate lab Dockerfile rejected by the existing release gate.
- No Docker daemon or Docker CLI is available in the authoring workspace;
  full Docker build, real image smoke, and NAS startup remain mandatory
  and unverified until the dedicated workflow passes and the NAS is tested.
- This is not a release approval, and no existing acceptance requirement
  is removed. No lab release private key is in this source package.
