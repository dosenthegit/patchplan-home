"""Reject local deployment files, symlinks, submodules and credentials in the tracked tree."""

from pathlib import Path
import re
import subprocess
import sys


# Formats that are secret by construction. GitHub secret scanning with push protection is the second
# line (docs/PRODUCTION-RELEASE.md); this check also works offline and on the delivered archive.
SECRETS = re.compile(
    rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{40}|\bgh[pousr]_[A-Za-z0-9]{36}|\bgithub_pat_[A-Za-z0-9_]{40}|"
    rb"\bAKIA[0-9A-Z]{16}\b|\bxox[abprs]-[A-Za-z0-9-]{20}|\bhome-(?!(.)\1{63})[a-f0-9]{64}\b")


def git(*args, input_data=None):
    return subprocess.run(
        ["git", *args], input=input_data, stdout=subprocess.PIPE, check=False
    )


def main():
    root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"]).decode().strip())
    if Path.cwd() != root:
        sys.exit("Run this check from the repository root.")
    entries = git("ls-files", "--stage", "-z")
    if entries.returncode:
        return entries.returncode

    paths, special = [], []
    for entry in entries.stdout.split(b"\0"):
        if not entry:
            continue
        metadata, path = entry.split(b"\t", 1)
        paths.append(path)
        if metadata.split()[0] not in {b"100644", b"100755"}:
            special.append(path)

    if not paths:
        sys.exit("No files are staged or tracked.")
    ignored = git("check-ignore", "--no-index", "--stdin", "-z", input_data=b"\0".join(paths) + b"\0")
    if ignored.returncode not in {0, 1}:
        return ignored.returncode
    blocked = sorted((set(ignored.stdout.split(b"\0")) - {b""}).union(special))
    for path in blocked:
        print(f"Blocked tracked path: {path.decode(errors='backslashreplace')!r}", file=sys.stderr)
    leaks = [p for p in paths if p not in blocked and SECRETS.search((root / p.decode("utf-8", "surrogateescape")).read_bytes())]
    for path in leaks:
        print(f"Possible credential in tracked file: {path.decode(errors='backslashreplace')!r}", file=sys.stderr)
    if blocked or leaks:
        return 1
    print(f"Checked {len(paths)} tracked paths: no local files, links or credentials.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
