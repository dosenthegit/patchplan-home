"""The ledger of published packages in the commit that is checked out, before a merge and after it.

  check-ledger.py BASE     BASE: the full ID of the commit before (the first parent)

The rules are those of the gate: a known format, no version twice, and every entry that any earlier commit
had. Here also the order counts: entries are only added, at the end. Whether an entry belongs to a real
release is decided by the release workflow, live (production-pipeline.py); this check never replaces it.
"""
from pathlib import Path
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main(base):
    G = runpy.run_path(str(ROOT / 'scripts/release-gate.py'))
    problems = []
    git = lambda *args: subprocess.run(['git', '--no-replace-objects', '-C', str(ROOT), *args], capture_output=True, check=True).stdout
    head = git('rev-parse', 'HEAD').decode().strip()
    now = G['published_packages'](head, lambda ok, message: ok or problems.append(message))
    try:
        before = G['read_ledger'](git('show', base + ':' + G['LEDGER']))
        if now[:len(before)] != before:
            problems.append('the entries of ' + base[:12] + ' are not the first ones, unchanged')
        # What is checked out is what was judged.
        if G['read_ledger']((ROOT / G['LEDGER']).read_bytes()) != now:
            problems.append('the file differs from the commit')
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        problems.append('the ledger of ' + base[:12] + ' cannot be compared: ' + type(e).__name__)
    if problems:
        sys.exit('LEDGER REFUSED: ' + '; '.join(problems))
    print(f'PASS: {len(now)} published versions, {len(now) - len(before)} new, nothing changed or removed')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
