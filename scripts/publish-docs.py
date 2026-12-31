"""After receipt attestation, append a docs-only commit to the exact reservation."""
import json
import os
from pathlib import Path
import runpy
import tempfile

D = runpy.run_path(str(Path(__file__).with_name('docs-sync.py')))
P = runpy.run_path(str(Path(__file__).with_name('production-pipeline.py')))
git, require, remote = D['git'], D['require'], P['remote_git']


def finalize(work):
    repo, commit = P['checkout']()
    # Do not accept a detached receipt as proof. Recheck the live release, assets,
    # registry, tag and reservation and compare with the attested job output.
    raw = (work / 'release-receipt.json').read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        fresh = Path(tmp) / 'receipt'
        P['receipt'](work / 'evidence', work / 'packages', work / 'APPROVED-IMAGE.txt',
                     fresh, os.environ['GITHUB_RUN_ID'])
        require(fresh.read_bytes() == raw, 'Receipt changed after attestation')
    receipt = json.loads(raw)
    entry = receipt['ledgerEntry']
    version = entry['product']
    require(receipt['state'] == 'PUBLISHED' and receipt['repository'] == repo
            and entry['commit'] == commit and version == P['product_version']()
            and entry['packages'] == json.loads(D['read']('package.json'))['agentVersion'],
            'Wrong published identity')
    ref = 'refs/heads/ledger/v' + version
    main = P['ledger_at']('refs/heads/main')
    if entry in main and git('show', 'FETCH_HEAD:' + D['PUBLIC']) != git('show', commit + ':' + D['PUBLIC']):
        data = json.loads(git('show', 'FETCH_HEAD:' + D['PUBLIC']).decode().split('```json\n')[1].split('\n```')[0])
        require(data['entry'] == entry and data['digest'] == receipt['manifestDigest'], 'Review publication on main')
        return False
    # Use the original field order. The attested receipt sorts keys.
    parent = P['reservation_commit'](P['ledger_line'](work / 'packages', commit), commit)
    entries = D['ledger'](git('show', parent + ':' + D['LEDGER']))
    files = D['render'](receipt, entries)
    require(set(files) == {'README.md', 'SECURITY.md', 'CHANGELOG.md', 'docs/COMPATIBILITY.md',
                           'docs/RELEASE-NOTES.md', 'docs/PUBLICATION.md'}, 'Unexpected documentation output')
    made = P['bot_commit'](parent, 'Documentation: Patchplan Home ' + version,
                           {p: text.encode() for p, text in files.items()})
    current = remote('ls-remote', '--heads', 'origin', ref).decode().split()
    if current and current[0] == made:
        return True
    require((current and current[0] == parent) or (not current and entry in main),
            'Branch differs from the exact reservation. Review before retrying.')
    remote('push', '--quiet', 'origin', f'{made}:{ref}')
    require(remote('ls-remote', '--heads', 'origin', ref).decode().split()[0] == made, 'Check ledger branch')
    return True


if __name__ == '__main__':
    work = Path(os.environ['RUNNER_TEMP']) / 'patchplan-release-publish'
    if finalize(work):
        (work / 'open-ledger-pr').write_text(P['product_version']())
