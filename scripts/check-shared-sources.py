"""Fail if a shared source differs between its copies.

3.3.0 T9: strict JSON and package grammar (three Go copies).
K-06: the release contents definition packaging/release-contents.json, copied into Guard
(go:embed), the Python bootstrap verifier and the PowerShell verifier.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
reference = (ROOT / 'guard/shared_strict.go').read_text()
copies = {
    'agents/go/shared_strict.go': reference,
    'agents/windows/go/job/shared_strict.go': reference.replace('\npackage main\n', '\npackage job\n', 1),
}
bad = [name for name, expected in copies.items() if (ROOT / name).read_text() != expected]
if bad or reference.count('\npackage main\n') != 1:
    sys.exit('Shared source copies differ from guard/shared_strict.go: ' + ', '.join(bad or ['package clause']))
print('PASS: shared strict JSON and package grammar identical in', 1 + len(copies), 'copies')

definition = (ROOT / 'packaging/release-contents.json').read_text()
parsed = json.loads(definition)
if definition != json.dumps(parsed, sort_keys=True, separators=(',', ':')) + '\n' or parsed.get('schema') != 'patchplan-home-release-contents-v1':
    sys.exit('packaging/release-contents.json must be canonical JSON with schema patchplan-home-release-contents-v1')
embedded = {
    'guard/release-contents.json': (ROOT / 'guard/release-contents.json').read_text().strip(),
    'packaging/release_verify.py': (re.findall(r"# BEGIN RELEASE CONTENTS\nRELEASE_CONTENTS_JSON = '(.*)'\n# END RELEASE CONTENTS", (ROOT / 'packaging/release_verify.py').read_text()) or [''])[0],
    'packaging/ReleaseVerify.ps1': (re.findall(r"# BEGIN RELEASE CONTENTS\n\$script:PPReleaseContentsJson = '(.*)'\n# END RELEASE CONTENTS", (ROOT / 'packaging/ReleaseVerify.ps1').read_text()) or [''])[0],
}
bad = [name for name, text in embedded.items() if text != definition.strip()]
if bad:
    sys.exit('Release contents copies differ from packaging/release-contents.json: ' + ', '.join(bad))
print('PASS: release contents definition identical in', 1 + len(embedded), 'places')
