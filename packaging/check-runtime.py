"""Run by systemd/OpenRC before starting the locally admitted Home agent."""
from pathlib import Path
import hashlib,json,stat
def protected(p):
    for item in (p,*p.parents):
        st=item.lstat()
        if st.st_uid or st.st_mode&0o022 or not (stat.S_ISREG(st.st_mode) if item==p else stat.S_ISDIR(st.st_mode)):
            raise SystemExit('Unsafe Home installation')
    return p.read_bytes()
base=Path('/etc/patchplan-home-agent')
raw=protected(base/'manifest.json')
m=json.loads(raw)
sha=lambda b:hashlib.sha256(b).hexdigest()
if m['profile']!='home' or sha(raw)!=json.loads(protected(base/'approval.json'))['ManifestSHA256']:
    raise SystemExit('Home manifest rejected')
for name,path in [('patchplan-agent-'+m['target'],'/usr/local/lib/patchplan-home-agent-go/patchplan-agent'),('patchplan-guard','/usr/local/libexec/patchplan-home-guard'),('check-runtime.py','/etc/patchplan-home-agent/check-runtime.py')]:
    if sha(protected(Path(path)))!=m['files'][name]:raise SystemExit('Home runtime hash mismatch')
