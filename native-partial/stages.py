import re, sys; sys.path.insert(0, '/tmp/ev/src348')
from apkrepo import Repo; from pathlib import Path; import shutil
src = Path('/tmp/ev/src348/real_latest_test.go').read_text(); out = Path('/tmp/alp/stages'); shutil.rmtree(out, ignore_errors=True); out.mkdir(parents=True)
sets = [re.findall(r'"(lab-[^"]+)"', m) for m in re.findall(r'(?:put\("/opt/[rq]"((?:, "[^"]+")+)\)|first := \[\]string\{([^}]+)\})', src) for m in m if m]
for s in sets:
    key = '+'.join(s).replace(' ', '_').replace('>', '').replace('=', ''); r = Repo(out / 'key'); r.folder = out / key; (r.folder / 'x86_64').mkdir(parents=True, exist_ok=True)
    for p in s: f = p.split(); r.add(f[0], f[1] + '-r0', depends=f[2:])
    r.publish()
