"""Small signed APK packages (format of apk-tools 2, which apk-tools 3 reads too), made with openssl. For isolated tests."""
import gzip, hashlib, io, subprocess, sys, tarfile
from pathlib import Path

def tar(entries, end):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.PAX_FORMAT) as t:
        for name, data in entries:
            i = tarfile.TarInfo(name); i.mtime = 1
            if data is None: i.type, i.mode = tarfile.DIRTYPE, 0o755; t.addfile(i); continue
            i.size, i.mode = len(data), 0o644; i.pax_headers = {'APK-TOOLS.checksum.SHA1': hashlib.sha1(data).hexdigest()}; t.addfile(i, io.BytesIO(data))
        size = t.offset
    return out.getvalue() if end else out.getvalue()[:size]

class Repo:
    def __init__(self, folder, key='lab'):
        self.folder, self.key, self.packages = Path(folder), Path(folder) / f'{key}.rsa', []
        (self.folder / 'x86_64').mkdir(parents=True, exist_ok=True)
        if not self.key.exists():
            subprocess.run(['openssl', 'genrsa', '-out', self.key, '2048'], check=True, capture_output=True)
            subprocess.run(['openssl', 'rsa', '-in', self.key, '-pubout', '-out', str(self.key) + '.pub'], check=True, capture_output=True)
    def signed(self, control):
        sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', self.key], input=control, check=True, capture_output=True).stdout
        return gzip.compress(tar([(f'.SIGN.RSA256.{self.key.name}.pub', sig)], False), mtime=0) + control
    def add(self, name, version, depends=(), provides=(), origin=None, script=None):
        data = gzip.compress(tar([('usr', None), ('usr/share', None), ('usr/share/lab-' + name, version.encode() + b'\n')], True), mtime=0)
        info = [f'pkgname = {name}', f'pkgver = {version}', 'pkgdesc = lab', 'url = https://lab.invalid', 'builddate = 1', 'size = 10', 'arch = x86_64', 'license = MIT', f'origin = {origin or name}', 'maintainer = Lab <lab@lab.invalid>']
        info += [f'depend = {d}' for d in depends] + [f'provides = {p}' for p in provides] + ['datahash = ' + hashlib.sha256(data).hexdigest()]
        files = [('.PKGINFO', ('\n'.join(info) + '\n').encode())] + ([('.post-upgrade', script.encode())] if script else [])
        control = gzip.compress(tar(files, False), mtime=0); path = self.folder / 'x86_64' / f'{name}-{version}.apk'
        path.write_bytes(self.signed(control) + data)
        checksum = __import__('base64').b64encode(hashlib.sha1(control).digest()).decode()
        self.packages.append([f'C:Q1{checksum}', f'P:{name}', f'V:{version}', 'A:x86_64', f'S:{path.stat().st_size}', 'I:10', 'T:lab', 'U:https://lab.invalid', 'L:MIT', f'o:{origin or name}', 'm:Lab <lab@lab.invalid>', 't:1'] + ([f'D:{" ".join(depends)}'] if depends else []) + ([f'p:{" ".join(provides)}'] if provides else []))
    def remove(self, name, version): self.packages = [p for p in self.packages if p[1:3] != ['P:' + name, 'V:' + version]]
    def publish(self):
        text = ''.join('\n'.join(p) + '\n\n' for p in self.packages).encode()
        (self.folder / 'x86_64/APKINDEX.tar.gz').write_bytes(self.signed(gzip.compress(tar([('DESCRIPTION', b'lab'), ('APKINDEX', text)], True), mtime=0)))
