"""SIMULATION of the Docker build's file layout - NOT a Docker build (cross-review K-10, K-11).

  python3 -I scripts/docker-build-sim.py [--dockerfile F] [--dockerignore F] [--target STAGE]
      [--build-arg NAME=VALUE ...] [--add-context SRC=DEST ...] [--work DIR]

When no Docker daemon is available this reconstructs what each build stage would contain and
runs the stage's commands against it, so that missing files and test dependencies show up before
a real build does:

* The build context is assembled exactly as BuildKit filters it: every file of the source tree
  checked against .dockerignore with the same matching rules (moby patternmatcher: last match
  wins, parent directories count, "!" re-includes). --add-context adds files (for example signed
  release-packages/) before filtering, so they too must pass .dockerignore.
* Every COPY/ADD source from the context must match at least one included file (Docker fails
  otherwise). COPY --from copies from the simulated stage.
* RUN commands execute with the host's tools under /bin/sh with the stage's WORKDIR, ARG and ENV;
  absolute paths that belong to the image (not host system directories) are mapped into the
  simulated stage root. Steps that need the image's own system (apt-get) are skipped and
  reported, the go-agent stage's Go build is replaced by fixture binaries (the Go suites run
  separately with the host toolchain), and RUN steps of the final runtime stage are not
  executed (their COPY sources are still checked).

Exit status 0 only if every checked COPY source exists and every executed command succeeded.
The output is always labelled SIMULATION; it never counts as a Docker build.
"""
import argparse
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
G = runpy.run_path(str(ROOT / 'scripts/release-gate.py'))
SYSTEM_DIRS = {'usr', 'bin', 'sbin', 'etc', 'lib', 'lib64', 'tmp', 'proc', 'dev', 'sys', 'var', 'root', 'home', 'opt', 'run', 'mnt', 'srv', 'boot'}
FIXTURE_BINARIES = ['patchplan-agent-linux-amd64', 'patchplan-agent-linux-arm64', 'patchplan-windows-inventory.exe',
                    'guard-linux-amd64', 'guard-linux-arm64', 'guard-windows-amd64']


# --- .dockerignore (moby/patternmatcher semantics) ---------------------------------------------
def _pattern_regex(pattern):
    out, i = '^', 0
    while i < len(pattern):
        c = pattern[i]
        if c == '*':
            if pattern[i:i + 2] == '**':
                i += 1
                if pattern[i + 1:i + 2] == '/':  # "**/" matches zero or more directories
                    i += 1
                    out += '(.*/)?'
                else:
                    out += '.*'
            else:
                out += '[^/]*'
        elif c == '?':
            out += '[^/]'
        elif c == '\\' and i + 1 < len(pattern):
            i += 1
            out += re.escape(pattern[i])
        elif c == '[':
            j = pattern.find(']', i)
            if j < 0:
                raise ValueError('bad .dockerignore pattern ' + pattern)
            out += pattern[i:j + 1]
            i = j
        else:
            out += re.escape(c)
        i += 1
    return re.compile(out + '$')


def load_dockerignore(path):
    patterns = []
    for line in Path(path).read_text().splitlines() if Path(path).exists() else []:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        exclusion = line.startswith('!')
        if exclusion:
            line = line[1:].strip()
        line = os.path.normpath(line).lstrip('/')
        if line in ('', '.'):
            continue
        patterns.append((exclusion, _pattern_regex(line)))
    return patterns


def ignored(rel, patterns):
    """True if rel (a/b/c) is excluded from the context (MatchesOrParentMatches)."""
    matched = False
    parts = rel.split('/')
    for exclusion, rx in patterns:
        if exclusion != matched:
            continue
        hit = bool(rx.match(rel)) or any(rx.match('/'.join(parts[:i + 1])) for i in range(len(parts) - 1))
        if hit:
            matched = not exclusion
    return matched


def build_context(source, dockerignore, extra, dest):
    files = []
    roots = [(Path(source), '')] + [(Path(s), d.strip('/')) for s, d in extra]
    for base, prefix in roots:
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in ('.git', 'node_modules')]
            for name in filenames:
                full = Path(dirpath) / name
                rel = '/'.join(filter(None, [prefix, str(full.relative_to(base))]))
                files.append((full, rel))
    patterns = load_dockerignore(dockerignore)
    kept = []
    for full, rel in files:
        if rel != 'Dockerfile' and rel != '.dockerignore' and ignored(rel, patterns):
            continue
        if rel in ('Dockerfile', '.dockerignore') and ignored(rel, patterns):
            continue
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(full, target, follow_symlinks=False)
        kept.append(rel)
    return sorted(kept)


# --- stages ------------------------------------------------------------------------------------
class Sim:
    def __init__(self, dockerfile, context, build_args, work, log):
        self.text = Path(dockerfile).read_text()
        directives, annotations, self.instructions, errors = G['parse_dockerfile'](self.text)
        if errors:
            raise SystemExit('SIMULATION: Dockerfile cannot be parsed: ' + '; '.join(errors))
        self.context, self.build_args, self.work, self.log = context, build_args, work, log
        self.failures, self.notes, self.done, self.injections = [], [], {}, []
        self.globals = {}
        self.stages = []  # (name, base, [instructions])
        for ins in self.instructions:
            if ins.keyword == 'FROM':
                tokens = ins.rest.split()
                name = tokens[2].lower() if len(tokens) == 3 else str(len(self.stages))
                self.stages.append([name, tokens[0], []])
            elif not self.stages:
                if ins.keyword == 'ARG':
                    for item in ins.rest.split():
                        k, eq, v = item.partition('=')
                        self.globals[k] = self.build_args.get(k, v if eq else '')
            else:
                self.stages[-1][2].append(ins)
        self.image_dirs = {m.group(1) for m in re.finditer(r'(?<![\w.$-])/([A-Za-z0-9_.-]+)', self.text)} - SYSTEM_DIRS

    def remap(self, root, text):
        def sub(m):
            return str(root) + '/' + m.group(1)
        names = '|'.join(sorted(map(re.escape, self.image_dirs), key=len, reverse=True))
        return re.sub(r'(?<![\w.$/-])/(' + names + r')(?=[/\s"\';:)]|$)', sub, text) if names else text

    def stage(self, name):
        name = name.lower()
        if name in self.done:
            return self.done[name]
        entry = next((s for s in self.stages if s[0] == name), None)
        if entry is None:
            raise SystemExit('SIMULATION: unknown stage ' + name)
        _, base, instructions = entry
        base = G['_expand'](base, self.globals)[0].lower()
        root = self.work / ('stage-' + name)
        external = False
        if base in [s[0] for s in self.stages]:
            parent = self.stage(base)
            shutil.copytree(parent['root'], root, symlinks=True)
            env, cwd, args = dict(parent['env']), parent['cwd'], dict(parent['args'])
            external = parent.get('external', False) and not instructions
        else:
            root.mkdir(parents=True)
            env, cwd, args = {}, '/', {}
            external = not instructions  # an external image used only as a file source (trivy)
        print(f'SIMULATION stage {name} (from {base})', file=self.log)
        final = name == self.stages[-1][0]
        for ins in instructions:
            if ins.keyword == 'WORKDIR':
                cwd = os.path.normpath(os.path.join(cwd, G['_expand'](ins.rest, dict(args, **env))[0]))
                (root / cwd.lstrip('/')).mkdir(parents=True, exist_ok=True)
            elif ins.keyword == 'ARG':
                for item in ins.rest.split():
                    k, eq, v = item.partition('=')
                    args[k] = self.build_args.get(k, self.globals.get(k, v if eq else ''))
            elif ins.keyword == 'ENV':
                m = re.fullmatch(r'(\S+?)[= ](.*)', ins.rest)
                if m:
                    env[m.group(1)] = m.group(2).strip('"')
            elif ins.keyword in ('COPY', 'ADD'):
                self.copy(ins, root, cwd, args)
                for stage_name, src, dest in self.injections:
                    if stage_name == name and not (root / dest).exists() and (root / Path(dest).parent).is_dir():
                        shutil.copy2(src, root / dest)
                        self.notes.append(f'{name}: environment substitute injected (not part of the image): {dest}')
            elif ins.keyword == 'RUN':
                command = ins.json and ' '.join(ins.json) or ins.rest
                if final:
                    self.notes.append(f'{name}: RUN not executed in the runtime stage: {command[:70]}')
                elif 'apt-get' in command:
                    self.notes.append(f'{name}: apt-get step skipped (host tools used): {command[:70]}')
                elif name == 'go-agent':
                    (root / 'out').mkdir(parents=True, exist_ok=True)
                    (root / 'tests').mkdir(parents=True, exist_ok=True)
                    for b in FIXTURE_BINARIES:
                        (root / 'out' / b).write_bytes(b'fixture ' + b.encode())
                    (root / 'tests' / 'go.passed').write_text('fixture: Go suites run separately with the host toolchain\n')
                    self.notes.append('go-agent: Go build replaced by fixture binaries; Go suites run separately')
                else:
                    self.run(name, root, cwd, dict(args, **env), command)
        self.done[name] = {'root': root, 'env': env, 'cwd': cwd, 'args': args, 'external': external}
        return self.done[name]

    def copy(self, ins, root, cwd, args):
        flags = dict(ins.flags)
        items = ins.args()
        sources, dest = items[:-1], G['_expand'](items[-1], args)[0]
        dest_path = root / os.path.normpath(os.path.join(cwd, dest)).lstrip('/')
        external = False
        if 'from' in flags:
            src_name = G['_expand'](flags['from'], dict(self.globals, **args))[0].lower()
            info = self.stage(src_name)
            src_root, external = info['root'], info.get('external', False)
        else:
            src_root = self.context
        for source in sources:
            pattern = G['_expand'](source, args)[0].lstrip('/')
            matches = [Path(p) for p in sorted(src_root.glob(pattern))] if pattern not in ('.', '') else [src_root]
            if not matches and external:
                self.notes.append(f'line {ins.line}: {source} comes from an external image; not verifiable without a registry')
                continue
            if not matches:
                self.failures.append(f'line {ins.line}: COPY source not found in {"stage " + flags["from"] if "from" in flags else "build context"}: {source}')
                continue
            multi = len(sources) > 1 or len(matches) > 1
            for m in matches:
                if m.is_dir():  # Docker copies a directory's contents, not the directory itself
                    shutil.copytree(m, dest_path, symlinks=True, dirs_exist_ok=True)
                else:
                    target = dest_path / m.name if (dest.endswith('/') or multi or dest_path.is_dir()) else dest_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(m, target)

    def run(self, name, root, cwd, env, command):
        mapped = self.remap(root, command)
        workdir = root / cwd.lstrip('/')
        workdir.mkdir(parents=True, exist_ok=True)
        full_env = dict(os.environ, **env)
        for k in list(full_env):
            if isinstance(full_env[k], str):
                full_env[k] = self.remap(root, full_env[k])
        r = subprocess.run(['/bin/sh', '-c', mapped], cwd=workdir, env=full_env, capture_output=True, text=True)
        print(f'  RUN [{name}] exit {r.returncode}: {command[:100]}', file=self.log)
        for line in (r.stdout + r.stderr).strip().splitlines()[-4:]:
            print('    | ' + line[:300], file=self.log)
        if r.returncode:
            tail = (r.stdout + r.stderr)[-3000:]
            self.failures.append(f'stage {name}: RUN failed (exit {r.returncode}): {command[:100]}\n{tail}')


def main(argv):
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument('--dockerfile', type=Path, default=ROOT / 'Dockerfile')
    ap.add_argument('--dockerignore', type=Path, default=ROOT / '.dockerignore')
    ap.add_argument('--source', type=Path, default=ROOT)
    ap.add_argument('--target')
    ap.add_argument('--build-arg', action='append', default=[])
    ap.add_argument('--add-context', action='append', default=[], help='SRC=DEST inside the context')
    ap.add_argument('--work', type=Path)
    ap.add_argument('--inject', action='append', default=[],
                    help='STAGE:SRC=DEST - environment substitute placed into a simulated stage, e.g. a local go.mod for an older host Go')
    args = ap.parse_args(argv)
    work = args.work or Path(tempfile.mkdtemp(prefix='docker-sim-', dir=os.path.expanduser('~')))
    work.mkdir(parents=True, exist_ok=True)
    context = work / 'context'
    extra = [tuple(x.split('=', 1)) for x in args.add_context]
    files = build_context(args.source, args.dockerignore, extra, context)
    shutil.copy2(args.dockerfile, work / 'Dockerfile.sim')
    build_args = dict(x.split('=', 1) for x in args.build_arg)
    sim = Sim(work / 'Dockerfile.sim', context, build_args, work, sys.stdout)
    for item in args.inject:
        stage_name, _, rest = item.partition(':')
        src, _, dest = rest.partition('=')
        sim.injections.append((stage_name.lower(), Path(src).resolve(), dest.lstrip('/')))
    target = (args.target or sim.stages[-1][0]).lower()
    print(f'SIMULATION (not a Docker build): {len(files)} files in the filtered context, target {target}')
    try:
        sim.stage(target)
    finally:
        if not args.work:
            shutil.rmtree(work, ignore_errors=True)
    for n in sim.notes:
        print('  note:', n)
    if sim.failures:
        print('SIMULATION: FAIL')
        for f in sim.failures:
            print('  -', f)
        return 1
    print('SIMULATION: PASS - every checked COPY source exists and every executed step succeeded (this is not a Docker build)')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
