"""power loss at every single step of an upgrade, a rollback and their recovery (Linux).

The production functions run in a child process on a disposable directory tree. The child is ended
with os._exit (no exception handler, no cleanup: a power loss as seen by the file system) before
the Nth operation that changes a file or directory, for every N. Recovery is interrupted the same
way at every step of its own (for a regular sample of the first interruptions). After recovery the installation must be complete: every file of the old or
every file of the new release, no marker, no temporary file or half-used backup, and the next
upgrade and rollback must work. The complete command flow (repair, scheduler, locks, services)
is tested in real VMs by lab/."""
import fcntl
import json
import os
import runpy
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRASH = 77
UPGRADE = runpy.run_path(str(ROOT / 'packaging/upgrade-linux.py'), run_name='fixture')


class Host:
    """Disposable installation. Only ownership checks are replaced; the tree is not root-owned."""
    def __init__(self, root):
        self.root = Path(root)
        self.files = [self.root / n for n in ('lib/agent', 'libexec/guard', 'etc/manifest.json', 'etc/approval.json', 'systemd/x.timer')]
        self.new_only = [self.root / 'maint/a.py', self.root / 'maint/b.py', self.root / 'sbin/tool']
        for d in ('lib', 'libexec', 'etc', 'systemd', 'sbin', 'state'):
            (self.root / d).mkdir(mode=0o700)
        for f in self.files:
            f.write_bytes(b'v1 ' + f.name.encode())
        # An unrelated file in a system directory must survive every clean-up.
        (self.root / 'systemd/tmpother').write_bytes(b'other software')

    def code(self):
        u = UPGRADE
        ns = u['apply_changes'].__globals__
        ns.update(WORK=self.root / 'work', PREVIOUS=self.root / 'work/previous', S=self.root / 'state', MARKER=self.root / 'state/upgrade.json',
                  protected=lambda *a, **k: None, read=lambda p, limit=0: Path(p).read_bytes())
        return u

    def release(self, version):
        return {f: (version.encode() + b' ' + f.name.encode(), 0o600) for f in self.files + self.new_only}

    def upgrade(self, frm, to):
        meta = {'from': {'version': frm, 'pin': frm}, 'to': {'version': to, 'pin': to}, 'operation': 'upgrade'}
        self.code()['apply_changes'](self.release(to), meta, lambda: None, False)

    def rollback(self):
        u = self.code()
        doc, restore = u['load_backup'](self.root / 'work/previous')
        meta = {'from': doc['to'], 'to': doc['from'], 'operation': 'rollback'}
        u['apply_changes'](restore, meta, lambda: None, False)

    def recover(self):
        u = self.code()  # as recover() does
        if (self.root / 'state/upgrade.json').exists():
            u['recover_interrupted'](False)
        u['keep_rollback']((self.root / 'etc/manifest.json').read_bytes().split()[0].decode())

    def kept(self):
        """Version that a rollback would restore, from a complete copy; None if there is none."""
        try:
            doc, _ = self.code()['load_backup'](self.root / 'work/previous')
        except OSError:
            return None
        return doc['from']['version'] if doc['operation'] == 'upgrade' and doc['to']['version'] == self.version() else None

    def version(self):
        """The one release that is completely installed; fails on any mixture."""
        found = {f.read_bytes().split()[0].decode() for f in self.files}
        assert len(found) == 1, ('mixed release', found)
        extra = [f.exists() for f in self.new_only]
        v = found.pop()
        assert extra == [v != 'v1'] * len(extra), (v, extra)
        for f in self.new_only:
            assert not f.exists() or f.read_bytes().split()[0].decode() == v
        assert v != 'v1' or not (self.root / 'maint').exists() or not any((self.root / 'maint').iterdir())
        return v

    def clean(self):
        assert not (self.root / 'state/upgrade.json').exists(), 'open transaction'
        assert (self.root / 'systemd/tmpother').read_bytes() == b'other software'


def powered(step, action):
    """Run action in a child; power off before file operation number `step`. True if it completed."""
    pid = os.fork()
    if pid:
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        assert code in (0, CRASH), code
        return code == 0
    try:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        count = 0

        def counted(real):
            def wrapper(*a, **k):
                nonlocal count
                count += 1
                if count == step:
                    os._exit(CRASH)
                return real(*a, **k)
            return wrapper
        for name in ('replace', 'rename', 'unlink', 'mkdir', 'rmdir', 'fsync', 'fchmod'):
            setattr(os, name, counted(getattr(os, name)))
        action()
        os._exit(0)
    except BaseException:
        import traceback
        traceback.print_exc()
        os._exit(1)


def scenario(prepare, action, before, after, kept=None):
    """Interrupt `action` at every step; interrupt the recovery of each at every step as well."""
    points = nested = 0
    outcomes = set()
    step = 0
    while True:
        step += 1
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / 'base'
            base.mkdir()
            host = Host(base)
            prepare(host)
            done = powered(step, lambda: action(host))
            if done:
                assert host.version() == after
                host.clean()
                return points, nested, outcomes
            points += 1
            snapshot = Path(tmp) / 'snapshot'
            shutil.copytree(base, snapshot, symlinks=True)
            again = 0 if points % 6 == 1 else 10 ** 6  # nested interruptions for every sixth point
            while True:  # recovery itself is interrupted before every operation, then repeated
                again += 1
                shutil.rmtree(base, ignore_errors=False)
                shutil.copytree(snapshot, base, symlinks=True)
                complete = powered(again, host.recover)
                if not complete:
                    nested += 1
                    assert powered(0, host.recover)
                v = host.version()
                host.clean()
                assert v in (before, after), v
                outcomes.add(v)
                # G4: wherever the power went, a finished upgrade can be rolled back, and a restored
                # release can still go back to the one before it, if there was one.
                assert host.kept() == kept[v == after], (step, again, v, host.kept())
                if complete and v == after and kept[1]:
                    assert powered(0, host.rollback) and host.version() == before
                    shutil.rmtree(base); shutil.copytree(snapshot, base, symlinks=True); assert powered(0, host.recover) and host.version() == v
                if complete:  # the installation stays usable
                    assert powered(0, lambda: host.upgrade(v, 'v9')) and host.version() == 'v9'
                    leftovers = [p for p in base.rglob('*') if p.name.startswith(('.patchplan-new-', 'upgrade-'))]
                    assert not leftovers, leftovers
                    assert powered(0, host.rollback) and host.version() == v
                    host.clean()
                if complete:
                    break


def main():
    first = scenario(lambda h: None, lambda h: h.upgrade('v1', 'v2'), 'v1', 'v2', (None, 'v1'))
    second = scenario(lambda h: h.upgrade('v1', 'v2'), lambda h: h.upgrade('v2', 'v3'), 'v2', 'v3', ('v1', 'v2'))

    def two(h):
        h.upgrade('v1', 'v2')
        h.upgrade('v2', 'v3')
    back = scenario(two, lambda h: h.rollback(), 'v3', 'v2', ('v2', None))
    for name, (points, nested, outcomes) in (('first migration', first), ('upgrade', second), ('rollback', back)):
        assert points > 40 and nested > 150 and len(outcomes) == 2, (name, points, nested, outcomes)
        print('PASS: %s interrupted at each of %d file operations, recovery interrupted at %d further points: always one complete release, and its rollback copy' % (name, points, nested))

    # A marker without its backup (written by earlier 3.3.0 candidates): closed only when the
    # installed release verifies completely as the new one.
    for pin, accepted in (('v2', True), ('v1', False)):
        with tempfile.TemporaryDirectory() as tmp:
            host = Host(tmp)
            host.upgrade('v1', 'v2')
            marker = host.root / 'state/upgrade.json'
            marker.write_text(json.dumps(dict(schema=1, phase='replacing', backup=str(host.root / 'work/upgrade-gone'), to={'pin': 'v2', 'version': 'v2'})))
            u = host.code()
            u['apply_changes'].__globals__.update(installed_state=lambda: ({}, b'', {}, pin), policy_state=lambda *a: (None, None))
            try:
                u['recover_interrupted'](False)
                assert accepted
            except ValueError as exc:
                assert not accepted and 'local review required' in str(exc)
            assert marker.exists() is not accepted
    print('PASS: a marker without its backup is closed only for a completely verified new release')

    # Recovery is local maintenance too: an open restart or operation stops it before the first change.
    for answer, allowed in ((0, True), (5, True), (3, False), (2, False)):
        for interrupted in (True, False):
            with tempfile.TemporaryDirectory() as tmp:
                host = Host(tmp)
                host.upgrade('v1', 'v2')
                if interrupted:
                    assert not powered(40, lambda: host.upgrade('v2', 'v3'))
                u = host.code()
                (host.root / 'etc/runner.json').write_text('{"init":"openrc"}')
                engine = host.root / 'engine'
                engine.write_text('#!/bin/sh\n[ "$*" = "--maintenance-check --lock-held" ] || exit 9\nexit %d\n' % answer)
                engine.chmod(0o755)
                u['recover'].__globals__.update(C=host.root / 'etc', RUNTIME=engine, installed_state=lambda: ({}, b'', {}, host.version()))
                tree = lambda: {str(f): f.read_bytes() for f in host.root.rglob('*') if f.is_file() and f.name != 'lock'}
                before = tree()
                assert host.root.joinpath('state/upgrade.json').exists() is interrupted
                try:
                    u['recover']()
                    assert allowed, answer
                    host.clean()
                except ValueError as exc:
                    assert not allowed and 'may still be open' in str(exc) and tree() == before, (answer, exc)
    print('PASS: recovery and repair refuse while an operation or a requested restart is open')

    # Repair waits for a running cycle instead of stopping halfway, but not for ever.
    for script in ('upgrade-linux.py', 'configure-guard-linux.py'):
        code = runpy.run_path(str(ROOT / 'packaging' / script), run_name='fixture')
        with tempfile.NamedTemporaryFile() as f:
            pid = os.fork()
            if not pid:
                with open(f.name, 'r+b') as held:
                    fcntl.flock(held, fcntl.LOCK_EX)
                    Path(f.name).write_bytes(b'held')
                    time.sleep(1.5)
                    os._exit(0)
            while Path(f.name).read_bytes() != b'held':
                time.sleep(0.02)
            with open(f.name, 'r+b') as handle:
                try:
                    code['lock_state'](handle, 0)
                    raise AssertionError('lock ignored')
                except ValueError as exc:
                    assert 'Never kill it' in str(exc)
                code['lock_state'](handle, 30)
            os.waitpid(pid, 0)
    print('PASS: repair and rollback wait for a running agent cycle and refuse after the time limit')


if __name__ == '__main__':
    sys.stdout.reconfigure(line_buffering=True)
    main()
