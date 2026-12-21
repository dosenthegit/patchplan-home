"""K35: interactive adapter dispatches existing commands; no shell or confirmation bypass."""
import runpy
from pathlib import Path
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[1]
tool = runpy.run_path(str(ROOT / 'packaging/maint-linux.py'))
args = tool['menu_arguments']
assert args('1') == ('status',)
assert args('2') == ('repair',)
assert args('3') == ('upgrade', '--download')
assert args('4', lambda _: '/tmp/test archive.zip') == ('verify', '--zip', '/tmp/test archive.zip')
assert args('5', lambda _: '/tmp/--confirm FULL.zip') == ('upgrade', '--zip', '/tmp/--confirm FULL.zip')
assert args('4', lambda _: 'relative.zip') is None
assert args('5', lambda _: '') is None
assert args('6') == ('rollback',)
assert args('7') == ('hold-status',)
assert args('8') == ('uninstall',)
assert args('9') == ('uninstall', '--full')
assert args('uninstall --confirm FULL') is None
from types import SimpleNamespace
for confirmation in (None, 'FULL'):
    with patch('sys.stdin.isatty', return_value=False), patch('sys.stdout.isatty', return_value=True):
        try:
            tool['cmd_menu'](SimpleNamespace(confirm=confirmation))
        except tool['MaintError'] as e:
            assert 'interactive local terminal' in str(e)
        else:
            raise AssertionError('Non-interactive menu accepted')
# Exercise an actual dispatch and prove the menu exits after local mutation.
g = tool['cmd_menu'].__globals__
with patch.dict(g, {'installed': lambda: {'version':'3.2.2'}, 'verify_bundle': lambda m: None,
                    'init_system': lambda: {'profile':'inventory','allowPatch':False,'allowPatchAll':False,'allowReboot':False},
                    'no_interrupted_upgrade': lambda: None}):
    with patch('sys.stdin.isatty', return_value=True), patch('sys.stdout.isatty', return_value=True), patch('builtins.input', side_effect=['8']), patch('subprocess.run', return_value=SimpleNamespace(returncode=0)) as invoke:
        tool['cmd_menu'](SimpleNamespace(confirm=None))
        assert invoke.call_count == 1
        assert invoke.call_args.args[0] == ['/usr/local/sbin/patchplan-home-maint', 'uninstall']
        assert 'shell' not in invoke.call_args.kwargs
    # Failed removal must not report a successful exit from the menu.
    with patch('sys.stdin.isatty', return_value=True), patch('sys.stdout.isatty', return_value=True), patch('builtins.input', side_effect=['9']), patch('subprocess.run', return_value=SimpleNamespace(returncode=1)) as invoke:
        try:
            tool['cmd_menu'](SimpleNamespace(confirm=None))
        except SystemExit as exc:
            assert exc.code == 1
        else:
            raise AssertionError('Failed full removal returned success')
        assert invoke.call_args.args[0] == ['/usr/local/sbin/patchplan-home-maint', 'uninstall', '--full']
windows = (ROOT / 'packaging/Maint-Windows.ps1').read_text().split('function Invoke-Menu {',1)[1].split('switch ($Operation)',1)[0]
assert '[Console]::IsInputRedirected' in windows and '$Confirm' in windows
assert '$params.Confirm' not in windows and 'Invoke-Expression' not in windows
assert '& $tool @params' in windows
assert "if ($params.Operation -in 'Repair','Upgrade','Rollback','Uninstall')" in windows
print('PASS: Linux menu dispatch and noninteractive rejection; Windows menu static safety checks.')
