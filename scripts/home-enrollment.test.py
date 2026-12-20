import io
import json
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
api = runpy.run_path(str(ROOT / 'agents/linux/enroll.py'))['api']

class EnrollmentTests(unittest.TestCase):
    def test_401_hints_do_not_echo_response_or_token(self):
        token = 'home-' + 'a'*64
        for message, hint in [
            ('Invalid agent credentials.', 'Authorization header'),
            ('Enrollment code expired, was already used, or belongs to a different device.', 'fresh Home enrollment code'),
            (token, 'reverse proxy authentication'),
        ]:
            with self.subTest(message=hint):
                exc = HTTPError('https://example.test', 401, 'Unauthorized', {}, io.BytesIO(json.dumps({'message':message}).encode()))
                with patch('urllib.request.OpenerDirector.open', side_effect=exc):
                    with self.assertRaisesRegex(ValueError, hint) as caught:
                        api({'url':'https://example.test','token':token}, 'enroll', {'channel':'linux'})
                    self.assertNotIn(token, str(caught.exception))

    def test_install_state_is_deferred(self):
        source = (ROOT/'agents/linux/install.sh').read_text()
        fresh = source.split('if $local_update; then',1)[1].split('fi\n\nfor p in',1)[1]
        self.assertLess(fresh.index('runner["api"]'), fresh.index('\nlock_state\n'))
        self.assertLess(fresh.index('runner["api"]'), fresh.index('useradd --system'))
        self.assertIn('mktemp /run/patchplan-home-enroll.', fresh)
        self.assertIn('trap \'rm -f -- "$config"\' EXIT', fresh)
        win = (ROOT/'agents/windows/Install-Runner.ps1').read_text()
        self.assertLess(win.index('Register-ScheduledTask -TaskName'),win.index('$settings=New-HomeEnrollmentSettings'))
        setup = (ROOT/'packaging/Setup.ps1').read_text()
        self.assertLess(setup.index('New-Item -ItemType Directory $freshGuard'),setup.index('Install-Runner.ps1" @opts'))

if __name__ == '__main__': unittest.main()
