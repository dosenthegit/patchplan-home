import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch, MagicMock

path = Path(__file__).resolve().parents[1] / 'packaging/uninstall-linux.py'
spec = importlib.util.spec_from_file_location('uninstall_linux', path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class ReceiptTests(unittest.TestCase):
    def test_receipt_tls_only_and_no_redirect(self):
        for status, body, expected in [(200,b'{"ok":true}',True),(302,b'{}',False),(401,b'{}',False),(200,b'not json',False)]:
            with patch.object(m.http.client, 'HTTPSConnection') as constructor:
                conn = constructor.return_value
                conn.getresponse.return_value.status = status
                conn.getresponse.return_value.read.return_value = body
                token = 'a' * 64
                self.assertEqual(m.report_uninstalled(('example.invalid',443,token)),expected)
                args, kwargs = conn.request.call_args
                self.assertEqual(args[:2],('POST','/api/runner/uninstall'))
                self.assertEqual(json.loads(args[2]),{'channel':'linux'})
                self.assertEqual(args[3]['Authorization'],'Bearer '+token)
                self.assertEqual(constructor.call_count,1)
                self.assertEqual(conn.close.call_count,1)
                self.assertTrue(constructor.call_args.kwargs['context'].check_hostname)
    def test_offline_is_not_fatal(self):
        with patch.object(m.http.client,'HTTPSConnection',side_effect=OSError('offline')):
            self.assertFalse(m.report_uninstalled(('example.invalid',443,'a'*64)))
        self.assertFalse(m.report_uninstalled(None))

if __name__ == '__main__':
    unittest.main()
