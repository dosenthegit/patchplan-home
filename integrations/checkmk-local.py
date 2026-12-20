#!/usr/bin/env python3
"""Checkmk local check for a dedicated monitoring host."""
import http.client
import json
from pathlib import Path
import ssl
import sys

def main():
    directory = Path('/etc/patchplan-monitor')
    cfg = json.loads((directory / 'client.json').read_text())
    context = ssl.create_default_context(cafile=str(directory / 'ca.pem'))
    context.load_cert_chain(directory / 'client.pem', directory / 'client.key')
    client = http.client.HTTPSConnection(cfg['hostname'], cfg.get('port', 8443),
                                         timeout=5, context=context)
    try:
        token = (directory / 'token').read_text().strip()
        client.request('GET', '/v1/checkmk', headers={'Authorization': 'Bearer ' + token})
        response = client.getresponse()
        if response.status != 200:
            raise ValueError()
        data = response.read(1048577)
        if not data or len(data) > 1048576:
            raise ValueError()
        print('0 "Patchplan API" - OK')
        sys.stdout.write(data.decode('ascii'))
    finally:
        client.close()

if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('3 "Patchplan API" - No valid data received')
