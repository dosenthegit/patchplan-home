#!/usr/bin/env python3
"""Lab switchboard for native acceptance: one TLS endpoint, three upstreams.

  switchboard.py serve --lab lab.json   listen on lab["listen"], forward to the upstream named in
                                      <state>/upstream: real | stub | down
The agent always talks to the same HTTPS origin, so "network lost" and "compromised server" can be
produced without touching the guest. The stub presents the lab certificate (that is what a
compromised server would do) and follows <state>/stub.json. Never use outside the isolated lab.
"""
import json, os, socket, ssl, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def pump(a, b):
    try:
        while (d := a.recv(65536)):
            b.sendall(d)
    except OSError:
        pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass


def stub(state, port, cert, key):
    class H(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, *a): pass
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))) or b'{}')
            plan = json.loads((state / 'stub.json').read_text())
            op = self.path.rsplit('/', 1)[-1]
            kind = 'claim' if 'claim' in body else op
            with (state / 'stub.log').open('a') as f:
                f.write(json.dumps({'t': time.time(), 'kind': kind, 'inventory': 'inventory' in body, 'body': {k: body[k] for k in body if k in ('claim', 'id', 'state', 'code', 'localHold', 'permissions')}}) + '\n')
            answer = plan.get(kind, {'status': 503, 'json': {}})
            if answer.get('hangup'):
                self.close_connection = True; self.connection.close(); return
            doc = json.loads(json.dumps(answer.get('json', {})).replace('"@DEADLINE@"', str(int(time.time() * 1000) + 3600_000))
                             .replace('@UUID@', __import__('uuid').uuid4().__str__()).replace('@RES@', os.urandom(16).hex()))
            raw = json.dumps(doc).encode()
            self.send_response(answer.get('status', 200)); self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)
        def do_GET(self):
            f = json.loads((state / 'stub.json').read_text()).get('files', {}).get(self.path)
            raw = Path(f).read_bytes() if f else b'{}'
            self.send_response(200 if f else 404); self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)
    srv = ThreadingHTTPServer(('127.0.0.1', port), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


def main():
    lab = json.loads(Path(sys.argv[sys.argv.index('--lab') + 1]).read_text())
    state = Path(lab['state']); state.mkdir(exist_ok=True); (state / 'upstream').write_text('real'); (state / 'stub.json').write_text('{}')
    threading.Thread(target=stub, args=(state, lab['stub_port'], lab['tls_cert'], lab['tls_key']), daemon=True).start()
    host, port = lab['listen'].rsplit(':', 1)
    l = socket.create_server((host, int(port)), reuse_port=False, backlog=64)
    while True:
        c, _ = l.accept()
        where = (state / 'upstream').read_text().strip()
        target = {'real': lab['real'], 'stub': '127.0.0.1:%d' % lab['stub_port']}.get(where)
        if not target:
            c.close(); continue
        try: u = socket.create_connection(tuple([target.rsplit(':', 1)[0], int(target.rsplit(':', 1)[1])]), timeout=10)
        except OSError: c.close(); continue
        u.settimeout(None)
        for x in ((c, u), (u, c)): threading.Thread(target=pump, args=x, daemon=True).start()


main()
