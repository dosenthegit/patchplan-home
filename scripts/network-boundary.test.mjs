import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {once} from 'node:events';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {networkBoundary,parseCidr,inCidr,addressBytes,defaultGateway} from '../network-boundary.mjs';

const req=(remote,headers={},host='home.example.test')=>({socket:{remoteAddress:remote},headers:{host,...headers}});

test('CIDR parsing and IPv4-mapped IPv6 normalisation',()=>{
 assert.ok(inCidr('192.168.1.10',parseCidr('192.168.1.0/24')));
 assert.ok(inCidr('::ffff:192.168.1.10',parseCidr('192.168.1.0/24')));
 assert.ok(!inCidr('192.168.2.10',parseCidr('192.168.1.0/24')));
 assert.ok(inCidr('fd00::5',parseCidr('fd00::/64')));
 assert.ok(!inCidr('fd01::5',parseCidr('fd00::/64')));
 assert.ok(inCidr('10.0.0.7',parseCidr('10.0.0.7')));
 assert.deepEqual(addressBytes('::1').slice(14),[0,1]);
 for(const bad of ['0.0.0.0/0','::/0','10.0.0.0/7','10.0.0.256/32','abc','10.0.0.1/33','10.0.0.1/24/1','10.0.0.1/08'])assert.throws(()=>parseCidr(bad),bad);
 assert.equal(addressBytes('not-an-ip'),null);
 // Ported from the removed legacy proxy test: mixed IPv4/IPv6 lists match only inside each range.
 const net=networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'isolated-http',PATCHPLAN_TRUSTED_PROXIES:'10.42.8.0/28, 192.0.2.9,2001:db8:42::/64'});
 for(const ip of ['10.42.8.0','::ffff:10.42.8.15','192.0.2.9','2001:db8:42::abcd'])assert.ok(net.trusted(ip),ip);
 for(const ip of ['10.42.8.16','10.42.7.255','2001:db8:42:1::1','bad'])assert.ok(!net.trusted(ip),ip);
 for(const bad of ['::/1','::/129','10.0.0.1/','bad/8','::ffff:192.0.2.1/120x'])assert.throws(()=>parseCidr(bad),bad);
});

test('transport must be chosen explicitly; no silent clear-text fallback',()=>{
 assert.throws(()=>networkBoundary({}),/explicitly/);
 assert.throws(()=>networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'tls'}),/TLS_CERT/);
 assert.throws(()=>networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'http'}),/one of/);
 assert.throws(()=>networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'isolated-http'}),/TRUSTED_PROXIES/);
 assert.throws(()=>networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'loopback-proxy'},{gateway:()=>null}),/gateway/);
 assert.equal(networkBoundary({},{tls:true}).mode,'tls');
 assert.throws(()=>networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'isolated-http'},{tls:true}),/tls/);
 assert.equal(networkBoundary({PATCHPLAN_HOME_ALLOW_HTTP:'true'}).mode,'test-http');
 assert.equal(networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'loopback-proxy'},{gateway:()=>'172.18.0.1'}).description,'loopback-proxy (trusted proxies: 172.18.0.1/32)');
});

test('isolated-http: only the configured proxy may connect, with HTTPS and unambiguous headers',()=>{
 const net=networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'isolated-http',PATCHPLAN_TRUSTED_PROXIES:'192.168.10.5/32'});
 // A LAN host that reaches the backend port directly is refused, with or without spoofed headers.
 assert.equal(net.check(req('192.168.10.77'),'/').status,403);
 assert.equal(net.check(req('192.168.10.77',{'x-forwarded-proto':'https'}),'/').status,403);
 // The proxy must have terminated HTTPS.
 assert.equal(net.check(req('192.168.10.5'),'/').status,403);
 assert.equal(net.check(req('192.168.10.5',{'x-forwarded-proto':'http'}),'/').status,403);
 const ok=net.check(req('192.168.10.5',{'x-forwarded-proto':'https','x-forwarded-for':'203.0.113.9','x-real-ip':'203.0.113.9'}),'/');
 assert.deepEqual([ok.ok,ok.secure,ok.client],[true,true,'203.0.113.9']);
 assert.ok(net.check(req('::ffff:192.168.10.5',{'x-forwarded-proto':'HTTPS'}),'/').secure);
 // Ambiguity and conflicts are rejected.
 assert.equal(net.check(req('192.168.10.5',{'x-forwarded-proto':'https, http'}),'/').status,400);
 assert.equal(net.check(req('192.168.10.5',{'x-forwarded-proto':'https',forwarded:'proto=http'}),'/').status,400);
 assert.equal(net.check(req('192.168.10.5',{forwarded:'proto=https;for=1.2.3.4, proto=http'}),'/').status,400);
 assert.equal(net.check(req('192.168.10.5',{'x-forwarded-proto':'https','x-forwarded-host':'evil.test'}),'/').status,400);
 assert.equal(net.check(req('192.168.10.5',{'x-forwarded-proto':'https','x-forwarded-for':'nonsense'}),'/').status,400);
 assert.ok(net.check(req('192.168.10.5',{forwarded:'for="[2001:db8::1]:443";proto=https;host=home.example.test'}),'/').secure);
 assert.equal(net.check(req('192.168.10.5',{forwarded:'proto=https;host=other.test'}),'/').status,400);
 // Client address skips trusted proxies from the right; an attacker's left-most entry is ignored.
 assert.equal(net.check(req('192.168.10.5',{'x-forwarded-proto':'https','x-forwarded-for':'1.1.1.1, 198.51.100.7, 192.168.10.5'}),'/').client,'198.51.100.7');
 // The container health check works only from loopback without forwarded headers.
 assert.ok(net.check(req('127.0.0.1'),'/healthz').ok);
 assert.equal(net.check(req('127.0.0.1',{'x-forwarded-proto':'https'}),'/healthz').status,403);
 assert.equal(net.check(req('127.0.0.1'),'/').status,403);
});

// S4 (3.4.0): "Forwarded" was read after X-Forwarded-For, so a client behind a proxy that passes it on could choose
// its own address, and with it a new sign-in limit for every attempt.
test('a client cannot choose its address with a second forwarded header',()=>{
 const proxy='192.168.10.5',net=networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'isolated-http',PATCHPLAN_TRUSTED_PROXIES:proxy});
 const ask=h=>net.check(req(proxy,{'x-forwarded-proto':'https',...h}),'/login');
 for(let i=1;i<20;i++)assert.equal(ask({'x-forwarded-for':'203.0.113.9',forwarded:'for=10.0.0.'+i}).status,400);
 for(const f of ['for=unknown','for=_hidden','for=""','proto=https;for=198.51.100.1'])assert.equal(ask({'x-forwarded-for':'203.0.113.9',forwarded:f}).status,400,f);
 assert.equal(ask({'x-forwarded-for':'',forwarded:'for=198.51.100.1'}).status,400);
 // The same client in both, one header alone, and a client's own list that the proxy has continued: as before.
 assert.equal(ask({'x-forwarded-for':'1.1.1.1, 203.0.113.9',forwarded:'for=203.0.113.9'}).client,'203.0.113.9');
 assert.equal(ask({'x-forwarded-for':'2001:db8::1',forwarded:'for="[2001:db8:0::1]:443"'}).client,'2001:db8:0::1');
 assert.equal(ask({forwarded:'for=203.0.113.9;proto=https'}).client,'203.0.113.9');
 assert.equal(ask({'x-forwarded-for':'10.0.0.1, 10.0.0.2, 203.0.113.9'}).client,'203.0.113.9');
 assert.equal(ask({'x-forwarded-for':'203.0.113.9',forwarded:'proto=https'}).client,'203.0.113.9');
});

test('tls: forwarded headers only from configured proxies and never contradicting TLS',()=>{
 const net=networkBoundary({},{tls:true});
 const direct=net.check(req('192.168.1.20'),'/');
 assert.deepEqual([direct.ok,direct.secure,direct.client],[true,true,'192.168.1.20']);
 assert.equal(net.check(req('192.168.1.20',{'x-forwarded-for':'10.9.9.9'}),'/').status,400);
 const withProxy=networkBoundary({PATCHPLAN_TRUSTED_PROXIES:'10.0.0.2'},{tls:true});
 assert.equal(withProxy.check(req('10.0.0.2',{'x-forwarded-for':'203.0.113.4'}),'/').client,'203.0.113.4');
 assert.equal(withProxy.check(req('10.0.0.2',{'x-forwarded-proto':'http'}),'/').status,400);
});

test('loopback-proxy trusts the container gateway read from the route table',()=>{
 const dir=mkdtempSync(join(tmpdir(),'route-'));
 try {
  writeFileSync(join(dir,'route'),'Iface\tDestination\tGateway\tFlags\neth0\t00000000\t010012AC\t0003\neth0\t000012AC\t00000000\t0001\n');
  assert.equal(defaultGateway(join(dir,'route')),'172.18.0.1');
 } finally {rmSync(dir,{recursive:true,force:true})}
 const net=networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'loopback-proxy'},{gateway:()=>'172.18.0.1'});
 assert.ok(net.check(req('172.18.0.1',{'x-forwarded-proto':'https'}),'/').secure);
 assert.equal(net.check(req('192.168.1.50',{'x-forwarded-proto':'https'}),'/').status,403);
});

test('live HTTP backend: spoofed X-Forwarded-Proto from a non-proxy is refused',async t=>{
 // Loopback plays the "LAN host"; the trusted proxy is a different address.
 const net=networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'isolated-http',PATCHPLAN_TRUSTED_PROXIES:'192.0.2.10'});
 const server=http.createServer((rq,rs)=>{const a=net.check(rq,rq.url);rs.writeHead(a.ok?200:a.status).end(a.message||'ok')});
 server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());
 const status=await new Promise((resolve,reject)=>http.get({host:'127.0.0.1',port:server.address().port,path:'/api/x',headers:{'X-Forwarded-Proto':'https',Host:'home.example.test'}},r=>{r.resume();resolve(r.statusCode)}).on('error',reject));
 assert.equal(status,403);
});
