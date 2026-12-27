// Patchplan Home 3.3.0 network boundary (H-02, N-09).
//
// A configured https:// origin is not proof that a request was encrypted. Each request is
// classified by how it actually arrived:
//   tls             the server terminates TLS itself (compose.home-https.yaml).
//   loopback-proxy  plain HTTP from a reverse proxy on the same host; the published port must
//                   be bound to 127.0.0.1. Only the configured proxies (default: the
//                   container's gateway, through which Docker forwards host-local traffic)
//                   may connect at all.
//   isolated-http   explicit opt-in: plain HTTP from a reverse proxy on another machine over a
//                   dedicated, isolated network segment. Only the configured proxy addresses
//                   may connect at all. Passwords, sessions and agent tokens cross that segment
//                   in clear text: use TLS to the backend on any shared LAN.
// Forwarded headers (Forwarded, X-Forwarded-*) are believed only from configured proxy
// addresses or CIDRs, must be unambiguous, and are rejected from anyone else. There is no
// silent clear-text fallback: an https:// origin reached without TLS is refused.
import {isIP} from 'node:net';
import {readFileSync} from 'node:fs';

const MODES = ['tls', 'loopback-proxy', 'isolated-http'];

function ipv4Bytes(text) {
  const parts = text.split('.');
  if (parts.length !== 4 || !parts.every(p => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255)) return null;
  return parts.map(Number);
}

// Returns 16 bytes for any IPv4 or IPv6 address; IPv4 is mapped to ::ffff:a.b.c.d so that
// IPv4-mapped IPv6 peers and plain IPv4 rules compare equal.
export function addressBytes(text) {
  if (typeof text !== 'string') return null;
  const value = text.replace(/^\[|\]$/g, '').replace(/%.*$/, '');
  const kind = isIP(value);
  if (kind === 4) return [0,0,0,0,0,0,0,0,0,0,255,255,...ipv4Bytes(value)];
  if (kind !== 6) return null;
  let head = value, tail4 = null;
  const last = value.lastIndexOf(':');
  if (value.slice(last + 1).includes('.')) { tail4 = ipv4Bytes(value.slice(last + 1)); head = value.slice(0, last + 1) + '0:0'; }
  const [left, right] = head.includes('::') ? head.split('::') : [head, null];
  const l = left ? left.split(':') : [], r = right ? right.split(':') : [];
  const groups = right === null ? l : [...l, ...Array(8 - l.length - r.length).fill('0'), ...r];
  if (groups.length !== 8) return null;
  const bytes = groups.flatMap(g => { const n = parseInt(g || '0', 16); return [n >> 8, n & 255]; });
  if (tail4) bytes.splice(12, 4, ...tail4);
  return bytes;
}

export function parseCidr(text) {
  const [addr, bits, extra] = String(text).trim().split('/');
  const bytes = addressBytes(addr);
  if (!bytes || extra !== undefined) throw Error('Invalid proxy address or CIDR: ' + text);
  const v4 = isIP(addr) === 4;
  const max = v4 ? 32 : 128;
  if (bits !== undefined && !/^(0|[1-9][0-9]{0,2})$/.test(bits)) throw Error('Invalid proxy CIDR: ' + text);
  const prefix = bits === undefined ? max : Number(bits);
  if (prefix > max || prefix < (v4 ? 8 : 16)) throw Error('Proxy CIDR is too wide or invalid: ' + text);
  return {bytes, prefix: v4 ? prefix + 96 : prefix, text: String(text).trim()};
}

export function inCidr(address, cidr) {
  const bytes = addressBytes(address);
  if (!bytes) return false;
  for (let bit = 0; bit < cidr.prefix; bit++) {
    const mask = 0x80 >> (bit % 8), i = bit >> 3;
    if ((bytes[i] & mask) !== (cidr.bytes[i] & mask)) return false;
  }
  return true;
}

const isLoopback = address => {
  const b = addressBytes(address);
  return !!b && ((b.slice(0, 15).every(x => x === 0) && b[15] === 1) || (b[10] === 255 && b[11] === 255 && b[12] === 127));
};

// IPv4 default gateway of the container (the Docker bridge gateway for host-local traffic).
export function defaultGateway(routeFile = '/proc/net/route') {
  try {
    for (const line of readFileSync(routeFile, 'utf8').split('\n').slice(1)) {
      const f = line.trim().split(/\s+/);
      if (f[1] === '00000000' && /^[0-9A-F]{8}$/i.test(f[2] || '')) {
        const n = parseInt(f[2], 16);
        return [n & 255, (n >> 8) & 255, (n >> 16) & 255, n >>> 24].join('.');
      }
    }
  } catch {}
  return null;
}

const FORWARDED = ['forwarded', 'x-forwarded-proto', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-port', 'x-real-ip'];

// One value only: Node joins repeated unknown headers with ", ", which makes them ambiguous.
function single(req, name) {
  const value = req.headers[name];
  if (value === undefined) return undefined;
  if (Array.isArray(value) || typeof value !== 'string' || value.includes(',') || value.trim() !== value || !value) return null;
  return value;
}

function parseForwarded(value) {
  // RFC 7239, a single element only: proto=...;for=...;host=...;by=...
  const out = {};
  for (const pair of value.split(';')) {
    const m = /^(for|proto|host|by)=("?)([^"]*)\2$/i.exec(pair.trim());
    if (!m || out[m[1].toLowerCase()] !== undefined) return null;
    out[m[1].toLowerCase()] = m[3];
  }
  return out;
}

// The address of a "for" parameter: 192.0.2.1, 192.0.2.1:443, [2001:db8::1] or [2001:db8::1]:443.
const forAddress = value => /^\[([^\]]+)\](?::\d+)?$/.exec(value)?.[1] ?? value.replace(/^([\d.]+):\d+$/, '$1');

export function networkBoundary(env = process.env, {tls = false, gateway = defaultGateway} = {}) {
  const requested = (env.PATCHPLAN_BACKEND_TRANSPORT || '').trim();
  const allowHttp = env.PATCHPLAN_HOME_ALLOW_HTTP === 'true';
  let mode;
  if (tls) {
    if (requested && requested !== 'tls') throw Error('PATCHPLAN_BACKEND_TRANSPORT must be tls (or unset) with direct TLS');
    mode = 'tls';
  } else if (requested === 'loopback-proxy' || requested === 'isolated-http') {
    mode = requested;
  } else if (requested === 'tls') {
    throw Error('PATCHPLAN_BACKEND_TRANSPORT=tls requires PATCHPLAN_TLS_CERT_FILE and PATCHPLAN_TLS_KEY_FILE (compose.home-https.yaml)');
  } else if (requested) {
    throw Error('PATCHPLAN_BACKEND_TRANSPORT must be one of ' + MODES.join(', '));
  } else if (allowHttp) {
    mode = 'test-http';
  } else {
    throw Error('Choose the backend transport explicitly: direct TLS (compose.home-https.yaml), PATCHPLAN_BACKEND_TRANSPORT=loopback-proxy, or PATCHPLAN_BACKEND_TRANSPORT=isolated-http with PATCHPLAN_TRUSTED_PROXIES. There is no silent clear-text fallback.');
  }
  const configured = (env.PATCHPLAN_TRUSTED_PROXIES || '').split(',').map(v => v.trim()).filter(Boolean).map(parseCidr);
  if (configured.length > 32) throw Error('At most 32 trusted proxy entries');
  let proxies = configured;
  if (mode === 'loopback-proxy' && !proxies.length) {
    const gw = gateway();
    if (!gw) throw Error('loopback-proxy could not determine the container gateway; set PATCHPLAN_TRUSTED_PROXIES');
    proxies = [parseCidr(gw + '/32')];
  }
  if (mode === 'isolated-http' && !proxies.length) throw Error('isolated-http requires PATCHPLAN_TRUSTED_PROXIES (the reverse proxy address or CIDR)');
  const trusted = address => proxies.some(c => inCidr(address, c));
  const description = mode + (proxies.length ? ' (trusted proxies: ' + proxies.map(p => p.text).join(', ') + ')' : '');

  // Returns {ok:true, secure, client} or {ok:false, status, message}.
  function check(req, path) {
    const remote = req.socket?.remoteAddress || '';
    if (path === '/healthz' && isLoopback(remote) && !FORWARDED.some(h => req.headers[h] !== undefined)) {
      return {ok: true, secure: mode === 'tls', client: remote, health: true};
    }
    const fromProxy = trusted(remote);
    const hasForwarded = FORWARDED.some(h => req.headers[h] !== undefined);
    if ((mode === 'loopback-proxy' || mode === 'isolated-http') && !fromProxy) {
      return {ok: false, status: 403, message: 'Direct backend access is not allowed. Use the configured HTTPS reverse proxy.'};
    }
    if (hasForwarded && !fromProxy) {
      return {ok: false, status: 400, message: 'Forwarded headers are accepted only from configured proxies.'};
    }
    let secure = mode === 'tls', client = remote;
    if (fromProxy) {
      const xfp = single(req, 'x-forwarded-proto'), fwd = single(req, 'forwarded');
      const xff = req.headers['x-forwarded-for'], xfh = single(req, 'x-forwarded-host');
      // X-Real-IP and X-Forwarded-Port from a trusted proxy are ignored (never used for decisions).
      if (xfp === null || fwd === null || xfh === null) {
        return {ok: false, status: 400, message: 'Ambiguous forwarded headers.'};
      }
      const parsed = fwd === undefined ? {} : parseForwarded(fwd);
      if (!parsed) return {ok: false, status: 400, message: 'Ambiguous Forwarded header.'};
      const protos = [xfp?.toLowerCase(), parsed.proto?.toLowerCase()].filter(v => v !== undefined);
      if (new Set(protos).size > 1) return {ok: false, status: 400, message: 'Conflicting forwarded protocol headers.'};
      if (xfh !== undefined && xfh.toLowerCase() !== String(req.headers.host || '').toLowerCase()) {
        return {ok: false, status: 400, message: 'The proxy must preserve the Host header.'};
      }
      if (parsed.host !== undefined && parsed.host.toLowerCase() !== String(req.headers.host || '').toLowerCase()) {
        return {ok: false, status: 400, message: 'The proxy must preserve the Host header.'};
      }
      if (mode !== 'tls') {
        if (protos[0] !== 'https') return {ok: false, status: 403, message: 'The reverse proxy must terminate HTTPS and send X-Forwarded-Proto: https.'};
        secure = true;
      } else if (protos.length && protos[0] !== 'https') {
        return {ok: false, status: 400, message: 'Forwarded protocol contradicts the TLS connection.'};
      }
      // Client address: walk X-Forwarded-For from the right, skipping trusted proxies.
      // Two headers that name different clients: one of them came from the client itself. Which one the proxy
      // wrote cannot be known, and the address decides about sign-in limits. So neither is believed.
      const listed = typeof xff === 'string' ? addressBytes(xff.split(',').at(-1).trim()) : null;
      const named = parsed.for ? addressBytes(forAddress(parsed.for)) : null;
      if (xff !== undefined && parsed.for !== undefined && (!listed || !named || String(listed) !== String(named))) {
        return {ok: false, status: 400, message: 'Conflicting forwarded client addresses. The proxy must set one header and remove the other.'};
      }
      const chain = (typeof xff === 'string' ? xff.split(',').map(v => v.trim()) : []).concat(parsed.for ? [forAddress(parsed.for)] : []);
      if (chain.length > 16 || chain.some(v => !addressBytes(v))) return {ok: false, status: 400, message: 'Invalid X-Forwarded-For.'};
      for (let i = chain.length - 1; i >= 0; i--) {
        client = chain[i];
        if (!trusted(chain[i])) break;
      }
    }
    return {ok: true, secure, client};
  }
  return {mode, check, description, trusted};
}
