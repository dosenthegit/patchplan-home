import {createHash, createHmac, randomBytes, scrypt, scryptSync, timingSafeEqual} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {promisify} from 'node:util';

const derive = promisify(scrypt);
const sessionLifetime = 12 * 60 * 60_000;
const maxFormBytes = 4096;
const token = () => randomBytes(32).toString('base64url');
const digest = value => createHash('sha256').update(value).digest();
const noStore = {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'};
const escape = value => value.replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[char]);

function returnPath(value, origin) {
  if (!value?.startsWith('/') || value.startsWith('//') || /[\\\x00-\x1f\x7f]/.test(value)) return '/';
  const url = new URL(value,origin);
  return url.origin===origin && !url.pathname.startsWith('//') && !['/login','/logout'].includes(url.pathname) ? url.pathname+url.search : '/';
}

function redirect(res, location, cookie) {
  return res.writeHead(303,{...noStore,Location:location,...(cookie?{'Set-Cookie':cookie}:{})}).end();
}

function loginPage(req,res,status,next,message='',showForm=true,retryAfter=60) {
  const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · Patchplan</title><style>
:root{color-scheme:light dark;font:16px system-ui;--text:#17283a;--surface:#fff;--bg:#f4f7fa;--border:#d6e0e9;--brand:#126b62;--error:#a63350}
@media(prefers-color-scheme:dark){:root{--text:#f0f4f9;--surface:#192733;--bg:#101923;--border:#3a4b5c;--brand:#25695f;--error:#ffb5c8}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);min-height:100vh;display:grid;place-items:center;padding:1.25rem}
main{width:min(100%,26rem);background:var(--surface);border:1px solid var(--border);border-radius:1rem;padding:clamp(1.25rem,5vw,2rem)}
.brand{font-weight:750;margin:0}h1{font-size:1.65rem;margin:1.1rem 0}label{display:block;font-weight:600;margin:.9rem 0}
input,button{display:block;width:100%;font:inherit;border:1px solid var(--border);border-radius:.5rem;padding:.7rem;line-height:1.25}
input{margin-top:.35rem;background:var(--surface);color:inherit}button{margin-top:1.25rem;background:var(--brand);color:#fff;font-weight:650;cursor:pointer}
:focus-visible{outline:2px solid currentColor;outline-offset:3px}.message{color:var(--error)}
</style></head><body><main><p class="brand">Patchplan</p><h1>Sign in</h1>
${message?'<p class="message" role="alert">'+escape(message)+'</p>':''}
${showForm?`<form method="post" action="/login"><input type="hidden" name="next" value="${escape(next)}">
<label>Username<input name="username" autocomplete="username" required maxlength="64"></label>
<label>Password<input type="password" name="password" autocomplete="current-password" required maxlength="512"></label>
<button type="submit">Sign in</button></form>`:''}</main></body></html>`;
  // A native form needs its same-origin Origin header for the POST check.
  return res.writeHead(status,{...noStore,'Referrer-Policy':'same-origin','Content-Type':'text/html; charset=utf-8',
    'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    ...(status===429?{'Retry-After':String(retryAfter)}:{})}).end(req.method==='HEAD'?undefined:page);
}

async function readForm(req) {
  if (Number(req.headers['content-length'])>maxFormBytes) { req.resume(); return null; }
  let size = 0;
  const chunks = [];
  for await (const chunk of req.iterator({destroyOnReturn:false})) {
    size += chunk.length;
    if (size>maxFormBytes) { req.resume(); return null; }
    chunks.push(chunk);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
}

// H-08 (3.3.0): sign-in limits per source and per account, with bounded memory and backoff.
// A failing source is slowed down and then blocked with exponential backoff. Failures for an
// account from many sources slow down only sources that already failed, so an attacker can
// not lock the administrator out from another source. Successful sign-in clears the source.
export function loginLimiter({now = Date.now, window = 15 * 60_000, sourceLimit = 5, accountLimit = 30,
                              maxBlock = 15 * 60_000, maxEntries = 4096} = {}) {
  const sources = new Map(), accounts = new Map();
  const touch = (map, key) => {
    let entry = map.get(key);
    const t = now();
    if (entry && t - entry.first > window && (!entry.blockedUntil || entry.blockedUntil <= t)) { map.delete(key); entry = undefined; }
    if (!entry) {
      while (map.size >= maxEntries) map.delete(map.keys().next().value);
      entry = {first: t, failures: 0, blockedUntil: 0, pending: 0};
    } else map.delete(key);
    map.set(key, entry);  // most recently used last
    return entry;
  };
  const accountKey = user => String(user).slice(0, 64).toLowerCase();
  return {
    // Returns 0 when an attempt may start, otherwise the seconds to wait.
    check(source, user) {
      const t = now(), s = touch(sources, source), a = touch(accounts, accountKey(user));
      if (s.blockedUntil > t) return Math.ceil((s.blockedUntil - t) / 1000);
      if (s.pending >= 1) return 1;
      if (a.failures >= accountLimit && s.failures > 0) return Math.ceil(Math.min(maxBlock, window) / 1000);
      return 0;
    },
    start(source) { touch(sources, source).pending++; },
    finish(source) { const s = sources.get(source); if (s && s.pending > 0) s.pending--; },
    failure(source, user) {
      const t = now(), s = touch(sources, source), a = touch(accounts, accountKey(user));
      s.failures++; a.failures++;
      if (s.failures >= sourceLimit) s.blockedUntil = t + Math.min(maxBlock, 30_000 * 2 ** (s.failures - sourceLimit));
      return {sourceFailures: s.failures, accountFailures: a.failures, blockedSeconds: s.blockedUntil > t ? Math.ceil((s.blockedUntil - t) / 1000) : 0};
    },
    success(source) { sources.delete(source); },
    size() { return sources.size + accounts.size; },
  };
}

export function homeLogin(config = process.env, {audit = () => {}, now = Date.now} = {}) {
  const username = config.PATCHPLAN_HOME_USERNAME || 'admin';
  function allowsOrigin(origin) {
    const url = new URL(origin);
    return url.protocol==='https:' || config.PATCHPLAN_HOME_ALLOW_HTTP==='true' ||
      ['localhost','127.0.0.1','[::1]'].includes(url.hostname);
  }
  let password;
  let configurationError;
  try {
    password = config.PATCHPLAN_HOME_PASSWORD_FILE
      ? readFileSync(config.PATCHPLAN_HOME_PASSWORD_FILE,'utf8').replace(/\r?\n$/,'')
      : config.PATCHPLAN_HOME_PASSWORD || '';
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(username)) {
      configurationError = 'Use 1–64 letters, numbers, dots, hyphens or underscores for PATCHPLAN_HOME_USERNAME.';
    } else if (password.length<12 || Buffer.byteLength(password)>512) {
      configurationError = 'Set PATCHPLAN_HOME_PASSWORD or PATCHPLAN_HOME_PASSWORD_FILE with a password of at least 12 characters and at most 512 bytes.';
    }
  } catch {
    configurationError = 'Check that the container can read PATCHPLAN_HOME_PASSWORD_FILE.';
  }
  const salt = randomBytes(16);
  const proof = configurationError ? null : scryptSync(password,salt,32);
  password = undefined;
  const usernameProof = digest(username);
  // K-08: a submitted user name can be a password typed into the wrong field. Logs and the audit
  // table therefore name the account only when it is the configured account; any other value
  // appears as a keyed hash (random key per server start, never stored), which still lets an
  // administrator correlate repeated attempts within one run without keeping the text.
  const logKey = randomBytes(32);
  const userLabel = user => user===username ? {user:username} : {userHash:createHmac('sha256',logKey).update(user).digest('hex').slice(0,16)};
  const sessions = new Map();
  const limiter = loginLimiter({now});
  let pending = 0;

  const cookieName = origin => origin.startsWith('https://')?'__Host-patchplan-home-session':'patchplan-home-session';
  const cookie = (origin,value,maxAge) => cookieName(origin)+'='+value+
    '; Max-Age='+maxAge+'; Path=/; HttpOnly; SameSite=Strict'+(origin.startsWith('https://')?'; Secure':'');
  function session(req,origin) {
    const prefix = cookieName(origin)+'=';
    const id = (req.headers.cookie || '').split(';').map(part=>part.trim()).find(part=>part.startsWith(prefix))?.slice(prefix.length);
    const entry = sessions.get(id);
    return entry?.origin===origin && entry.expires>Date.now() ? entry : undefined;
  }
  async function handle(req,res,url,origin) {
    if (url.pathname==='/logout') {
      if (req.method!=='POST' || req.headers.origin!==origin) return loginPage(req,res,403,'/','Invalid sign-out request.',false);
      const entry = session(req,origin);
      if (entry) sessions.delete(entry.id);
      return redirect(res,'/login',cookie(origin,'',0));
    }
    if (!['GET','HEAD','POST'].includes(req.method)) return loginPage(req,res,405,'/','Method not allowed.',false);
    if (configurationError) return loginPage(req,res,503,'/','Home sign-in is unavailable. Check the Patchplan container configuration and logs.',false);
    if (req.method!=='POST') {
      const next = returnPath(url.searchParams.get('next'),origin);
      if (session(req,origin)) return redirect(res,next);
      return loginPage(req,res,200,next);
    }
    if (req.headers.origin!==origin || !req.headers['content-type']?.startsWith('application/x-www-form-urlencoded')) {
      return loginPage(req,res,403,'/','Invalid sign-in request.',false);
    }
    const form = await readForm(req);
    if (!form) return loginPage(req,res,413,'/','Sign-in request is too large.');
    const next = returnPath(form.get('next'),origin);
    const user = form.get('username') || '', submitted = form.get('password') || '';
    // The network boundary supplies the client address (trusted proxies only).
    const source = req.patchplanClient || req.socket?.remoteAddress || 'unknown';
    const wait = limiter.check(source,user);
    // scrypt is CPU-bound: a small global cap protects the server; one attempt per source at a time.
    if (wait || pending>=8) {
      audit({event:'login-throttled',source,...userLabel(user),retryAfter:wait||1});
      return loginPage(req,res,429,next,'Too many sign-in attempts from this address. Try again later.',true,wait||1);
    }
    if (Buffer.byteLength(submitted)>512) {
      const f = limiter.failure(source,user);
      audit({event:'login-failed',source,...userLabel(user),...f});
      return loginPage(req,res,401,next,'Invalid username or password.');
    }
    pending++;
    limiter.start(source);
    let valid;
    try {
      const match = timingSafeEqual(await derive(submitted,salt,32),proof);
      valid = timingSafeEqual(digest(user),usernameProof) && match;
    } finally { pending--; limiter.finish(source); }
    if (!valid) {
      const f = limiter.failure(source,user);
      audit({event:'login-failed',source,...userLabel(user),...f});
      return loginPage(req,res,401,next,'Invalid username or password.');
    }
    limiter.success(source);
    audit({event:'login-succeeded',source,user:username});
    const now = Date.now();
    const previous = session(req,origin);
    if (previous) sessions.delete(previous.id);
    for (const [id,entry] of sessions) if (entry.expires<=now) sessions.delete(id);
    while (sessions.size>=128) sessions.delete(sessions.keys().next().value);
    const id = token();
    sessions.set(id,{id,origin,principal:{id:username,role:'admin'},expires:now+sessionLifetime});
    return redirect(res,next,cookie(origin,id,sessionLifetime/1000));
  }
  return {configurationError, allowsOrigin, session, handle};
}
