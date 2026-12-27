import {createHash, createHmac, randomBytes, scrypt, scryptSync, timingSafeEqual} from 'node:crypto';
import {closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync} from 'node:fs';
import {dirname, join} from 'node:path';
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

function loginPage(req,res,status,next,message='',showForm=true,retryAfter=60,code=false) {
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
${code?'<label>Authentication code<input name="code" inputmode="numeric" autocomplete="one-time-code" required maxlength="16"></label>\n':''}<button type="submit">Sign in</button></form>`:''}</main></body></html>`;
  // A native form needs its same-origin Origin header for the POST check.
  return res.writeHead(status,{...noStore,'Referrer-Policy':'same-origin','Content-Type':'text/html; charset=utf-8',
    'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    ...([429,503].includes(status)&&showForm?{'Retry-After':String(retryAfter)}:{})}).end(req.method==='HEAD'?undefined:page);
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

// Optional second factor (3.4.0): TOTP, RFC 6238, with HMAC-SHA-1, 30 seconds and six digits, which every
// authenticator application supports. The secret is base32 in a read-only file.
const stepMs = 30_000;
export function totp(secret, step, digits = 6) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac('sha1',secret).update(counter).digest();
  return String((mac.readUInt32BE(mac[19]&15)&0x7fffffff)%10**digits).padStart(digits,'0');
}
export function totpSecret(text) {
  const value = text.replace(/\s+/g,'').replace(/=+$/,'').toUpperCase();
  if (!/^[A-Z2-7]{32,128}$/.test(value) || [1,3,6].includes(value.length%8)) throw Error('format');
  const bytes = [];
  let bits = 0, count = 0;
  for (const c of value) {
    bits = (bits<<5|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c))&0xfff;
    count += 5;
    if (count>=8) { count -= 8; bytes.push(bits>>count&255); }
  }
  // At least 160 bits. A random secret of that size never has so few different bytes: this refuses examples.
  if (bytes.length<20 || new Set(bytes).size<8) throw Error('strength');
  return Buffer.from(bytes);
}
// The last accepted time step of one secret, in its own small file outside the database: a restored database, a
// lost audit row or another server version does not change it. The name is the SHA-256 of the secret (160 random
// bits cannot be found from it); the file holds the step alone, never the secret or a code. read() returns null
// only when there is no file. Anything that is not exactly what write() makes throws.
export function stepFile(directory, name) {
  const folder = join(directory,'sign-in'), file = join(folder,'totp-'+name+'.json'), temporary = file+'.tmp';
  const text = step => JSON.stringify({version:1,secret:name,step})+'\n';
  const own = (st, kind) => { if (!st[kind]() || st.uid!==process.getuid() || st.mode&0o022) throw Error('unsafe type, owner or mode'); };
  function sync(path) { const fd = openSync(path,constants.O_RDONLY|constants.O_DIRECTORY); try { fsyncSync(fd); } finally { closeSync(fd); } }
  function read() {
    let fd;
    try { own(lstatSync(folder),'isDirectory'); fd = openSync(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK); }
    catch (error) { if (error.code==='ENOENT') return null; throw error; }
    try {
      const st = fstatSync(fd);
      own(st,'isFile');
      if (st.nlink!==1 || st.size>256) throw Error('unexpected file');
      const raw = readFileSync(fd,'utf8'), step = JSON.parse(raw).step;
      if (!Number.isSafeInteger(step) || step<1 || raw!==text(step)) throw Error('unexpected content');
      return step;
    } finally { closeSync(fd); }
  }
  // Durable before it returns: new file, fsync, rename, fsync of the folder. After a power cut the old or the new
  // content is there, never a part.
  function write(step) {
    try { mkdirSync(folder,{mode:0o700}); sync(dirname(folder)); } catch (error) { if (error.code!=='EEXIST') throw error; }
    own(lstatSync(folder),'isDirectory');
    rmSync(temporary,{force:true});
    const fd = openSync(temporary,'wx',0o600);
    try { writeSync(fd,text(step)); fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(temporary,file);
    sync(folder);
  }
  return {read,write};
}
// A code is accepted once: only a time step after "floor" counts, and an accepted step becomes the floor. The
// floor of a new process is the highest of
//  - the stored step of this secret, which is written before a session is made;
//  - its own clock: one step ahead of now, which is the tolerance;
//  - the audit log, as further evidence: one step ahead of the last sign-in with this secret.
// First use of a secret: no file and no sign-in in the audit log. The file is then made at the start. A file that
// is missing although the log knows the secret, or that cannot be read, checked or written, closes the sign-in.
// It is never replaced by guesswork: a new secret opens the sign-in again.
// While the process runs, "seen" is the latest step it has met: when the clock goes back, older steps stay closed.
export function secondFactor(secret, {now = Date.now, monotonic = () => performance.now(), lastSignIn = () => null, directory} = {}) {
  const name = createHash('sha256').update('patchplan-home-totp\0').update(secret).digest('hex'), id = name.slice(0,12);
  const file = stepFile(directory,name);
  const step = t => Math.floor(t/stepMs);
  const last = lastSignIn(id);
  let floor = Math.max(step(now()),last?step(last):0)+1, seen = 0, refused = [], problem = '';
  try {
    const stored = file.read();
    if (stored!==null) floor = Math.max(floor,stored);
    else if (last) problem = 'the file with the last used time step is missing, but this secret has been used';
    else file.write(floor);
  } catch (error) { problem = 'the last used time step cannot be read or stored ('+(error.code||error.message)+')'; }
  const opened = floor+1; // first step that this process may accept
  const current = () => { const s = step(now()); if (s>seen) seen = s; return s; };
  return {id,problem,
    // Seconds until a code can be accepted at all; the same for everybody and independent of what is sent.
    wait() {
      const s = current(), first = Math.max(opened,seen-1);
      return s>=first ? 0 : Math.ceil((first*stepMs-now())/1000);
    },
    // Compares all three steps every time. Returns the matching step that is still open, or 0.
    match(text) {
      const given = String(text).replace(/\s+/g,''), usable = /^[0-9]{6}$/.test(given), candidate = Buffer.from(usable?given:'000000');
      const s = current();
      let hit = 0;
      for (const at of [s-1,s,s+1]) {
        const same = timingSafeEqual(Buffer.from(totp(secret,Math.max(at,0))),candidate);
        if (same && usable && at>floor && at>=seen-1) hit = at;
      }
      return hit;
    },
    // Uses the step up. false: it could not be stored safely, and there must be no session. It is used up anyway.
    // The file is read again, so that it never goes down, whatever has happened to it since the start.
    use(at) {
      floor = at;
      try {
        const stored = file.read();
        if (stored===null || stored>=at) throw Error(stored===null?'the file is missing':'a later step is stored');
        file.write(at);
        return true;
      } catch (error) {
        console.error('PPH_TOTP: a sign-in was refused: the used time step cannot be stored ('+(error.code||error.message)+'). See docs/MAINTENANCE.md, Two-factor sign-in.');
        return false;
      }
    },
    // Wrong codes with the right password, from every source together: whoever gets here knows the password, and
    // forged or many addresses must not give more guesses. Nobody without the password can cause this limit.
    limited() { const t = monotonic(); refused = refused.filter(x=>t-x<15*60_000); return refused.length>=10; },
    refuse() { refused.push(monotonic()); },
  };
}

export function homeLogin(config = process.env, {audit = () => {}, now = Date.now, monotonic, lastSignIn, directory = config.PATCHPLAN_DATA_DIR || '/data'} = {}) {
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
  // Set but empty, missing, unreadable or weak: refuse to start. Two-factor sign-in is never switched off silently.
  let factor = null;
  if (config.PATCHPLAN_HOME_TOTP_FILE!==undefined) {
    let text;
    try { text = readFileSync(config.PATCHPLAN_HOME_TOTP_FILE.trim(),'utf8'); }
    catch { configurationError ??= 'PATCHPLAN_HOME_TOTP_FILE is set, but the container cannot read that file.'; }
    let secret;
    if (text!==undefined) try { secret = totpSecret(text); }
    catch { configurationError ??= 'PATCHPLAN_HOME_TOTP_FILE must contain one random base32 secret of at least 160 bits (32 characters A–Z and 2–7).'; }
    if (secret) factor = secondFactor(secret,{now,monotonic,lastSignIn,directory});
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

  // One text for every reason, so that it does not tell which part was wrong.
  const invalid = factor ? 'Invalid username, password or authentication code.' : 'Invalid username or password.';
  const page = (req,res,status,next,message='',showForm=true,retryAfter=60) => loginPage(req,res,status,next,message,showForm,retryAfter,Boolean(factor));
  const opens = () => {
    if (factor?.problem) return 'Sign-in is closed: the server cannot rely on its stored sign-in state. Its log and the maintenance guide say what to do.';
    const wait = factor?.wait();
    return !wait ? '' : wait<=90 ? 'The server has just started. Sign-in opens in '+wait+' seconds.' :
      'The clock of the server is behind an earlier sign-in. Check the time on the server. Sign-in opens in '+Math.ceil(wait/60)+' minutes.';
  };
  if (factor?.problem) console.error('PPH_TOTP: sign-in is closed: '+factor.problem+'. Agents and jobs go on. See docs/MAINTENANCE.md, Two-factor sign-in.');
  else if (factor?.wait()>90) console.error('PPH_TOTP: the clock is '+Math.round(factor.wait()/60)+' minutes behind the last sign-in with this secret. Sign-in stays closed until then. Correct the clock; if the earlier time was the wrong one, replace the secret (docs/MAINTENANCE.md).');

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
      return page(req,res,200,next,opens());
    }
    if (req.headers.origin!==origin || !req.headers['content-type']?.startsWith('application/x-www-form-urlencoded')) {
      return loginPage(req,res,403,'/','Invalid sign-in request.',false);
    }
    const form = await readForm(req);
    if (!form) return page(req,res,413,'/','Sign-in request is too large.');
    const next = returnPath(form.get('next'),origin);
    const user = form.get('username') || '', submitted = form.get('password') || '';
    // Before anything is judged or counted: no code can be right yet, for nobody.
    const closed = factor?.problem ? 3600 : factor?.wait();
    if (closed) return page(req,res,503,next,opens(),true,closed);
    // The network boundary supplies the client address (trusted proxies only).
    const source = req.patchplanClient || req.socket?.remoteAddress || 'unknown';
    const wait = limiter.check(source,user);
    // scrypt is CPU-bound: a small global cap protects the server; one attempt per source at a time.
    if (wait || pending>=8) {
      audit({event:'login-throttled',source,...userLabel(user),retryAfter:wait||1});
      return page(req,res,429,next,'Too many sign-in attempts from this address. Try again later.',true,wait||1);
    }
    if (Buffer.byteLength(submitted)>512) {
      const f = limiter.failure(source,user);
      audit({event:'login-failed',source,...userLabel(user),...f});
      return page(req,res,401,next,invalid);
    }
    pending++;
    limiter.start(source);
    let valid, refused;
    try {
      const match = timingSafeEqual(await derive(submitted,salt,32),proof);
      valid = timingSafeEqual(digest(user),usernameProof) && match;
      if (factor) {
        // From here to use() nothing waits: of two requests with the same code only the first gets it.
        const code = factor.match(form.get('code') ?? '');
        const limited = factor.limited();
        const known = valid;
        valid = valid && code>0 && !limited;
        if (valid) valid = factor.use(code); // stored before there is a session
        else if (known) { if (!limited) factor.refuse(); refused = {event:'second-factor-refused',source,user:username,limited}; }
      }
    } finally { pending--; limiter.finish(source); }
    if (!valid) {
      const f = limiter.failure(source,user);
      audit({event:'login-failed',source,...userLabel(user),...f});
      page(req,res,401,next,invalid);
      // Written after the answer: the time that the audit log takes must not tell that the password was right.
      if (refused) setImmediate(()=>audit(refused));
      return;
    }
    limiter.success(source);
    audit({event:'login-succeeded',source,user:username,...factor&&{secondFactor:factor.id}});
    const now = Date.now();
    const previous = session(req,origin);
    if (previous) sessions.delete(previous.id);
    for (const [id,entry] of sessions) if (entry.expires<=now) sessions.delete(id);
    while (sessions.size>=128) sessions.delete(sessions.keys().next().value);
    const id = token();
    sessions.set(id,{id,origin,principal:{id:username,role:'admin'},expires:now+sessionLifetime});
    return redirect(res,next,cookie(origin,id,sessionLifetime/1000));
  }
  return {configurationError, allowsOrigin, session, handle, secondFactor: Boolean(factor)};
}
