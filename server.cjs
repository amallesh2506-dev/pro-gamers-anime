'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const scrypt = promisify(crypto.scrypt);
const root = __dirname;
const envFile = path.join(root, '.env');
if (fs.existsSync(envFile)) {
  for (const line of fs.readFileSync(envFile, 'utf8').split(/\r?\n/)) {
    const match = line.match(/^([A-Z_]+)=(.*)$/);
    if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2].trim();
  }
}
const production = process.env.NODE_ENV === 'production';
const origin = process.env.APP_ORIGIN ? new URL(process.env.APP_ORIGIN).origin : null;
const adminName = (process.env.ADMIN_USERNAME || 'pro gamers').trim();
const adminPassword = process.env.ADMIN_PASSWORD;
if (!adminPassword) throw new Error('Set ADMIN_PASSWORD in .env or the environment.');
if (production && (!origin || !origin.startsWith('https://') || adminPassword.length < 12))
  throw new Error('Production requires an HTTPS APP_ORIGIN and an admin password of at least 12 characters.');
const adminSalt = crypto.randomBytes(16);
const adminHash = crypto.scryptSync(adminPassword, adminSalt, 64);
const dataDir = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(root, 'data');
const mediaDir = path.join(dataDir, 'media-files');
fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
function readJson(name, fallback) {
  const file = path.join(dataDir, name);
  if (!fs.existsSync(file)) return fallback;
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}
function saveJson(name, value) {
  const file = path.join(dataDir, name);
  const temp = file + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(value, null, 2), { mode: 0o600 });
  fs.renameSync(temp, file);
}
const users = readJson('users.json', []);
const media = readJson('media.json', {});
const catalog = readJson('catalog.json', []);
const maxId = () => Math.max(12, ...catalog.map(x => x.id));
const sessions = new Map(), attempts = new Map();
const ttl = 12 * 60 * 60 * 1000;
const key = s => String(s).trim().replace(/\s+/g, ' ').toLowerCase();
const digest = s => crypto.createHash('sha256').update(s).digest('hex');
function safeEqual(a, b) { return a.length === b.length && crypto.timingSafeEqual(a, b); }
function send(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(data));
}
function cookieToken(req) {
  const match = (req.headers.cookie || '').match(/(?:^|;\s*)pga_session=([a-f0-9]{64})(?:;|$)/);
  return match ? digest(match[1]) : null;
}
function current(req) {
  const id = cookieToken(req), s = id && sessions.get(id);
  if (!s || s.expires < Date.now()) { if (id) sessions.delete(id); return null; }
  if (s.role === 'admin') return { username: adminName, role: 'admin', starred: [] };
  const u = users.find(x => x.id === s.userId);
  return u ? { username: u.username, role: 'viewer', starred: u.starred, joined: u.joined } : null;
}
function setSession(res, role, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(digest(token), { role, userId, expires: Date.now() + ttl });
  res.setHeader('Set-Cookie', 'pga_session=' + token + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + ttl / 1000 + (production ? '; Secure' : ''));
}
function body(req) {
  return new Promise((resolve, reject) => {
    let size = 0, chunks = [];
    req.on('data', chunk => { size += chunk.length; if (size > 16384) { reject(new Error('Body too large')); req.destroy(); } else chunks.push(chunk); });
    req.on('end', () => { try { const v = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); if (!v || typeof v !== 'object' || Array.isArray(v)) throw Error(); resolve(v); } catch { reject(new Error('Invalid JSON')); } });
    req.on('error', reject);
  });
}
function validHost(req) {
  const host = (req.headers.host || '').toLowerCase();
  if (origin) return host === new URL(origin).host.toLowerCase();
  return /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(host);
}
function validMutation(req) {
  if (req.headers['x-pga-request'] !== '1' || !String(req.headers['content-type'] || '').startsWith('application/json')) return false;
  const expected = origin || 'http://' + req.headers.host;
  if (req.headers.origin && req.headers.origin !== expected) return false;
  if (req.headers['sec-fetch-site'] && !['same-origin', 'none'].includes(req.headers['sec-fetch-site'])) return false;
  return true;
}
function limited(req) {
  const ip = req.socket.remoteAddress || 'unknown', now = Date.now();
  let a = attempts.get(ip);
  if (!a || a.until < now) { a = { count: 0, until: now + 15 * 60 * 1000 }; attempts.set(ip, a); }
  a.count++; return a.count > 30;
}
function publicUser(u) { return { username: u.username, role: 'viewer', starred: u.starred, joined: u.joined }; }
const dummySalt = crypto.randomBytes(16), dummyHash = crypto.randomBytes(64);
async function uploadVideo(req, res, user) {
  if (!user || user.role !== 'admin') return send(res, 403, { error: 'Admin access required.' });
  const expected = origin || 'http://' + req.headers.host;
  if (req.headers['x-pga-request'] !== '1' || (req.headers.origin && req.headers.origin !== expected) ||
      (req.headers['sec-fetch-site'] && !['same-origin', 'none'].includes(req.headers['sec-fetch-site'])))
    return send(res, 403, { error: 'Request rejected.' });
  const ext = { 'video/mp4': 'mp4', 'video/webm': 'webm', 'video/ogg': 'ogv' }[req.headers['content-type']];
  const size = Number(req.headers['content-length']);
  if (!ext || !Number.isSafeInteger(size) || size < 1 || size > 500 * 1024 * 1024)
    return send(res, 400, { error: 'Use an MP4, WebM or Ogg video up to 500 MB.' });
  fs.mkdirSync(mediaDir, { recursive: true, mode: 0o700 });
  const name = crypto.randomBytes(16).toString('hex') + '.' + ext;
  const file = path.join(mediaDir, name), temp = file + '.part';
  let handle;
  try {
    handle = await fs.promises.open(temp, 'wx', 0o600);
    let count = 0;
    for await (const chunk of req) {
      count += chunk.length;
      if (count > size) throw new Error('Upload too large.');
      await handle.writeFile(chunk);
    }
    await handle.close(); handle = null;
    if (count !== size) throw new Error('Incomplete upload.');
    await fs.promises.rename(temp, file);
    return send(res, 201, { url: expected + '/media/' + name });
  } catch (e) {
    if (handle) await handle.close().catch(() => {});
    await fs.promises.unlink(temp).catch(() => {});
    if (!res.headersSent && !res.destroyed) return send(res, 400, { error: 'Video upload failed.' });
  }
}
function serveVideo(req, res, name) {
  if (!current(req)) return send(res, 401, { error: 'Please sign in.' });
  if (!/^[a-f0-9]{32}\.(mp4|webm|ogv)$/.test(name)) return send(res, 404, { error: 'Not found.' });
  const file = path.join(mediaDir, name);
  if (!fs.existsSync(file)) return send(res, 404, { error: 'Not found.' });
  const size = fs.statSync(file).size, type = name.endsWith('.mp4') ? 'video/mp4' : name.endsWith('.webm') ? 'video/webm' : 'video/ogg';
  let start = 0, end = size - 1, partial = false;
  if (req.headers.range) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range);
    if (!m || (!m[1] && !m[2])) return send(res, 400, { error: 'Invalid range.' });
    if (!m[1]) start = Math.max(0, size - Number(m[2]));
    else { start = Number(m[1]); if (m[2]) end = Math.min(end, Number(m[2])); }
    if (start > end || start >= size) return send(res, 400, { error: 'Invalid range.' });
    partial = true;
  }
  res.writeHead(partial ? 206 : 200, { 'Content-Type': type, 'Content-Length': end - start + 1,
    'Accept-Ranges': 'bytes', 'Cache-Control': 'private, no-store',
    ...(partial ? { 'Content-Range': 'bytes ' + start + '-' + end + '/' + size } : {}) });
  fs.createReadStream(file, { start, end }).on('error', () => res.destroy()).pipe(res);
}
const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; media-src 'self' blob: https: http:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  try {
    if (!validHost(req)) return send(res, 403, { error: 'Host not allowed.' });
    const url = new URL(req.url, 'http://' + req.headers.host), p = url.pathname;
    if (p.startsWith('/media/') && req.method === 'GET') return serveVideo(req, res, p.slice(7));
    if (p === '/api/admin/upload' && req.method === 'POST') return await uploadVideo(req, res, current(req));
    if ((p === '/' || p === '/index.html') && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      const page = fs.existsSync(path.join(root, 'public', 'index.html')) ? path.join(root, 'public', 'index.html') : path.join(root, 'index.html');
      return fs.createReadStream(page).pipe(res);
    }
    if (p === '/favicon.ico' && req.method === 'GET') { res.writeHead(204); return res.end(); }
    if (!p.startsWith('/api/')) return send(res, 404, { error: 'Not found.' });
    if (req.method !== 'GET' && !validMutation(req)) return send(res, 403, { error: 'Request rejected.' });
    const user = current(req);
    if (p === '/api/session' && req.method === 'GET') return send(res, 200, { user });
    if (['/api/auth/signup', '/api/auth/login'].includes(p) && req.method === 'POST') {
      if (limited(req)) return send(res, 429, { error: 'Too many attempts. Please try again later.' });
      const b = await body(req), username = String(b.username || '').trim().replace(/\s+/g, ' ');
      const password = typeof b.password === 'string' ? b.password : '';
      const role = b.role === 'admin' ? 'admin' : 'viewer';
      if (username.length > 32 || password.length > 128) return send(res, 400, { error: 'Invalid username or password length.' });
      if (p.endsWith('signup')) {
        if (role !== 'viewer') return send(res, 403, { error: 'Admin registration is disabled.' });
        if (!/^[\p{L}\p{N}_ -]{3,32}$/u.test(username) || password.length < 8)
          return send(res, 400, { error: 'Use a 3–32 character username and a password of at least 8 characters.' });
        if (key(username) === key(adminName) || users.some(u => key(u.username) === key(username)))
          return send(res, 409, { error: 'That username is unavailable.' });
        const salt = crypto.randomBytes(16), hash = await scrypt(password, salt, 64);
        if (users.some(u => key(u.username) === key(username))) return send(res, 409, { error: 'That username is unavailable.' });
        const u = { id: crypto.randomUUID(), username, salt: salt.toString('hex'), hash: hash.toString('hex'), starred: [], joined: new Date().toISOString() };
        users.push(u); saveJson('users.json', users); setSession(res, 'viewer', u.id);
        return send(res, 201, { user: publicUser(u) });
      }
      if (role === 'admin') {
        const hash = await scrypt(password, adminSalt, 64);
        if (key(username) !== key(adminName) || !safeEqual(hash, adminHash)) return send(res, 401, { error: 'Incorrect username or password.' });
        setSession(res, 'admin'); return send(res, 200, { user: { username: adminName, role: 'admin', starred: [] } });
      }
      const u = users.find(x => key(x.username) === key(username));
      const hash = await scrypt(password, u ? Buffer.from(u.salt, 'hex') : dummySalt, 64);
      if (!u || !safeEqual(hash, u ? Buffer.from(u.hash, 'hex') : dummyHash)) return send(res, 401, { error: 'Incorrect username or password.' });
      setSession(res, 'viewer', u.id); return send(res, 200, { user: publicUser(u) });
    }
    if (p === '/api/auth/logout' && req.method === 'POST') {
      const id = cookieToken(req); if (id) sessions.delete(id);
      res.setHeader('Set-Cookie', 'pga_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' + (production ? '; Secure' : ''));
      return send(res, 200, { ok: true });
    }
    if (!user) return send(res, 401, { error: 'Please sign in.' });
    if (p === '/api/media' && req.method === 'GET') return send(res, 200, { media });
    if (p === '/api/catalog' && req.method === 'GET') return send(res, 200, { items: catalog });
    if (p === '/api/starred' && req.method === 'PUT') {
      if (user.role !== 'viewer') return send(res, 403, { error: 'Viewer account required.' });
      const b = await body(req), s = cookieToken(req), session = sessions.get(s);
      const u = users.find(x => x.id === session.userId);
      if (!Array.isArray(b.starred)) return send(res, 400, { error: 'Invalid list.' });
      u.starred = [...new Set(b.starred.filter(n => Number.isInteger(n) && n >= 1 && n <= maxId()))];
      saveJson('users.json', users); return send(res, 200, { starred: u.starred });
    }
    if (p.startsWith('/api/admin/')) {
      if (user.role !== 'admin') return send(res, 403, { error: 'Admin access required.' });
      if (p === '/api/admin/users' && req.method === 'GET') return send(res, 200, { users: users.map(u => ({ username: u.username, joined: u.joined })) });
      if (p === '/api/admin/content' && req.method === 'POST') {
        const b = await body(req), title = String(b.title || '').trim(), description = String(b.description || '').trim();
        const poster = String(b.poster || '').trim(), url = String(b.url || '').trim();
        const validUrl = value => { try { const u = new URL(value); return ['http:', 'https:'].includes(u.protocol) && !u.username && !u.password && value.length <= 2048 && (!production || u.protocol === 'https:'); } catch { return false; } };
        if (!title || title.length > 120 || description.length > 500 || !['Movie', 'Series'].includes(b.type) || !['ta', 'en'].includes(b.lang) || !validUrl(url) || (poster && !validUrl(poster)) || catalog.length >= 1000)
          return send(res, 400, { error: 'Check the title, language and direct video URL.' });
        const id = maxId() + 1, item = { id, title, type: b.type, languages: [b.lang], tags: [], image: poster, description };
        catalog.push(item); media[id + ':' + b.lang] = url;
        saveJson('catalog.json', catalog); saveJson('media.json', media);
        return send(res, 201, { item, media });
      }
      if (p === '/api/admin/media' && req.method === 'PUT') {
        const b = await body(req), id = Number(b.id);
        if (!Number.isInteger(id) || id < 1 || id > maxId() || !['ta', 'en'].includes(b.lang)) return send(res, 400, { error: 'Invalid title or language.' });
        const k = id + ':' + b.lang;
        if (!b.url) delete media[k];
        else {
          let u; try { u = new URL(String(b.url)); } catch { return send(res, 400, { error: 'Enter a valid direct video URL.' }); }
          if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || (production && u.protocol !== 'https:') || u.href.length > 2048)
            return send(res, 400, { error: 'Use a valid HTTPS video URL.' });
          media[k] = u.href;
        }
        saveJson('media.json', media); return send(res, 200, { media });
      }
    }
    return send(res, 404, { error: 'Not found.' });
  } catch (e) {
    console.error('Request failed:', e.message);
    if (!res.headersSent && !res.destroyed) send(res, 400, { error: 'Request could not be completed.' });
  }
});
const cleanup = setInterval(() => {
  const now = Date.now();
  for (const [k, s] of sessions) if (s.expires < now) sessions.delete(k);
  for (const [k, a] of attempts) if (a.until < now) attempts.delete(k);
}, 60000); cleanup.unref();
const port = Number(process.env.PORT || 3000), host = process.env.HOST || (production ? '0.0.0.0' : '127.0.0.1');
server.listen(port, host, () => console.log('Pro Gamers Anime running at ' + (origin || 'http://127.0.0.1:' + port)));

