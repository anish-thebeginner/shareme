import Fastify from 'fastify';
import helmet from '@fastify/helmet';
import formbody from '@fastify/formbody';
import rateLimit from '@fastify/rate-limit';
import argon2 from 'argon2';
import Database from 'better-sqlite3';
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream, mkdirSync, renameSync, rmSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { Transform } from 'node:stream';
import path from 'node:path';
import { newToken, sha, isExpired, esc, MSG } from './lib.js';
import { registerUploads } from './uploads.js';
import { makeStorage } from './storage.js';

const E = process.env;
const DATA = E.DATA_DIR || './data', MAX = Number(E.MAX_BYTES || 10 * 1024 ** 3);
const MAXD = Number(E.MAX_DAYS || 30), DEFD = Number(E.DEFAULT_DAYS || 7);
const QUOTA = Number(E.DAILY_QUOTA_BYTES || 20 * 1024 ** 3), SALT = E.IP_SALT || newToken();
const BASE = E.BASE_URL || E.RENDER_EXTERNAL_URL || 'http://localhost:3000', DAY = 864e5;
mkdirSync(`${DATA}/blobs`, { recursive: true }); mkdirSync(`${DATA}/tmp`, { recursive: true });

const db = new Database(`${DATA}/meta.db`);
db.exec(`create table if not exists files(id integer primary key, token_hash text unique, manage_hash text unique,
  key text, name text, size integer, sha256 text, pw text, expires integer, max_dl integer, dl integer default 0, ip text, created integer);
create table if not exists audit(ts integer, event text, file_id integer, ip text);`);
const hip = (ip) => sha(SALT + ip);
const audit = (ev, id, ip) => db.prepare('insert into audit values(?,?,?,?)').run(Date.now(), ev, id, hip(ip));
const blob = (k) => path.join(DATA, 'blobs', k);
const find = (t) => db.prepare('select * from files where token_hash=?').get(sha(t));
const store = makeStorage(E, DATA);
const purge = async (row) => { try { await store.del(row.key); db.prepare('delete from files where id=?').run(row.id); } catch (e) { app.log.error(e); } }; // row kept on failure so cleanup retries

const app = Fastify({ logger: true, trustProxy: true, requestTimeout: 0, bodyLimit: 1024 * 1024 });
await app.register(helmet, { contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"], scriptSrc: ["'self'", "'unsafe-inline'", 'https://challenges.cloudflare.com'], frameSrc: ['https://challenges.cloudflare.com'], connectSrc: ["'self'"], formAction: ["'self'"], frameAncestors: ["'none'"] } } });
await app.register(formbody);
await app.register(rateLimit, { max: 120, timeWindow: '1 minute', errorResponseBuilder: () => ({ statusCode: 429, error: MSG.limited }) });
app.addContentTypeParser('application/octet-stream', (req, payload, done) => done(null, payload)); // raw stream, never buffered

const page = (title, body, code = 200, reply) => reply.code(code).type('text/html').send(
  `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<link rel=stylesheet href=/style.css><main class=card>${body}<p class=sum><a href=/privacy>Privacy and takedown</a></p></main>`);
const fail = (reply, msg, code) => page('ShareMe', `<h1>ShareMe</h1><p class=err>${esc(msg)}</p><p><a href=/>Share a file</a></p>`, code, reply);

app.get('/', (_, r) => r.type('text/html').send(readFileSync('public/index.html')));
app.get('/style.css', (_, r) => r.type('text/css').send(readFileSync('public/style.css')));
app.get('/healthz', () => ({ ok: true }));

app.put('/api/upload', { config: { rateLimit: { max: 20, timeWindow: '1 hour' } } }, async (req, reply) => {
  if (E.TURNSTILE_SECRET) return reply.code(403).send({ error: 'Use the web uploader.' }); // would bypass the bot check
  const q = req.query, size = Number(req.headers['content-length'] || 0);
  if (!size || size > MAX) return reply.code(413).send({ error: `File must be between 1 byte and ${MAX} bytes.` });
  const used = db.prepare('select coalesce(sum(size),0) s from files where ip=? and created>?').get(hip(req.ip), Date.now() - DAY).s;
  if (used + size > QUOTA) return reply.code(429).send({ error: MSG.limited });
  const days = Math.min(Math.max(parseInt(q.days) || DEFD, 1), MAXD);
  const maxDl = parseInt(q.maxDownloads) > 0 ? parseInt(q.maxDownloads) : null;
  const pw = req.headers['x-password'] ? await argon2.hash(String(req.headers['x-password']), { type: argon2.argon2id }) : null;
  const key = newToken().slice(0, 32), tmp = `${DATA}/tmp/${key}`, hash = createHash('sha256'); let n = 0;
  const meter = new Transform({ transform(c, _, cb) { n += c.length; if (n > MAX) return cb(new Error('too large')); hash.update(c); cb(null, c); } });
  try { await pipeline(req.body, meter, createWriteStream(tmp)); if (n !== size) throw new Error('incomplete'); }
  catch (e) { rmSync(tmp, { force: true }); return reply.code(400).send({ error: MSG.upfail }); }
  try { await store.put(key, tmp); } catch (e) { req.log.error(e); return reply.code(502).send({ error: MSG.upfail }); }
  const token = newToken(), manage = newToken(), name = path.basename(String(q.name || 'file')).slice(0, 200);
  const r = db.prepare('insert into files(token_hash,manage_hash,key,name,size,sha256,pw,expires,max_dl,ip,created) values(?,?,?,?,?,?,?,?,?,?,?)')
    .run(sha(token), sha(manage), key, name, n, hash.digest('hex'), pw, Date.now() + days * DAY, maxDl, hip(req.ip), Date.now());
  audit('upload', r.lastInsertRowid, req.ip);
  return { link: `${BASE}/d/${token}`, manageLink: `${BASE}/api/manage/${manage}`, notice: MSG.manage };
});

app.get('/d/:t', (req, reply) => {
  const row = find(req.params.t);
  if (!row) return fail(reply, MSG.invalid, 404);
  if (isExpired(row)) { purge(row); return fail(reply, MSG.expired, 410); }
  const form = row.pw
    ? `<p>${esc(MSG.prompt)}</p><form method=post action=/d/${esc(req.params.t)}/file><input type=password name=password required autofocus><button>Download</button></form>`
    : `<a class=btn href=/d/${esc(req.params.t)}/file>Download</a>`;
  return page('ShareMe', `<h1>${esc(row.name)}</h1><p>${(row.size / 1048576).toFixed(2)} MB. Expires ${new Date(row.expires).toUTCString()}.</p>
<p class=sum>SHA-256<br><code>${row.sha256}</code></p>${form}`, 200, reply);
});

async function send(req, reply, row) {
  const size = row.size, m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  let start = 0, end = size - 1, code = 200;
  if (m && (m[1] || m[2])) {
    start = m[1] ? Number(m[1]) : size - Number(m[2]); end = m[1] && m[2] ? Math.min(Number(m[2]), size - 1) : size - 1; code = 206;
    if (start > end || start < 0 || start >= size) return reply.code(416).header('content-range', `bytes */${size}`).send();
    reply.header('content-range', `bytes ${start}-${end}/${size}`);
  }
  if (start === 0) db.prepare('update files set dl=dl+1 where id=?').run(row.id);
  audit('download', row.id, req.ip);
  return reply.code(code).headers({ 'content-type': 'application/octet-stream', 'content-length': end - start + 1, 'accept-ranges': 'bytes',
    'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(row.name)}`, 'x-content-type-options': 'nosniff', 'x-sha256': row.sha256, 'cache-control': 'no-store' })
    .send(await store.get(row.key, start, end));
}
const guard = (req, reply) => { const row = find(req.params.t);
  if (!row) { fail(reply, MSG.invalid, 404); return null; }
  if (isExpired(row)) { purge(row); fail(reply, MSG.expired, 410); return null; } return row; };

app.get('/d/:t/file', (req, reply) => { const row = guard(req, reply); if (!row) return;
  if (row.pw) return reply.redirect(`/d/${req.params.t}`); return send(req, reply, row); });
app.post('/d/:t/file', { config: { rateLimit: { max: 5, timeWindow: '10 minutes' } } }, async (req, reply) => {
  const row = guard(req, reply); if (!row) return;
  if (!row.pw || !(await argon2.verify(row.pw, String(req.body?.password || '')))) { audit('badpw', row.id, req.ip); return fail(reply, MSG.wrong, 401); }
  return send(req, reply, row); });

app.delete('/api/manage/:m', async (req, reply) => {
  const row = db.prepare('select * from files where manage_hash=?').get(sha(req.params.m));
  if (!row) return reply.code(404).send({ error: MSG.invalid });
  audit('delete', row.id, req.ip); await purge(row); return { deleted: true }; });
app.get('/api/manage/:m', (req, reply) => page('ShareMe', `<h1>Delete this file?</h1><button id=d>Delete now</button><p id=o></p>
<script>d.onclick=async()=>{const r=await fetch(location.pathname,{method:'DELETE'});o.textContent=r.ok?'File deleted.':'${esc(MSG.invalid)}'}</script>`, 200, reply));
app.post('/api/report/:t', { config: { rateLimit: { max: 5, timeWindow: '1 hour' } } }, (req, reply) => {
  const row = find(req.params.t); if (row) audit('report', row.id, req.ip); return { ok: true }; });

registerUploads(app, { db, hip, audit, blob, store, page, sha, DATA, MAX, QUOTA, MAXD, DEFD, BASE, DAY, E });

setInterval(async () => { // retention: expired files, stale temp uploads (24h), audit logs (30d)
  for (const r of db.prepare('select * from files where expires<=?').all(Date.now())) await purge(r);
  for (const u of db.prepare('select id from uploads where created<?').all(Date.now() - DAY)) { rmSync(`${DATA}/tmp/${u.id}`, { force: true }); db.prepare('delete from uploads where id=?').run(u.id); }
  for (const f of readdirSync(`${DATA}/tmp`)) { const p = `${DATA}/tmp/${f}`; if (Date.now() - statSync(p).mtimeMs > DAY) rmSync(p, { force: true }); }
  db.prepare('delete from audit where ts<?').run(Date.now() - 30 * DAY);
}, 36e5).unref();

app.listen({ port: Number(E.PORT || 3000), host: '0.0.0.0' });
