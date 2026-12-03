import argon2 from 'argon2';
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream, existsSync, renameSync, rmSync, statSync } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import path from 'node:path';
import { newToken, esc, MSG } from './lib.js';

export function registerUploads(app, c) {
  const { db, hip, audit, blob, store, page, DATA, MAX, QUOTA, MAXD, DEFD, BASE, DAY, E } = c;
  const CHUNK = Number(E.CHUNK_BYTES || 64 * 1024 * 1024), TS = E.TURNSTILE_SECRET;
  db.exec('create table if not exists uploads(id text primary key, name text, size integer, days integer, max_dl integer, pw text, ip text, created integer)');
  const part = (id) => `${DATA}/tmp/${id}`;
  const have = (id) => (existsSync(part(id)) ? statSync(part(id)).size : 0);
  const find = (id) => (/^[A-Za-z0-9_-]{43}$/.test(id) ? db.prepare('select * from uploads where id=?').get(id) : null); // id is a path: strict format blocks traversal

  app.get('/config.json', () => ({ turnstileSiteKey: E.TURNSTILE_SITE_KEY || null, maxBytes: MAX, maxDays: MAXD }));

  app.post('/api/uploads', { config: { rateLimit: { max: 20, timeWindow: '1 hour' } } }, async (req, reply) => {
    const b = req.body || {}, size = Number(b.size);
    if (!Number.isInteger(size) || size < 1 || size > MAX) return reply.code(413).send({ error: `File must be between 1 byte and ${MAX} bytes.` });
    if (TS) {
      const v = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST',
        body: new URLSearchParams({ secret: TS, response: String(b.turnstile || ''), remoteip: req.ip }) }).then((r) => r.json()).catch(() => ({}));
      if (!v.success) return reply.code(403).send({ error: 'Bot check failed. Reload the page and try again.' });
    }
    const ip = hip(req.ip);
    const used = db.prepare('select (select coalesce(sum(size),0) from files where ip=? and created>?)+(select coalesce(sum(size),0) from uploads where ip=?) s').get(ip, Date.now() - DAY, ip).s;
    if (used + size > QUOTA) return reply.code(429).send({ error: MSG.limited });
    const id = newToken(), md = parseInt(b.maxDownloads);
    db.prepare('insert into uploads values(?,?,?,?,?,?,?,?)').run(id, path.basename(String(b.name || 'file')).slice(0, 200), size,
      Math.min(Math.max(parseInt(b.days) || DEFD, 1), MAXD), md > 0 ? md : null,
      b.password ? await argon2.hash(String(b.password), { type: argon2.argon2id }) : null, ip, Date.now());
    return { id, chunkBytes: CHUNK };
  });

  app.get('/api/uploads/:id', (req, reply) => { const u = find(req.params.id);
    return u ? { received: have(u.id), size: u.size, chunkBytes: CHUNK } : reply.code(404).send({ error: MSG.invalid }); });

  app.patch('/api/uploads/:id', { config: { rateLimit: { max: 600, timeWindow: '1 hour' } } }, async (req, reply) => {
    const u = find(req.params.id); if (!u) return reply.code(404).send({ error: MSG.invalid });
    const got = have(u.id), off = Number(req.headers['upload-offset']), len = Number(req.headers['content-length'] || 0);
    if (off !== got) return reply.code(409).send({ error: 'Offset mismatch.', received: got });
    if (!len || len > CHUNK || got + len > u.size) return reply.code(413).send({ error: 'Invalid chunk size.' });
    try { await pipeline(req.body, createWriteStream(part(u.id), { flags: 'a' })); }
    catch { return reply.code(400).send({ error: MSG.upfail, received: have(u.id) }); }
    return { received: have(u.id) };
  });

  app.post('/api/uploads/:id/complete', async (req, reply) => {
    const u = find(req.params.id); if (!u) return reply.code(404).send({ error: MSG.invalid });
    if (have(u.id) !== u.size) return reply.code(409).send({ error: MSG.upfail });
    const h = createHash('sha256'); for await (const ch of createReadStream(part(u.id))) h.update(ch); // integrity: hash the stored bytes
    const key = newToken().slice(0, 32), token = newToken(), manage = newToken(), sum = h.digest('hex');
    try { await store.put(key, part(u.id)); } catch (e) { req.log.error(e); return reply.code(502).send({ error: MSG.upfail }); } // staged file kept: client can retry complete
    const r = db.prepare('insert into files(token_hash,manage_hash,key,name,size,sha256,pw,expires,max_dl,ip,created) values(?,?,?,?,?,?,?,?,?,?,?)')
      .run(c.sha(token), c.sha(manage), key, u.name, u.size, sum, u.pw, Date.now() + u.days * DAY, u.max_dl, u.ip, Date.now());
    db.prepare('delete from uploads where id=?').run(u.id); audit('upload', r.lastInsertRowid, req.ip);
    return { link: `${BASE}/d/${token}`, manageLink: `${BASE}/api/manage/${manage}`, sha256: sum, notice: MSG.manage };
  });

  app.get('/privacy', (req, reply) => page('Privacy and takedown', `<h1>Privacy and takedown</h1>
<p>ShareMe has no accounts. Files are reachable only through their link and are deleted automatically when the link expires (1 to 30 days) or the download limit is reached.</p>
<p>We store the file, its name, size and SHA-256, and a salted hash of your IP address for abuse limits. Hashed IPs in the activity log are deleted after 30 days. File contents are never inspected or indexed.</p>
<p>To report illegal or abusive content, email <a href="mailto:${esc(E.ABUSE_EMAIL || 'abuse@example.com')}">${esc(E.ABUSE_EMAIL || 'abuse@example.com')}</a> with the full download link. We remove confirmed violations promptly.</p>`, 200, reply));

  app.get('/metrics', () => db.prepare('select event, count(*) n from audit group by event').all()
    .map((r) => `shareme_events_total{event="${r.event}"} ${r.n}`).join('\n') + '\n');
}
