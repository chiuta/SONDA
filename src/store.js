import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';

const DAY = 86_400_000;
export const RETENTION_DAYS = 30;

export function openStore(file = ':memory:') {
  const db = new DatabaseSync(file);
  db.exec(`
    CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, target TEXT, created INTEGER, expires INTEGER, status TEXT, progress TEXT, json TEXT);
    CREATE TABLE IF NOT EXISTS watches(id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT UNIQUE, every_h INTEGER, webhook TEXT, last_run INTEGER DEFAULT 0, last_report TEXT);
    CREATE TABLE IF NOT EXISTS keys(hash TEXT PRIMARY KEY, name TEXT UNIQUE, created INTEGER, revoked INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS verifications(host TEXT, who TEXT, token TEXT, verified INTEGER DEFAULT 0, method TEXT, verified_at INTEGER, PRIMARY KEY(host, who));
  `);
  try { db.exec('ALTER TABLE watches ADD COLUMN email TEXT'); } catch { /* există deja */ }
  try { db.exec('ALTER TABLE watches ADD COLUMN owner TEXT'); } catch { /* există deja */ }
  const q = {
    ins: db.prepare('INSERT INTO reports(id,target,created,expires,status,progress,json) VALUES(?,?,?,?,?,?,?)'),
    upd: db.prepare('UPDATE reports SET status=?, progress=?, json=? WHERE id=?'),
    get: db.prepare('SELECT * FROM reports WHERE id=? AND expires>?'),
    purge: db.prepare('DELETE FROM reports WHERE expires<=?'),
    wPut: db.prepare('INSERT INTO watches(url,every_h,webhook,email,owner) VALUES(?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET owner=excluded.owner, every_h=excluded.every_h, webhook=excluded.webhook, email=excluded.email'),
    wDue: db.prepare("SELECT * FROM watches WHERE last_run + every_h*3600000 <= ?"),
    wDone: db.prepare('UPDATE watches SET last_run=?, last_report=? WHERE id=?'),
    wList: db.prepare('SELECT id,url,every_h,webhook IS NOT NULL AS webhook,email IS NOT NULL AS email,last_run,last_report FROM watches WHERE owner=?'),
    wDel: db.prepare('DELETE FROM watches WHERE id=? AND owner=?'),
    kPut: db.prepare('INSERT INTO keys(hash,name,created) VALUES(?,?,?)'),
    kGet: db.prepare('SELECT name FROM keys WHERE hash=? AND revoked=0'),
    kRev: db.prepare('UPDATE keys SET revoked=1 WHERE name=?'),
    kList: db.prepare('SELECT name,created,revoked FROM keys'),
    hist: db.prepare("SELECT created, json FROM reports WHERE target=? AND status='done' AND expires>? ORDER BY created DESC LIMIT ?"),
    ownGet: db.prepare('SELECT * FROM verifications WHERE host=? AND who=?'),
    ownPut: db.prepare('INSERT INTO verifications(host,who,token) VALUES(?,?,?) ON CONFLICT(host,who) DO NOTHING'),
    ownOk: db.prepare('UPDATE verifications SET verified=1, method=?, verified_at=? WHERE host=? AND who=?'),
  };
  return {
    newReport(target) {
      const id = crypto.randomBytes(16).toString('base64url'); // 128 biți: link nepredictibil
      const now = Date.now();
      q.ins.run(id, target, now, now + RETENTION_DAYS * DAY, 'queued', '', '');
      return id;
    },
    update(id, status, progress = '', result = null) { q.upd.run(status, progress, result ? JSON.stringify(result) : '', id); },
    get(id) {
      const r = q.get.get(id, Date.now());
      return r ? { id: r.id, target: r.target, status: r.status, progress: r.progress, created: r.created, expires: r.expires, result: r.json ? JSON.parse(r.json) : null } : null;
    },
    addWatch(url, everyH, webhook, email, who) { q.wPut.run(url, everyH, webhook ?? null, email ?? null, who); },
    dueWatches(now = Date.now()) { return q.wDue.all(now); },
    watchDone(id, reportId) { q.wDone.run(Date.now(), reportId, id); },
    listWatches(who) { return q.wList.all(who); },
    delWatch(id, who) { return q.wDel.run(id, who).changes; },
    addKey(hash, name) { q.kPut.run(hash, name, Date.now()); },
    keyName(hash) { return q.kGet.get(hash)?.name ?? null; },
    revokeKey(name) { return q.kRev.run(name).changes; },
    listKeys() { return q.kList.all(); },
    history(target, limit = 60) {
      return q.hist.all(target, Date.now(), limit).reverse().map((r) => { const j = JSON.parse(r.json); return { at: new Date(r.created).toISOString(), grade: j.grade, score: j.score, counts: j.counts, pages: j.pagesScanned ?? 1, kind: j.kind }; });
    },
    recoverStale() { return db.prepare("UPDATE reports SET status='error', progress='Întrerupt de repornirea serverului' WHERE status IN ('queued','running')").run().changes; },
    purge() { return q.purge.run(Date.now()).changes; },
    owner(host, who) { return who ? q.ownGet.get(host, who) ?? null : null; },
    ensureOwner(host, who, token) { q.ownPut.run(host, who, token); return q.ownGet.get(host, who); },
    markVerified(host, who, method) { q.ownOk.run(method, Date.now(), host, who); },
    close() { db.close(); },
  };
}
