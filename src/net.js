// Client HTTP „sigur" pentru scanner. Zero dependențe (node:http/https).
//  - Protecție SSRF: IP-urile private/rezervate sunt refuzate; validarea se face LA CONECTARE (lookup),
//    deci și împotriva DNS rebinding, nu doar înainte de cerere. Fiecare redirect e re-validat.
//  - `allowPrivate`: false (implicit) | true (lab, orice) | ['10.0.0.0/8', '192.168.1.5', 'intranet.local'] (listă permisă).
//  - Limită de redirecturi, de mărime și de timp. Certificatele invalide NU opresc scanarea (le raportează verificarea TLS).
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import zlib from 'node:zlib';

const MAX_BYTES = 2 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const TIMEOUT_MS = 10_000;
export const UA = 'SONDA-scanner/0.10 (+passive; clean-room)';

/** IPv6 text → 16 octeți (sau null). Acceptă „::” și coada IPv4 punctată. */
export function ip6Bytes(ip) {
  let s = String(ip).toLowerCase().replace(/%.*$/, '');
  if (!net.isIPv6(s)) return null;
  const v4 = s.match(/^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) s = `${v4[1]}${((+v4[2] << 8) | +v4[3]).toString(16)}:${((+v4[4] << 8) | +v4[5]).toString(16)}`;
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : []; const t = tail !== undefined ? (tail ? tail.split(':') : []) : null;
  const groups = t === null ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  if (groups.length !== 8) return null;
  const out = [];
  for (const g of groups) { const n = parseInt(g, 16); if (!(n >= 0 && n <= 0xffff)) return null; out.push(n >> 8, n & 255); }
  return out;
}

/** IPv4-ul înglobat într-o adresă IPv6 (mapată, compatibilă, NAT64, 6to4) sau null. */
export function embeddedIp4(ip) {
  const b = ip6Bytes(ip); if (!b) return null;
  const zero = (from, to) => b.slice(from, to).every((x) => x === 0);
  const tail = `${b[12]}.${b[13]}.${b[14]}.${b[15]}`;
  if (zero(0, 10) && b[10] === 0xff && b[11] === 0xff) return tail;                 // ::ffff:a.b.c.d (și forma hex ::ffff:7f00:1)
  if (zero(0, 8) && b[8] === 0xff && b[9] === 0xff && b[10] === 0 && b[11] === 0) return tail; // ::ffff:0:a.b.c.d (SIIT)
  if (zero(0, 12) && !zero(12, 16) && !(zero(12, 15) && b[15] === 1)) return tail;    // ::a.b.c.d (IPv4-compatibil, învechit)
  if (b[0] === 0 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b) return tail;     // 64:ff9b::/32 (NAT64, inclusiv 64:ff9b:1::/48)
  if (b[0] === 0x20 && b[1] === 0x02) return `${b[2]}.${b[3]}.${b[4]}.${b[5]}`;      // 2002::/16 (6to4)
  return null;
}

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    );
  }
  if (net.isIPv6(ip)) {
    const b = ip6Bytes(ip); if (!b) return true;
    if (b.slice(0, 15).every((x) => x === 0) && b[15] <= 1) return true;   // :: și ::1
    const v4 = embeddedIp4(ip);
    if (v4) return isPrivateIp(v4);
    if ((b[0] & 0xfe) === 0xfc) return true;                               // fc00::/7 (ULA)
    if (b[0] === 0xfe && (b[1] & 0x80) === 0x80) return true;              // fe80::/10 (link-local) și fec0::/10 (site-local)
    if (b[0] === 0xff) return true;                                        // ff00::/8 (multicast)
    if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true; // 2001:db8::/32 (documentație)
    if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0 && b[3] === 0) return true;       // 2001::/32 (Teredo)
    return false;
  }
  return true;
}

const ip4ToInt = (ip) => ip.split('.').reduce((n, o) => (n << 8) + Number(o), 0) >>> 0;

/** Un IP/host e permis de lista `rules`? Reguli: CIDR IPv4, IP exact, nume de host exact sau sufix (.intranet.local). */
export function matchesAllow(rules, { ip, host }) {
  const v4 = ip && net.isIPv6(ip) ? embeddedIp4(ip) : null;
  if (v4) ip = v4; // regulile IPv4 se aplică și adresei IPv4 înglobate (::ffff:10.0.0.5)
  for (const raw of rules) {
    const r = String(raw).trim().toLowerCase(); if (!r) continue;
    if (r.includes('/') && net.isIPv4(ip ?? '')) {
      const [base, bitsS] = r.split('/'); const bits = Number(bitsS);
      if (net.isIPv4(base) && bits >= 0 && bits <= 32) {
        const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
        if ((ip4ToInt(ip) & mask) === (ip4ToInt(base) & mask)) return true;
      }
    } else if (net.isIP(r)) { if (r === ip) return true; }
    else if (host && (host.toLowerCase() === r || (r.startsWith('.') && host.toLowerCase().endsWith(r)))) return true;
  }
  return false;
}

export class BlockedTargetError extends Error {}

/** Decide dacă o adresă rezolvată e acceptabilă. */
function ipAllowed(ip, host, allowPrivate) {
  if (!isPrivateIp(ip)) return true;
  if (allowPrivate === true) return true;
  if (Array.isArray(allowPrivate)) return matchesAllow(allowPrivate, { ip, host });
  return false;
}

/** Verificare rapidă (înainte de conectare), pentru mesaje de eroare clare. */
export async function assertPublicHost(hostname, { allowPrivate = false } = {}) {
  const h = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(h)) {
    if (!ipAllowed(h, h, allowPrivate)) throw new BlockedTargetError(`IP privat/rezervat: ${h}`);
    return [h];
  }
  if (allowPrivate !== true && !matchesAllow(Array.isArray(allowPrivate) ? allowPrivate : [], { host: h }) &&
      (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) ) {
    throw new BlockedTargetError(`Host intern refuzat: ${h}`);
  }
  const addrs = await dns.promises.lookup(h, { all: true });
  if (!addrs.length) throw new BlockedTargetError(`Fără adresă: ${h}`);
  for (const { address } of addrs) if (!ipAllowed(address, h, allowPrivate)) throw new BlockedTargetError(`${h} → ${address} (privat/rezervat)`);
  return addrs.map((a) => a.address);
}

/** lookup() care validează adresa EXACT în momentul conectării (anti-rebinding). */
export const guardedLookup = (allowPrivate) => (hostname, options, cb) => {
  dns.lookup(hostname, { ...options, all: true }, (err, addrs) => {
    if (err) return cb(err);
    const ok = addrs.filter((a) => ipAllowed(a.address, hostname, allowPrivate));
    if (!ok.length) return cb(new BlockedTargetError(`${hostname} → ${addrs[0]?.address} (privat/rezervat)`));
    if (options?.all) return cb(null, ok);
    cb(null, ok[0].address, ok[0].family);
  });
};

function once(url, { method, headers, body, allowPrivate, maxBytes, timeoutMs, signal }) {
  return new Promise((resolve, reject) => {
    const mod = url.protocol === 'https:' ? https : http;
    const req = mod.request(url, {
      method, headers: { 'user-agent': UA, accept: '*/*', 'accept-encoding': 'gzip, deflate, br', ...headers },
      lookup: guardedLookup(allowPrivate), rejectUnauthorized: false, timeout: timeoutMs, agent: false,
    }, (res) => {
      const chunks = []; let size = 0; let truncated = false;
      let stream = res;
      const enc = String(res.headers['content-encoding'] ?? '').toLowerCase();
      if (method !== 'HEAD') {
        if (enc === 'gzip') stream = res.pipe(zlib.createGunzip());
        else if (enc === 'deflate') stream = res.pipe(zlib.createInflate());
        else if (enc === 'br') stream = res.pipe(zlib.createBrotliDecompress());
      }
      stream.on('data', (c) => {
        if (truncated) return;
        size += c.length;
        if (size > maxBytes) { chunks.push(c.subarray(0, c.length - (size - maxBytes))); truncated = true; res.destroy(); stream.destroy?.(); finish(); return; }
        chunks.push(c);
      });
      const finish = () => resolve({ res, body: Buffer.concat(chunks).toString('utf8'), truncated });
      stream.on('end', finish); stream.on('close', finish); stream.on('error', () => finish());
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    signal?.addEventListener('abort', () => req.destroy(new Error('anulat')), { once: true });
    if (body) req.write(body);
    req.end();
  });
}

/**
 * Returnează { url, status, headers (lower-case; set-cookie = array), body (text), redirects[] }.
 */
export async function safeFetch(url, opts = {}) {
  const { method = 'GET', headers = {}, allowPrivate = false, maxBytes = MAX_BYTES, timeoutMs = TIMEOUT_MS,
          followRedirects = true, signal, body } = opts;
  let current = new URL(url);
  const redirects = [];
  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    if (!/^https?:$/.test(current.protocol)) throw new BlockedTargetError(`Protocol refuzat: ${current.protocol}`);
    await assertPublicHost(current.hostname, { allowPrivate });
    let r;
    try { r = await once(current, { method, headers, body, allowPrivate, maxBytes, timeoutMs, signal }); }
    catch (e) { if (e instanceof BlockedTargetError || e.cause instanceof BlockedTargetError) throw e instanceof BlockedTargetError ? e : e.cause; throw e; }
    const { res } = r;
    const hdrs = {};
    for (const [k, v] of Object.entries(res.headers)) hdrs[k] = Array.isArray(v) ? v.join(', ') : v;
    hdrs['set-cookie'] = res.headers['set-cookie'] ?? [];
    if (followRedirects && [301, 302, 303, 307, 308].includes(res.statusCode) && hdrs.location) {
      const to = new URL(hdrs.location, current);
      redirects.push({ from: current.href, status: res.statusCode, to: to.href });
      current = to; continue;
    }
    return { url: current.href, status: res.statusCode, headers: hdrs, body: r.body, redirects };
  }
  throw new Error('Prea multe redirecturi');
}
