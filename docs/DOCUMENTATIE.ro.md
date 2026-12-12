# SONDA

Platformă **clean-room** de evaluare și depanare a securității site-urilor (inspirată de funcțional de scan.now, fără cod sau texte preluate). Node.js ≥ 24, **zero dependențe**, licență Apache-2.0.

## Ce face
- **Scanare pasivă** (fără payload-uri): headere HTTP, cookie-uri, TLS (lanț, expirare, protocoale vechi, redirect HTTP→HTTPS), SPF/DKIM/DMARC/MTA-STS, ~28 căi sensibile (`.env`, `.git`, dump SQL…, cu validare prin semnătură și detecție soft-404), mixed content, SRI, biblioteci JS vulnerabile, chei API expuse (OpenAI, Anthropic, AWS, GitHub, Stripe…), tehnologii și WordPress.
- **Teste active** (ne-distructive: marker XSS, eroare SQL, open redirect, CORS reflectat, listare directoare, TRACE) **doar** pe domenii cu proprietate verificată (TXT DNS `_sonda-verify.<host>` sau `/.well-known/sonda-verify.txt`) și cu `confirm:true`.
- Scor 0–100 și notă A–F; fiecare constatare are risc + remediere. Rapoarte la link nepredictibil (128 biți), păstrate 30 de zile, SQLite (`node:sqlite`).
- Protecție SSRF în scanner (IP-uri private blocate, inclusiv la redirect), limite de timp/mărime.

## Nou în 0.10

- **Raport pe e-mail la modificări** (monitorizare): client SMTP propriu, fără dependențe (`src/mail.js`): STARTTLS sau TLS implicit, AUTH PLAIN/LOGIN, UTF-8, protecție anti-injecție de headere, dot-stuffing; autentificarea nu se trimite necriptat decât cu `SONDA_SMTP_ALLOW_PLAIN=1`.
  Variabile: `SONDA_SMTP_URL=smtp://user:parola@gazda:587` (sau `smtps://…:465`), `SONDA_MAIL_FROM`, `SONDA_BASE_URL` (pentru linkul raportului), opțional `SONDA_SMTP_INSECURE_TLS=1`.
  API: `POST /api/watches {url, everyHours, email, webhook}` (cere domeniu verificat și SMTP configurat). Prima rulare = referință; ulterior se trimite e-mail doar dacă apar probleme noi sau se rezolvă unele.
- **WebSocket la randare**: Chrome nu trece WebSocket-urile prin filtrul anti-SSRF; de aceea în pagină `WebSocket` (și `WebTransport`) sunt înlocuite cu un substitut care **nu se conectează** dar înregistrează încercarea → `render-ws` (inventar) și `render-ws-insecure` (ws:// pe pagină HTTPS, *medium*). Testat: capcană TCP locală cu 0 conexiuni.
- **Cookie-uri la randare**: `render-3p-cookies` (cookie-uri terțe, doar nume/domeniu — fără valori) și `render-cookie-insecure` (proprii fără Secure pe HTTPS).
- `tick(now)` în server (testabil), migrare automată a tabelei `watches` (coloana `email`).

## Nou în 0.9.6

- Modul **thirdparty** (pasiv): din HTML extrage gazdele externe de *script*, *stylesheet* și *iframe* (max. 12, fără subdomeniile proprii) și verifică (1) dacă domeniul se mai rezolvă — un script de pe un domeniu inexistent poate fi preluat de un atacator după expirare → *high* (`tp-dead-domain`); (2) certificatul HTTPS al gazdei terțe: expirat (`tp-cert-expired`) sau expiră în <7 zile (`tp-cert-soon`). Verificarea TLS trece prin același filtru anti-SSRF. Testat pe getbootstrap.com (fără fals pozitive).
- Traduceri de/fr/hu pentru id-urile noi.

## Nou în 0.9.5

- Modul **headers2**: lipsă Cross-Origin-Opener/Resource-Policy (info), HSTS fără cerințele *preload* (info), headere învechite (X-XSS-Protection: 1, Public-Key-Pins, Expect-CT), headere care dezvăluie tehnologia (X-AspNet-Version, X-Generator …) și **detectarea nonce-ului CSP static**: a doua cerere către aceeași pagină; dacă nonce-ul coincide → *high* (valoarea nu se stochează).
- Traduceri de/fr/hu pentru cele 6 id-uri noi (testul de acoperire a pornit exact de la lipsa lor).

## Nou în 0.9.4

- Pachetele **de, fr, hu** acoperă acum toate cele 52 de titluri/remedieri (38 adăugate; traduceri automate, de revizuit cu `scripts/review-translations.js`). Celelalte 15 limbi rămân la 14 id-uri proprii + engleză pentru restul.

## Nou în 0.9.3

- **Subdomain takeover pasiv** (`dns-dangling`): urmărește lanțul CNAME al gazdei și al `www`; dacă duce la un furnizor cu resurse revendicabile (GitHub Pages, S3, Heroku, Azure, Fastly, Shopify, Netlify, Surge, Read the Docs) și ținta nu se rezolvă sau pagina furnizorului arată „nerevendicat” → severitate *high*. Doar DNS + o cerere HTTP; nu se revendică nimic.
- **Fallback la engleză** pentru constatările fără traducere în limba cerută (înainte cădeau pe română). Notă: pachetele de limbă acoperă 49 din 121 de chei (rest = engleză); câmpurile *risc* rămân în română.
- **`scripts/review-translations.js`**: `status` (acoperire), `export <lang>` (CSV pentru vorbitori nativi: cheie, engleză, traducere curentă, corecție), `import <lang> <csv>` (aplică corecțiile).

## Nou în 0.9.2

- **`scripts/verify-vulns.js`**: verifică baza curată de avize JS față de OSV.dev (ID existent + versiune reparată, inclusiv prin avizul GHSA asociat). Prima rulare: 27 confirmate; a prins o eroare reală (CVE-2018-14041 afectează doar Bootstrap 4.x < 4.1.2, nu 3.x) — corectată. Rulați-o periodic (`node scripts/verify-vulns.js`, necesită rețea).
- **Pool de instanțe Chrome**: `SONDA_BROWSER_POOL=N` (1–8, implicit 1). Instanțe lansate leneș, randarea merge pe cea mai puțin încărcată; instanțele căzute sunt eliminate și relansate. Pe 2 nuclee nu crește debitul (randarea e limitată de CPU: 2,0 scanări/s și cu 1, și cu 2 instanțe); câștigul este izolarea la căderea unui Chrome și utilizarea mai bună pe mașini cu mai multe nuclee.

## Nou în 0.9.1

- Modul nou **igienă** (pasiv): redirect HTTP→HTTPS (`http-redirect` / `http-no-redirect`), comentarii HTML cu credențiale/IP intern/căi de sistem (`html-comment-leak`; valorile nu se stochează), source map-uri JavaScript publice (`sourcemap-exposed`, max. 5 scripturi din același origin).
- `sonda --version`, `GET /api/version`.

## Nou în 0.9

- **Browser Chrome partajat** pentru scanările cu randare (neizolate): un singur Chrome pornit leneș, refolosit între scanări; fiecare randare rulează într-un *context de browser separat* (cookie-uri/localStorage izolate, testat), apoi contextul este distrus. Dezactivare: `SONDA_SHARED_BROWSER=0`. Se relansează automat dacă Chrome cade.
- Chrome rulează în grup propriu de procese; la `process.exit`/închidere se oprește tot arborele și se șterge profilul temporar (nicio scurgere de procese sau directoare `/tmp/sonda-chrome-*`, verificat).
- `shutdown()` închide și browserul partajat.
- **Test de încărcare extins**: `node scripts/loadtest.js N C latenta [--isolate] [--render] [--pages=N]`.
  Rezultate (2 nuclee, 12 scanări, concurență 3): izolat ≈ 8,5 scanări/s (RSS 110 MB); randare, 3 pagini, v0.8: 0,7/s (p95 16,5 s); v0.9 browser partajat: 1,0/s (p95 12,6 s); cu `SONDA_RENDER_CONCURRENCY=3`: 2,0/s (p95 5,9 s, RSS 143 MB).

## Nou în 0.8 (robustețe și limite)
- **Limite:** `SONDA_CONCURRENCY` (3), `SONDA_MAX_QUEUE` (50; peste → 503 + `Retry-After`), `SONDA_PER_CLIENT` (3 scanări simultane per IP/cheie; peste → 429), `SONDA_RENDER_CONCURRENCY` (1 Chrome simultan), `SONDA_SCAN_TIMEOUT_MS` (180000; timeout dur și în modul neizolat prin AbortController).
- **Repornire:** scanările rămase `queued/running` după un crash sunt marcate ca întrerupte; **oprire grațioasă** la SIGTERM/SIGINT (așteaptă scanările în curs).
- **`/metrics`** în format Prometheus (doar admin sau loopback): scanări, coadă, rulări, RSS, uptime.
- **Test de sarcină:** `npm run loadtest` (sau `node scripts/loadtest.js N concurență latență-țintă`). Rezultate pe 2 nuclee, țintă locală, 3 pagini/scanare: 40 scanări @c3, țintă instantanee → 36 scanări/s, p95 1,1 s; 60 scanări @c3, țintă cu 40 ms/cerere → 5,7/s, p95 10,5 s; @c8 → 13/s, p95 4,6 s; vârf RSS 170–260 MB (procesul include și ținta de test). Fără erori, concurența nu depășește limita. Rezultatele depind de latența țintelor reale, nu sunt o garanție.

## Nou în 0.7
- **Randare pentru toate paginile din crawl** (un singur Chrome, max `renderMax`=25 pagini): rute și formulare create doar din JavaScript sunt descoperite și verificate; constatările de randare (domenii terțe, API, erori) sunt agregate pe tot site-ul. Testele active folosesc DOM-ul randat.
- **UI** nou: pagini, randare, limbă (19), cheie API, progres; pagină de **comparație** între două rapoarte (`/c/:a/:b`); linkuri PDF/SARIF/limbi în raport; traduceri EN pentru verificările noi.
- **Docker:** `--build-arg WITH_CHROME=1` instalează Chrome; imaginea pornește cu `SONDA_ISOLATE=1`. Neverificat local (fără Docker aici).

## Nou în 0.6
- **Randare JavaScript (SPA)** prin Chrome/Chromium headless controlat prin CDP, fără dependențe (`--render`, `render:true` în API, doar domenii verificate; Chrome se găsește prin `CHROME_PATH`). Detectează conținut generat din JS, scripturi încărcate dinamic (biblioteci vechi, chei expuse), endpoint-uri API, domenii terțe și erori de consolă. Toate cererile browserului sunt interceptate și validate cu politica anti-SSRF (adresele interne sunt blocate). Rămâne un risc rezidual de DNS rebinding în browser; folosiți randarea pe domenii proprii. Pe serverul din Docker, Chrome trebuie instalat separat.
- **Scanări izolate** (`SONDA_ISOLATE=1`): fiecare scanare rulează într-un proces Node separat cu modelul de permisiuni (doar citire din proiect, fără scriere/procese), memorie limitată și timeout dur (`SONDA_SCAN_TIMEOUT_MS`). La randare se adaugă doar permisiunile strict necesare pentru Chrome.
- **Limbi:** albaneză, macedoneană, armeană, idiș (RTL). Traducerile sunt automate și cer verificare nativă. Încă lipsesc tătara, romani și rusina.

## Nou în 0.5
- **Cookie-uri și cache:** prefixe `__Host-`/`__Secure-`, `Domain` larg, durată lungă, JWT fără HttpOnly, răspunsuri cu cookie memorabile de cache-uri partajate.
- **Mod intranet controlat:** `SONDA_ALLOW_NETS=10.0.0.0/8,.intranet.local` (sau `--allow-net` în CLI) permite doar rețelele/hosturile listate, nu orice adresă privată. `SONDA_ALLOW_PRIVATE=1` rămâne pentru laborator.
- **Client HTTP rescris** pe `node:http(s)`: adresa este validată la conectare (apărare împotriva DNS rebinding), decompresie gzip/br, certificatele invalide nu mai opresc scanarea (le raportează verificarea TLS).
- **Baza de vulnerabilități JS** (`src/data/js-vulns.js`, ~12 biblioteci, CVE-uri): versiunea e detectată din URL sau din bannerul fișierului. Este un subset curat, nu exhaustiv. Opțional `SONDA_OSV=1` interoghează api.osv.dev (trimite numele și versiunea bibliotecilor către un serviciu terț; dezactivat implicit).

## Nou în 0.4
- **Limbi:** încă 11 (UK, SR, TR, SK, BG, PL, CS, RU, EL, IT, HR) pentru ~14 constatări frecvente + cookie/fișiere/chei/biblioteci. Traducerile sunt automate: au nevoie de verificare de către vorbitori nativi. Lipsesc încă tătara, romani, idiș, rusina, armeana, albaneza, macedoneana.
- **CSP avansat** (object-src, base-uri, data:, scheme generice, Report-Only) și teste active noi: X-Forwarded-Host reflectat, metode riscante prin OPTIONS.
- **Istoric:** `GET /api/history?url=` și pagina `/h?url=` cu grafic SVG al scorului (doar domenii verificate; fără id-uri de raport).
- **Dockerfile** (Ubuntu 26.04 + Node 24) și **CI** GitHub Actions (`ubuntu-26.04`, Node 24) plus workflow de scanare săptămânală cu upload SARIF. Neverificate local: nu am Docker aici, iar numele runnerului `ubuntu-26.04` trebuie confirmat în contul tău GitHub.

## Nou în 0.3
- **Crawler** multi-pagină (`--pages N` / `pages` în API; max 200 pe domenii verificate, 10 altfel): același origin, respectă robots.txt, pauză între cereri; constatările sunt agregate cu lista URL-urilor afectate.
- **Limbi:** RO, EN, HU, DE, FR (`?lang=`, `--lang`); o limbă nouă = un fișier `src/lang/<cod>.json`. Constatările netraduse rămân în română.
- **Chei API:** `SONDA_ADMIN_TOKEN` creează chei (`POST /api/keys`, stocate doar ca hash SHA-256, afișate o dată); `SONDA_REQUIRE_KEY=1` le impune; limită de scanări pe cheie.

## Nou în 0.2
- Verificări noi: formulare (parolă pe HTTP, CSRF), CAA, security.txt expirat, robots.txt, lanț de redirecturi; GraphQL introspecție (activ).
- Rapoarte EN (`?lang=en`, `--lang en`), export **PDF** (`/r/:id.pdf`) și **SARIF** (`/r/:id.sarif`, pentru CI).
- **Monitorizare** (`POST /api/watches {url, everyHours, webhook}`, doar domenii verificate) cu diff față de scanarea anterioară și webhook; `GET /api/diff/:a/:b`.
- **Server MCP** (`node src/mcp.js`, stdio) cu unealta `scan_website` (pasivă).

## Utilizare
```
npm start                         # http://127.0.0.1:8787
node src/cli.js exemplu.ro --html raport.html --fail-on high
npm test
```
Variabile: `PORT`, `HOST`, `SONDA_DB`, `SONDA_RATE` (scanări/oră/IP), `SONDA_ALLOW_PRIVATE=1` (doar laborator/intranet).

API: `POST /api/scans {url, active?, confirm?}` · `GET /api/scans/:id` · `GET /r/:id` · `POST /api/verify {host}` · `POST /api/verify/check {host}`.

## Folosire responsabilă
Scanați doar site-uri proprii sau cu acord scris. Scanarea pasivă cere doar pagini publice; testele active sunt blocate fără verificarea proprietății.

## Următorii pași
limbi minorități rămase (UK, SR, TR, SK…), mai multe constatări traduse, CSP avansat, mai multe verificări active.
