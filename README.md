# SONDA

[![CI](https://github.com/chiuta/SONDA/actions/workflows/ci.yml/badge.svg)](https://github.com/chiuta/SONDA/actions/workflows/ci.yml) ![License](https://img.shields.io/badge/license-Apache--2.0-blue) ![Node](https://img.shields.io/badge/node-%E2%89%A524-brightgreen)

**Clean-room platform for assessing and debugging website security, similar to scan.now. Node.js 24+, zero dependencies.**

🌐 **Presentation page:** https://chiuta.github.io/SONDA/ · 📖 **README in 27 languages:** [English](docs/readme/README.en.md) · [Română](docs/readme/README.ro.md) · [Français](docs/readme/README.fr.md) · [Italiano](docs/readme/README.it.md) · [Español](docs/readme/README.es.md) · [Português](docs/readme/README.pt.md) · [Deutsch](docs/readme/README.de.md) · [Magyar](docs/readme/README.hu.md) · [Українська](docs/readme/README.uk.md) · [Српски](docs/readme/README.sr.md) · [Türkçe](docs/readme/README.tr.md) · [Slovenčina](docs/readme/README.sk.md) · [Български](docs/readme/README.bg.md) · [Polski](docs/readme/README.pl.md) · [Čeština](docs/readme/README.cs.md) · [Русский](docs/readme/README.ru.md) · [Ελληνικά](docs/readme/README.el.md) · [Հայերեն](docs/readme/README.hy.md) · [Hrvatski](docs/readme/README.hr.md) · [Shqip](docs/readme/README.sq.md) · [Македонски](docs/readme/README.mk.md) · [ייִדיש](docs/readme/README.yi.md) · [Qırımtatarca](docs/readme/README.crh.md) · [Romani](docs/readme/README.rom.md) · [Русиньскый](docs/readme/README.rue.md) · [Esperanto](docs/readme/README.eo.md) · [Latina](docs/readme/README.la.md)

> The translated READMEs and the presentation page are machine-generated and await review by native speakers (see [Translations](#translations)).

## What it does

SONDA scans a website and produces a graded security report (score 0–100, grade A–F). It is built **clean-room** (no code from any existing scanner), in **Node.js ≥ 24** with **zero npm dependencies** (`node:http/https/tls/dns/sqlite/test`, global `WebSocket` for Chrome DevTools).

| Area | Checks |
|---|---|
| Headers & cookies | HSTS (+preload), CSP (gaps, report-only, **static nonce reuse**), X-Frame-Options, Referrer/Permissions-Policy, COOP/CORP, cookie flags/prefixes/JWT/cache, deprecated and technology-disclosing headers |
| TLS & DNS | certificate chain/expiry/host, protocol versions, HTTP→HTTPS redirect, CAA, **dangling CNAME (subdomain takeover)** |
| E-mail | SPF, DKIM, DMARC, MTA-STS |
| Content | exposed files (`.env`, `.git`, backups… with soft-404 baseline), mixed content, SRI, JavaScript libraries with known CVEs, leaked secrets/API keys, HTML-comment leaks, public source maps, forms/CSRF, third-party hosts (dead domains, expired certificates) |
| Rendering (Chrome) | JS-rendered DOM, API/third-party/cookie inventory, WebSocket inventory (**never connects**) |
| Active (owner-verified only) | reflected XSS marker, SQL error, open redirect, CORS reflection, TRACE, directory listing, GraphQL introspection, Host-header reflection, risky methods |

Outputs: HTML (self-contained, CSP-locked), PDF, **SARIF 2.1.0**, history chart, diff between scans. Multilingual reports.

## Quick start

```bash
node --version                         # >= 24
npm start                              # web UI + API on http://localhost:8080
node src/cli.js example.com            # CLI scan
node src/cli.js example.com --pages 20 --render --html report.html --pdf report.pdf --sarif report.sarif
node src/cli.js example.com --fail-on high   # exit 1 in CI if a high+ finding exists
npm test                               # 49+ tests, node:test
```

Docker (Ubuntu 26.04, Node 24; add `--build-arg WITH_CHROME=1` for rendering):

```bash
docker build -t sonda . && docker run -p 8080:8080 sonda
```

### GitHub Action

`.github/workflows/scan-site.yml` runs a weekly scan and uploads SARIF to GitHub code scanning.

## Server configuration

| Variable | Meaning |
|---|---|
| `PORT`, `HOST`, `SONDA_DB` | listen address, SQLite file |
| `SONDA_RATE`, `SONDA_PER_CLIENT`, `SONDA_CONCURRENCY`, `SONDA_MAX_QUEUE` | rate and concurrency limits |
| `SONDA_ADMIN_TOKEN`, `SONDA_REQUIRE_KEY=1` | API keys (stored hashed) |
| `SONDA_ISOLATE=1`, `SONDA_SCAN_TIMEOUT_MS` | run each scan in a permission-restricted child process |
| `SONDA_RENDER_CONCURRENCY`, `SONDA_BROWSER_POOL`, `SONDA_SHARED_BROWSER=0`, `CHROME_PATH`, `SONDA_CHROME_NO_SANDBOX=1` | Chrome rendering |
| `SONDA_ALLOW_PRIVATE=1`, `SONDA_ALLOW_NETS` | allow scanning private ranges (intranet use) |
| `SONDA_SMTP_URL`, `SONDA_MAIL_FROM`, `SONDA_BASE_URL` | e-mail alerts for monitoring |
| `SONDA_OSV=1` | also query api.osv.dev for JS-library advisories (off by default: privacy) |

### REST API

`POST /api/scans {url, pages, render, active, confirm}` · `GET /api/scans/:id` · `GET /r/:id[.pdf|.sarif][?lang=]` · `GET /c/:a/:b` (compare) · `POST /api/verify` + `/api/verify/check` (ownership) · `GET /api/history?url=` · `/api/watches` (monitoring with webhook/e-mail) · `/api/keys` (admin) · `/metrics` (Prometheus) · `/healthz` · `/api/version`. An MCP stdio server (`src/mcp.js`, tool `scan_website`) is included.

## Safe by design

- **Active tests only on domains you proved you own** (DNS TXT `_sonda-verify.<host>` or `/.well-known/sonda-verify.txt`) and with explicit `confirm: true`; they are non-destructive — no brute force, no exploitation.
- **SSRF protection**: private/loopback/metadata addresses are blocked at connect time (defeats DNS rebinding), re-checked on every redirect, and enforced for Chrome sub-requests; WebSockets in rendered pages are replaced by a non-connecting stub.
- Secrets found are **masked** and never stored in reports; reports live at unguessable 128-bit links with 30-day retention.

## Limitations (honest list)

- The JavaScript-library advisory database is a **curated subset**; `node scripts/verify-vulns.js` checks it against OSV.dev (27 of 28 entries confirmed on first run, one corrected).
- Translations other than `ro`/`en` are **machine-generated**; only 3 of the 17 non-core packs (de, fr, hu) are complete, the rest fall back to English for newer findings. Review workflow: `node scripts/review-translations.js export <lang>` → CSV → `import`.
- The Dockerfile and CI workflows were written for Ubuntu 26.04 / Node 24 but **have not been built/run end-to-end** by the author's tooling yet.
- Residual risk: DNS rebinding *inside* Chrome for rendered pages; use `SONDA_ISOLATE=1` and a network-restricted host in production.

## Translations

`site/strings.json` is the single source for the 27 README files in `docs/readme/` and the presentation page `docs/index.html`; regenerate with `node scripts/build-docs.js`. Languages: Romanian, English, French, Italian, Spanish, Portuguese, German, Hungarian, Ukrainian, Serbian, Turkish, Slovak, Bulgarian, Polish, Czech, Russian, Greek, Armenian, Croatian, Albanian, Macedonian, Yiddish, Crimean Tatar, Romani, Rusyn, Esperanto, Latin. Corrections by native speakers are very welcome as pull requests.

The detailed Romanian changelog/documentation is in [`docs/DOCUMENTATIE.ro.md`](docs/DOCUMENTATIE.ro.md).

## License

Apache-2.0 — see [LICENSE](LICENSE). Free software, no telemetry, no external dependencies.

## Calitate și securitate

- `npm test` (node --test): nu s-a încheiat în limita de timp pe o mașină supraîncărcată — nerulat.

- Raportarea vulnerabilităților: vezi [SECURITY.md](SECURITY.md) (alexio@trom.tf).
- Dependențele sunt urmărite de Dependabot (`.github/dependabot.yml`); actualizările de versiune majoră sunt excluse automat.
- Licență: Apache-2.0.
