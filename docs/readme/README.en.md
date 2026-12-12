# SONDA

**English** · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room platform for assessing and debugging website security, similar to scan.now. Node.js 24+, zero dependencies.

## Features

- Passive checks: security headers, cookies, TLS, SPF/DKIM/DMARC, exposed files, JavaScript libraries with known CVEs, leaked secrets, CSP analysis, subdomain takeover
- Active, non-destructive tests (XSS, SQL errors, open redirect, CORS…) only on domains whose ownership you have verified
- JavaScript rendering with Chrome, multi-page crawl, inventory of APIs, WebSockets and third parties
- Reports in HTML, PDF and SARIF, with history and comparison between scans
- Monitoring with webhook and e-mail alerts, REST API, MCP server and command line

## Quick start

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Safe by design

SSRF protection, ownership verification before any active test, no brute force or exploitation, secrets are never stored in reports.

## License

Apache-2.0. Free software, no telemetry, no external dependencies.

- [Full technical documentation (English)](../../README.md)
- [Presentation page](https://chiuta.github.io/SONDA/?lang=en)
