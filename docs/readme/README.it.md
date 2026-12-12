# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · **Italiano** · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Piattaforma clean-room per valutare e correggere la sicurezza dei siti web, simile a scan.now. Node.js 24+, zero dipendenze.

## Funzionalità

- Controlli passivi: header di sicurezza, cookie, TLS, SPF/DKIM/DMARC, file esposti, librerie JavaScript con CVE note, segreti trapelati, analisi CSP, subdomain takeover
- Test attivi non distruttivi (XSS, errori SQL, open redirect, CORS…) solo su domini di cui hai verificato la proprietà
- Rendering JavaScript con Chrome, scansione di più pagine, inventario di API, WebSocket e terze parti
- Report in HTML, PDF e SARIF, con cronologia e confronto tra le scansioni
- Monitoraggio con avvisi via webhook ed e-mail, API REST, server MCP e riga di comando

## Avvio rapido

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Sicuro per progettazione

Protezione SSRF, verifica della proprietà prima di qualsiasi test attivo, nessuna forza bruta né exploit, i segreti non vengono mai salvati nei report.

## Licenza

Apache-2.0. Software libero, senza telemetria, senza dipendenze esterne.

- [Documentazione tecnica completa (inglese)](../../README.md)
- [Pagina di presentazione](https://chiuta.github.io/SONDA/?lang=it)

> Questa traduzione è generata automaticamente e attende la revisione di madrelingua. Le correzioni sono benvenute come pull request.
