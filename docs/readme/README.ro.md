# SONDA

[English](README.en.md) · **Română** · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Platformă clean-room de evaluare și depanare a securității site-urilor, similară cu scan.now. Node.js 24+, zero dependențe.

## Funcționalități

- Verificări pasive: headere de securitate, cookie-uri, TLS, SPF/DKIM/DMARC, fișiere expuse, biblioteci JavaScript cu CVE-uri cunoscute, secrete scurse, analiză CSP, preluare de subdomenii
- Teste active, nedistructive (XSS, erori SQL, redirecționare deschisă, CORS…) doar pe domenii a căror proprietate ați verificat-o
- Randare JavaScript cu Chrome, crawl pe mai multe pagini, inventar de API-uri, WebSocket-uri și terți
- Rapoarte HTML, PDF și SARIF, cu istoric și comparație între scanări
- Monitorizare cu alerte prin webhook și e-mail, API REST, server MCP și linie de comandă

## Pornire rapidă

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Sigur prin construcție

Protecție SSRF, verificarea proprietății înaintea oricărui test activ, fără forță brută sau exploatare, secretele nu sunt niciodată stocate în rapoarte.

## Licență

Apache-2.0. Software liber, fără telemetrie, fără dependențe externe.

- [Documentația tehnică completă (engleză)](../../README.md)
- [Pagina de prezentare](https://chiuta.github.io/SONDA/?lang=ro)
