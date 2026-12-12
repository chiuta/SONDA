# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · **Romani** · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room platforma te dikhel thaj te rodel sigurimos le internetoske sajturenge, sar scan.now. Node.js 24+, bi pendimata.

## Kerimata

- Pasive dikhimata: sigurimosko headers, cookies, TLS, SPF/DKIM/DMARC, phutarde file, JavaScript bibliotheki le CVE-ença, nikle sekretura, CSP analiza, lipen le sub-domenengo
- Aktive, bi-phagimaske testura (XSS, SQL greșeli, phuterdi bichhalipen, CORS…) numai pe domenura kaj tu sikadyan so si len tuke
- JavaScript dikhimos Chrome-ça, but-sfoaie dikhimos, lila le API-nengo, WebSocket-urengo thaj le trujal manușengo
- Raporturi ando HTML, PDF thaj SARIF, le istoriya thaj le paćhutnipen maškar le skanirimata
- Dikhimos le alertença webhook thaj e-mail, REST API, MCP server thaj komandako rindo

## Zurales te lel

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Siguro katar o kerimos

SSRF arakhimos, dikhipen kaske si o domen angla sa o aktivo test, bi zor thaj bi lipen, o sekretura ni keci ni garuvèn ando raporturi.

## Licența

Apache-2.0. Slobodo softveri, bi telemetria thaj bi avrutne pendimata.

- [Sa o tehnicko lil (anglikanes)](../../README.md)
- [Sikavipnaski phaģin](https://chiuta.github.io/SONDA/?lang=rom)

> Kadya paruvipen si kerdo automatik thaj užaril te dikhen les manușa save vorbin e čhib. Pharuvimata si bahtale sar pull request.
