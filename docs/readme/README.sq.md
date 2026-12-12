# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · **Shqip** · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Platformë clean-room për vlerësimin dhe korrigjimin e sigurisë së faqeve të internetit, e ngjashme me scan.now. Node.js 24+, pa varësi.

## Funksionet

- Kontrolle pasive: koka sigurie, cookie, TLS, SPF/DKIM/DMARC, skedarë të ekspozuar, biblioteka JavaScript me CVE të njohura, sekrete të rrjedhura, analizë CSP, marrje e nëndomeneve
- Teste aktive, jodestruktive (XSS, gabime SQL, ridrejtim i hapur, CORS…) vetëm në domene pronësinë e të cilave e keni verifikuar
- Renderim JavaScript me Chrome, kalim nëpër shumë faqe, inventar API-sh, WebSocket-esh dhe palësh të treta
- Raporte në HTML, PDF dhe SARIF, me histori dhe krahasim midis skanimeve
- Monitorim me njoftime përmes webhook dhe emaili, REST API, server MCP dhe linjë komandimi

## Fillim i shpejtë

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## I sigurt që nga projektimi

Mbrojtje SSRF, verifikim pronësie para çdo testi aktiv, pa forcë brutale apo shfrytëzim, sekretet nuk ruhen kurrë në raporte.

## Licenca

Apache-2.0. Softuer i lirë, pa telemetri dhe pa varësi të jashtme.

- [Dokumentacioni i plotë teknik (anglisht)](../../README.md)
- [Faqja e prezantimit](https://chiuta.github.io/SONDA/?lang=sq)

> Ky përkthim është automatik dhe pret rishikimin nga folës amtarë. Korrigjimet mirëpriten si pull request.
