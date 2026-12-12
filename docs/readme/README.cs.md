# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · **Čeština** · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room platforma pro hodnocení a ladění bezpečnosti webů, podobná scan.now. Node.js 24+, žádné závislosti.

## Funkce

- Pasivní kontroly: bezpečnostní hlavičky, cookies, TLS, SPF/DKIM/DMARC, odkryté soubory, knihovny JavaScriptu se známými CVE, uniklá tajemství, analýza CSP, převzetí subdomén
- Aktivní nedestruktivní testy (XSS, chyby SQL, otevřené přesměrování, CORS…) pouze na doménách, jejichž vlastnictví jste ověřili
- Vykreslování JavaScriptu v Chrome, procházení více stránek, inventář API, WebSocketů a třetích stran
- Zprávy ve formátech HTML, PDF a SARIF, s historií a porovnáním skenů
- Monitorování s upozorněními přes webhook a e-mail, REST API, server MCP a příkazový řádek

## Rychlý start

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Bezpečné již z návrhu

Ochrana před SSRF, ověření vlastnictví před každým aktivním testem, žádná hrubá síla ani exploity, tajemství se ve zprávách nikdy neukládají.

## Licence

Apache-2.0. Svobodný software, bez telemetrie a externích závislostí.

- [Úplná technická dokumentace (angličtina)](../../README.md)
- [Prezentační stránka](https://chiuta.github.io/SONDA/?lang=cs)

> Tento překlad je strojový a čeká na kontrolu rodilými mluvčími. Opravy jsou vítány jako pull requesty.
