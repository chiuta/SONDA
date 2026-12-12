# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · **Magyar** · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room platform weboldalak biztonságának értékelésére és hibakeresésére, a scan.now-hoz hasonlóan. Node.js 24+, nulla függőség.

## Funkciók

- Passzív ellenőrzések: biztonsági fejlécek, sütik, TLS, SPF/DKIM/DMARC, kitett fájlok, ismert CVE-kkel rendelkező JavaScript-könyvtárak, kiszivárgott titkok, CSP-elemzés, aldomain-átvétel
- Aktív, nem romboló tesztek (XSS, SQL-hibák, nyílt átirányítás, CORS…) kizárólag olyan domaineken, amelyek tulajdonjogát igazolta
- JavaScript-renderelés Chrome-mal, többoldalas bejárás, API-k, WebSocketek és külső szolgáltatók leltára
- HTML, PDF és SARIF jelentések, előzményekkel és vizsgálatok közötti összehasonlítással
- Felügyelet webhook- és e-mail-értesítésekkel, REST API, MCP-szerver és parancssor

## Gyors indulás

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Tervezésből adódóan biztonságos

SSRF-védelem, tulajdonjog-ellenőrzés minden aktív teszt előtt, nincs nyers erő és kihasználás, a titkok soha nem kerülnek a jelentésekbe.

## Licenc

Apache-2.0. Szabad szoftver, telemetria és külső függőségek nélkül.

- [Teljes műszaki dokumentáció (angol)](../../README.md)
- [Bemutatkozó oldal](https://chiuta.github.io/SONDA/?lang=hu)

> Ez a fordítás gépi, anyanyelvi beszélők ellenőrzésére vár. A javításokat pull requestként szívesen fogadjuk.
