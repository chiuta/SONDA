# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · **Slovenčina** · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room platforma na hodnotenie a ladenie bezpečnosti webových stránok, podobná scan.now. Node.js 24+, žiadne závislosti.

## Funkcie

- Pasívne kontroly: bezpečnostné hlavičky, cookies, TLS, SPF/DKIM/DMARC, odhalené súbory, knižnice JavaScriptu so známymi CVE, uniknuté tajomstvá, analýza CSP, prevzatie subdomén
- Aktívne nedeštruktívne testy (XSS, chyby SQL, otvorené presmerovanie, CORS…) iba na doménach, ktorých vlastníctvo ste overili
- Vykresľovanie JavaScriptu v Chrome, prechod viacerých stránok, inventár API, WebSocketov a tretích strán
- Správy vo formátoch HTML, PDF a SARIF, s históriou a porovnaním skenovaní
- Monitorovanie s upozorneniami cez webhook a e-mail, REST API, server MCP a príkazový riadok

## Rýchly štart

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Bezpečné od základu

Ochrana pred SSRF, overenie vlastníctva pred každým aktívnym testom, žiadne hrubé sily ani exploity, tajomstvá sa v správach nikdy neukladajú.

## Licencia

Apache-2.0. Slobodný softvér, bez telemetrie a externých závislostí.

- [Úplná technická dokumentácia (angličtina)](../../README.md)
- [Prezentačná stránka](https://chiuta.github.io/SONDA/?lang=sk)

> Tento preklad je strojový a čaká na kontrolu rodenými hovorcami. Opravy sú vítané ako pull requesty.
