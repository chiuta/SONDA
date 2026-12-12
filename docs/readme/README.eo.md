# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · **Esperanto** · [Latina](README.la.md)

Clean-room platformo por taksi kaj sencimigi la sekurecon de retejoj, simila al scan.now. Node.js 24+, sen dependecoj.

## Funkcioj

- Pasivaj kontroloj: sekurecaj kapoj, kuketoj, TLS, SPF/DKIM/DMARC, elmontritaj dosieroj, JavaScript-bibliotekoj kun konataj CVE, likitaj sekretoj, CSP-analizo, transpreno de subdomajnoj
- Aktivaj, nedetruaj testoj (XSS, SQL-eraroj, malferma alidirektado, CORS…) nur en domajnoj, kies posedon vi kontrolis
- JavaScript-bildigo per Chrome, trarigardo de pluraj paĝoj, inventaro de API-oj, WebSocket-oj kaj triaj partioj
- Raportoj en HTML, PDF kaj SARIF, kun historio kaj komparo inter skanadoj
- Monitorado kun avertoj per webhook kaj retpoŝto, REST API, MCP-servilo kaj komandlinio

## Rapida komenco

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Sekura laŭ dezajno

SSRF-protekto, kontrolo de posedo antaŭ ĉiu aktiva testo, neniu krudforto aŭ ekspluato, sekretoj neniam estas konservataj en raportoj.

## Licenco

Apache-2.0. Libera programaro, sen telemetrio kaj sen eksteraj dependecoj.

- [Plena teknika dokumentaro (angle)](../../README.md)
- [Prezenta paĝo](https://chiuta.github.io/SONDA/?lang=eo)

> Ĉi tiu traduko estas maŝina kaj atendas kontrolon de denaskaj parolantoj. Korektoj bonvenas kiel pull request.
