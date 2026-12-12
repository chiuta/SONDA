# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · **Deutsch** · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-Room-Plattform zur Bewertung und Fehlersuche bei der Sicherheit von Websites, ähnlich wie scan.now. Node.js 24+, keine Abhängigkeiten.

## Funktionen

- Passive Prüfungen: Sicherheits-Header, Cookies, TLS, SPF/DKIM/DMARC, offengelegte Dateien, JavaScript-Bibliotheken mit bekannten CVEs, geleakte Geheimnisse, CSP-Analyse, Subdomain-Übernahme
- Aktive, zerstörungsfreie Tests (XSS, SQL-Fehler, Open Redirect, CORS …) nur auf Domains, deren Eigentum Sie nachgewiesen haben
- JavaScript-Rendering mit Chrome, Crawling mehrerer Seiten, Inventar von APIs, WebSockets und Drittanbietern
- Berichte als HTML, PDF und SARIF, mit Verlauf und Vergleich zwischen Scans
- Überwachung mit Webhook- und E-Mail-Benachrichtigungen, REST-API, MCP-Server und Kommandozeile

## Schnellstart

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Sicher von Grund auf

SSRF-Schutz, Eigentumsprüfung vor jedem aktiven Test, keine Brute-Force-Angriffe oder Exploits, Geheimnisse werden nie in Berichten gespeichert.

## Lizenz

Apache-2.0. Freie Software, keine Telemetrie, keine externen Abhängigkeiten.

- [Vollständige technische Dokumentation (Englisch)](../../README.md)
- [Präsentationsseite](https://chiuta.github.io/SONDA/?lang=de)

> Diese Übersetzung ist maschinell erstellt und wartet auf Prüfung durch Muttersprachler. Korrekturen sind als Pull Requests willkommen.
