# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · **Polski** · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Platforma clean-room do oceny i debugowania bezpieczeństwa stron internetowych, podobna do scan.now. Node.js 24+, zero zależności.

## Funkcje

- Kontrole pasywne: nagłówki bezpieczeństwa, pliki cookie, TLS, SPF/DKIM/DMARC, odsłonięte pliki, biblioteki JavaScript ze znanymi CVE, wyciekłe sekrety, analiza CSP, przejęcie subdomen
- Aktywne, nieniszczące testy (XSS, błędy SQL, otwarte przekierowanie, CORS…) tylko w domenach, których własność zweryfikowano
- Renderowanie JavaScript w Chrome, przeszukiwanie wielu stron, inwentarz API, WebSocketów i podmiotów trzecich
- Raporty w HTML, PDF i SARIF, z historią i porównaniem skanów
- Monitorowanie z alertami przez webhook i e-mail, REST API, serwer MCP i wiersz poleceń

## Szybki start

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Bezpieczny z założenia

Ochrona przed SSRF, weryfikacja własności przed każdym testem aktywnym, brak ataków siłowych i exploitów, sekrety nigdy nie są zapisywane w raportach.

## Licencja

Apache-2.0. Wolne oprogramowanie, bez telemetrii i zewnętrznych zależności.

- [Pełna dokumentacja techniczna (angielski)](../../README.md)
- [Strona prezentacji](https://chiuta.github.io/SONDA/?lang=pl)

> To tłumaczenie jest maszynowe i czeka na weryfikację przez native speakerów. Poprawki mile widziane jako pull requesty.
