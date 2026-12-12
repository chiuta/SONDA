# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · **Hrvatski** · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room platforma za procjenu i otklanjanje pogrešaka u sigurnosti web-stranica, slična scan.now. Node.js 24+, bez ovisnosti.

## Mogućnosti

- Pasivne provjere: sigurnosna zaglavlja, kolačići, TLS, SPF/DKIM/DMARC, izložene datoteke, JavaScript biblioteke sa poznatim CVE-ovima, procurjele tajne, analiza CSP-a, preuzimanje poddomena
- Aktivni, nedestruktivni testovi (XSS, SQL pogreške, otvoreno preusmjeravanje, CORS…) samo na domenama čije ste vlasništvo potvrdili
- JavaScript renderiranje u Chromeu, pretraživanje više stranica, popis API-ja, WebSocketa i trećih strana
- Izvješća u HTML, PDF i SARIF formatu, s poviješću i usporedbom skeniranja
- Nadzor s obavijestima putem webhooka i e-pošte, REST API, MCP poslužitelj i naredbeni redak

## Brzi početak

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Sigurno po dizajnu

SSRF zaštita, provjera vlasništva prije svakog aktivnog testa, bez grube sile i iskorištavanja, tajne se nikada ne spremaju u izvješća.

## Licenca

Apache-2.0. Slobodan softver, bez telemetrije i vanjskih ovisnosti.

- [Cjelovita tehnička dokumentacija (engleski)](../../README.md)
- [Stranica za predstavljanje](https://chiuta.github.io/SONDA/?lang=hr)

> Ovaj je prijevod strojni i čeka provjeru izvornih govornika. Ispravci su dobrodošli kao pull requestovi.
