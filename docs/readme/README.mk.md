# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · **Македонски** · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room платформа за проценка и отстранување грешки во безбедноста на веб-сајтови, слична на scan.now. Node.js 24+, без зависности.

## Можности

- Пасивни проверки: безбедносни заглавија, колачиња, TLS, SPF/DKIM/DMARC, изложени датотеки, JavaScript библиотеки со познати CVE, протечени тајни, анализа на CSP, преземање на поддомени
- Активни, неразорни тестови (XSS, SQL грешки, отворено пренасочување, CORS…) само на домени чија сопственост сте ја потврдиле
- JavaScript рендерирање со Chrome, обиколување на повеќе страници, попис на API, WebSocket и трети страни
- Извештаи во HTML, PDF и SARIF, со историја и споредба на скенирања
- Надзор со известувања преку webhook и е-пошта, REST API, MCP сервер и командна линија

## Брз почеток

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Безбедно по дизајн

SSRF заштита, проверка на сопственост пред секој активен тест, без груба сила и експлоатација, тајните никогаш не се чуваат во извештаите.

## Лиценца

Apache-2.0. Слободен софтвер, без телеметрија и надворешни зависности.

- [Целосна техничка документација (англиски)](../../README.md)
- [Страница за претставување](https://chiuta.github.io/SONDA/?lang=mk)

> Овој превод е машински и чека проверка од мајчин говорители. Исправките се добредојдени како pull request.
