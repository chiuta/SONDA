# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · **Български** · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room платформа за оценка и отстраняване на проблеми в сигурността на уебсайтове, подобна на scan.now. Node.js 24+, без зависимости.

## Функции

- Пасивни проверки: заглавки за сигурност, бисквитки, TLS, SPF/DKIM/DMARC, изложени файлове, JavaScript библиотеки с известни CVE, изтекли тайни, анализ на CSP, превземане на поддомейни
- Активни, неразрушителни тестове (XSS, SQL грешки, отворено пренасочване, CORS…) само върху домейни, чиято собственост сте потвърдили
- JavaScript рендиране с Chrome, обхождане на много страници, опис на API, WebSocket и трети страни
- Отчети в HTML, PDF и SARIF, с история и сравнение между сканирания
- Наблюдение с известия чрез webhook и имейл, REST API, MCP сървър и команден ред

## Бърз старт

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Сигурен по замисъл

Защита от SSRF, проверка на собствеността преди всеки активен тест, без груба сила и експлоатация, тайните никога не се съхраняват в отчетите.

## Лиценз

Apache-2.0. Свободен софтуер, без телеметрия и външни зависимости.

- [Пълна техническа документация (английски)](../../README.md)
- [Страница за представяне](https://chiuta.github.io/SONDA/?lang=bg)

> Този превод е машинен и чака проверка от носители на езика. Корекциите са добре дошли като pull request.
