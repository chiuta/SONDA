# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · **Српски** · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room платформа за процену и отклањање грешака у безбедности веб-сајтова, слична са scan.now. Node.js 24+, без зависности.

## Могућности

- Пасивне провере: безбедносна заглавља, колачићи, TLS, SPF/DKIM/DMARC, изложене датотеке, JavaScript библиотеке са познатим CVE, процурели тајни подаци, анализа CSP, преузимање поддомена
- Активни, неразорни тестови (XSS, SQL грешке, отворено преусмеравање, CORS…) само на доменима чије сте власништво потврдили
- JavaScript рендеровање помоћу Chrome-а, обилазак више страница, попис API-ја, WebSocket-а и трећих страна
- Извештаји у HTML, PDF и SARIF формату, са историјом и поређењем скенирања
- Надзор са обавештењима преко webhook-а и е-поште, REST API, MCP сервер и командна линија

## Брзи почетак

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Безбедно по дизајну

SSRF заштита, провера власништва пре сваког активног теста, без грубе силе и експлоатације, тајни подаци се никада не чувају у извештајима.

## Лиценца

Apache-2.0. Слободан софтвер, без телеметрије и спољних зависности.

- [Потпуна техничка документација (енглески)](../../README.md)
- [Страница за представљање](https://chiuta.github.io/SONDA/?lang=sr)

> Овај превод је аутоматски и чека проверу изворних говорника. Исправке су добродошле као pull request.
