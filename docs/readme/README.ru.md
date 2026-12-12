# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · **Русский** · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room платформа для оценки и отладки безопасности веб-сайтов, аналог scan.now. Node.js 24+, без зависимостей.

## Возможности

- Пассивные проверки: заголовки безопасности, cookie, TLS, SPF/DKIM/DMARC, открытые файлы, библиотеки JavaScript с известными CVE, утечки секретов, анализ CSP, захват поддоменов
- Активные неразрушающие тесты (XSS, ошибки SQL, открытое перенаправление, CORS…) только на доменах, право владения которыми вы подтвердили
- Рендеринг JavaScript в Chrome, обход нескольких страниц, инвентаризация API, WebSocket и сторонних сервисов
- Отчёты в форматах HTML, PDF и SARIF с историей и сравнением сканирований
- Мониторинг с оповещениями через webhook и e-mail, REST API, сервер MCP и командная строка

## Быстрый старт

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Безопасность по замыслу

Защита от SSRF, проверка владения перед любым активным тестом, без перебора и эксплуатации, секреты никогда не сохраняются в отчётах.

## Лицензия

Apache-2.0. Свободное ПО, без телеметрии и внешних зависимостей.

- [Полная техническая документация (на английском)](../../README.md)
- [Страница презентации](https://chiuta.github.io/SONDA/?lang=ru)

> Этот перевод выполнен автоматически и ожидает проверки носителями языка. Исправления приветствуются в виде pull request.
