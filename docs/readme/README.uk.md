# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · **Українська** · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room платформа для оцінювання та налагодження безпеки вебсайтів, подібна до scan.now. Node.js 24+, без залежностей.

## Можливості

- Пасивні перевірки: заголовки безпеки, cookie, TLS, SPF/DKIM/DMARC, відкриті файли, бібліотеки JavaScript з відомими CVE, витоки секретів, аналіз CSP, захоплення субдоменів
- Активні неруйнівні тести (XSS, помилки SQL, відкрите перенаправлення, CORS…) лише на доменах, власність на які ви підтвердили
- Рендеринг JavaScript у Chrome, обхід кількох сторінок, інвентаризація API, WebSocket і сторонніх сервісів
- Звіти у форматах HTML, PDF і SARIF з історією та порівнянням сканувань
- Моніторинг зі сповіщеннями через webhook і e-mail, REST API, сервер MCP і командний рядок

## Швидкий старт

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Безпечний за задумом

Захист від SSRF, перевірка власності перед будь-яким активним тестом, без перебору паролів і експлуатації, секрети ніколи не зберігаються у звітах.

## Ліцензія

Apache-2.0. Вільне програмне забезпечення, без телеметрії та зовнішніх залежностей.

- [Повна технічна документація (англійською)](../../README.md)
- [Сторінка презентації](https://chiuta.github.io/SONDA/?lang=uk)

> Цей переклад створено автоматично, він очікує перевірки носіями мови. Виправлення вітаються у вигляді pull request.
