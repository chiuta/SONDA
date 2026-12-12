# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · **Русиньскый** · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room платформа про оцінку і виправлїня безпеки веб-сайтів, подібна ґу scan.now. Node.js 24+, без залежностей.

## Можности

- Пасивны провіркы: безпечны головкы, cookie, TLS, SPF/DKIM/DMARC, отверты файлы, бібліотекы JavaScript зо знамыма CVE, утечены тайны, аналіза CSP, переняток субдоменів
- Активны, нерозборны тесты (XSS, хыбы SQL, отверте переправліня, CORS…) лем на доменах, властніцтво на котры сьте потвердили
- Рендерінґ JavaScript у Chrome, обход більше сторінок, інвентаризація API, WebSocket і треть сторін
- Справы у форматах HTML, PDF і SARIF з історіёв і порівнаньём скеноваль
- Моніторінґ зо сповіщеньями через webhook і e-mail, REST API, сервер MCP і командный рядок

## Скорый початок

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Безпечный од основы

Охорона од SSRF, провірка властніцтва перед кажданым активным тестом, без грубой сілы і експлуатації, тайны ся ніколи не зберають у справах.

## Ліценція

Apache-2.0. Вольне програмове забезпечіня, без телеметрії і внішніх залежностей.

- [Повна технічна документація (по анґліцькы)](../../README.md)
- [Сторінка презентації](https://chiuta.github.io/SONDA/?lang=rue)

> Тот переклад зроблений автоматічно і чекать на провірку носітелями языка. Поправкы вітаны як pull request.
