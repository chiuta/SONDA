# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · **Qırımtatarca** · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Web saytlarnıñ emniyetini baalamaq ve ayıklamaq içün scan.now kibi clean-room platforma. Node.js 24+, bağlılıqsız.

## İmkânlar

- Pasiv teşkerüvler: emniyet başlıqları, cookie'ler, TLS, SPF/DKIM/DMARC, açıq qalğan dosyalar, belli CVE'li JavaScript kitaphaneleri, sızğan sırlar, CSP tahlili, alt domen ele keçirüv
- Sadece sahipligini tasdiqlağan domenlerde aktiv, zarar bermegen testler (XSS, SQL hataları, açıq yöneltme, CORS…)
- Chrome ile JavaScript körsetüv, çoq saifeli taramaq, API'ler, WebSocket'ler ve üçünci taraflar envanteri
- HTML, PDF ve SARIF raporlar, tarihçe ve taramalar arası qıyaslama ile
- Webhook ve e-posta haberleri ile közetüv, REST API, MCP sunucısı ve komanda satırı

## Tez başlañız

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Tasarımdan emniyetli

SSRF qorçalavı, er bir aktiv testten evel sahiplik tasdiqı, qaba küç ya da istismar yoq, sırlar raporlarda asla saqlanmay.

## Lisenziya

Apache-2.0. Serbest yazılım, telemetriyasız ve haricî bağlılıqsız.

- [Tam teknik vesiqa (inglizce)](../../README.md)
- [Tanıtım saifesi](https://chiuta.github.io/SONDA/?lang=crh)

> Bu tercime avtomatik yapılğan olıp, ana tilini bilgenler tarafından teşkerilmesini bekley. Tüzetmeler pull request olaraq memnuniyetle qabul etilir.
