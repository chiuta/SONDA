# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · **Türkçe** · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Web sitesi güvenliğini değerlendirmek ve hata ayıklamak için scan.now benzeri clean-room platform. Node.js 24+, sıfır bağımlılık.

## Özellikler

- Pasif kontroller: güvenlik başlıkları, çerezler, TLS, SPF/DKIM/DMARC, açıkta kalan dosyalar, bilinen CVE'li JavaScript kütüphaneleri, sızan sırlar, CSP analizi, alt alan adı ele geçirme
- Yalnızca sahipliğini doğruladığınız alan adlarında etkin, yıkıcı olmayan testler (XSS, SQL hataları, açık yönlendirme, CORS…)
- Chrome ile JavaScript oluşturma, çok sayfalı tarama, API, WebSocket ve üçüncü taraf envanteri
- HTML, PDF ve SARIF raporları; taramalar arası geçmiş ve karşılaştırma
- Webhook ve e-posta uyarılarıyla izleme, REST API, MCP sunucusu ve komut satırı

## Hızlı başlangıç

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Tasarımdan güvenli

SSRF koruması, her etkin testten önce sahiplik doğrulaması, kaba kuvvet veya istismar yok, sırlar raporlarda asla saklanmaz.

## Lisans

Apache-2.0. Özgür yazılım, telemetri ve harici bağımlılık yok.

- [Tam teknik belgeler (İngilizce)](../../README.md)
- [Tanıtım sayfası](https://chiuta.github.io/SONDA/?lang=tr)

> Bu çeviri otomatik üretilmiştir ve ana dili konuşanların incelemesini beklemektedir. Düzeltmeler pull request olarak memnuniyetle karşılanır.
