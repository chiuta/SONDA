# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · **Հայերեն** · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room հարթակ կայքերի անվտանգության գնահատման և վրիպազերծման համար, scan.now-ի նման։ Node.js 24+, առանց կախվածությունների։

## Հնարավորություններ

- Պասիվ ստուգումներ՝ անվտանգության վերնագրեր, cookie-ներ, TLS, SPF/DKIM/DMARC, բաց ֆայլեր, հայտնի CVE-ներով JavaScript գրադարաններ, արտահոսած գաղտնիքներ, CSP վերլուծություն, ենթադոմենների գրավում
- Ակտիվ, ոչ քայքայիչ թեստեր (XSS, SQL սխալներ, բաց վերաուղղորդում, CORS…) միայն այն դոմեյնների վրա, որոնց սեփականությունը հաստատել եք
- JavaScript-ի ռենդերինգ Chrome-ով, բազմաէջ ընդգրկում, API-ների, WebSocket-ների և երրորդ կողմերի գույքագրում
- HTML, PDF և SARIF հաշվետվություններ՝ պատմությամբ և սկանավորումների համեմատությամբ
- Մոնիտորինգ webhook և էլ. փոստի ծանուցումներով, REST API, MCP սերվեր և հրամանային տող

## Արագ մեկնարկ

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Անվտանգ ըստ նախագծի

SSRF պաշտպանություն, սեփականության ստուգում ցանկացած ակտիվ թեստից առաջ, առանց կոպիտ ուժի և շահագործման, գաղտնիքները երբեք չեն պահվում հաշվետվություններում։

## Արտոնագիր

Apache-2.0։ Ազատ ծրագրակազմ՝ առանց հեռաչափության և արտաքին կախվածությունների։

- [Լրիվ տեխնիկական փաստաթղթեր (անգլերեն)](../../README.md)
- [Ներկայացման էջ](https://chiuta.github.io/SONDA/?lang=hy)

> Այս թարգմանությունը մեքենայական է և սպասում է բնիկ խոսողների ստուգմանը։ Ուղղումները ողջունելի են pull request-ի տեսքով։
