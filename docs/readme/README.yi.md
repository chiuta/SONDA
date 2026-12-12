<div dir="rtl">

# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · **ייִדיש** · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Clean-room פּלאַטפֿאָרמע פֿאַר אָפּשאַצונג און דיבאָגינג פֿון זיכערקייט פֿון וועבזייטלעך, ענלעך צו scan.now. Node.js 24+, אָן אָפּהענגיקייטן.

## פֿעיִקייטן

- פּאַסיווע קאָנטראָלן: זיכערקייט־העדערס, קוקיס, TLS, SPF/DKIM/DMARC, אויסגעשטעלטע טעקעס, JavaScript ביבליאָטעקן מיט באַקאַנטע CVEs, אַרויסגעפֿלאָסענע סודות, CSP אַנאַליז, איבערנעמען פֿון סאַבדאָמענען
- אַקטיווע, ניט־חורבֿדיקע טעסטן (XSS, SQL גרײַזן, אָפֿענע אַריבערפֿירונג, CORS…) נאָר אויף דאָמענען וועמענס אײגנטום איר האָט באַשטעטיקט
- JavaScript רענדערינג מיט Chrome, אַרומגיין אין עטלעכע בלעטער, רעשטער פֿון APIs, WebSockets און דריטע פּאַרטייען
- באַריכטן אין HTML, PDF און SARIF, מיט היסטאָריע און פֿאַרגלײַכונג צווישן סקאַנירונגען
- מאָניטאָרינג מיט webhook און אימעיל־אַלאַרמען, REST API, MCP סערווער און קאָמאַנדע־שורה

## שנעלער אָנהייב

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## זיכער לויט פּלאַן

SSRF שוץ, אײגנטום־אַנטפּלעקונג פֿאַר יעדן אַקטיוון טעסט, קײן ברוטאַלע קראַפֿט אָדער עקספּלויטירונג, סודות ווערן קײנמאָל נישט געשפּײַכערט אין באַריכטן.

## דערלויבעניש

Apache-2.0. פֿרײַע סאָפֿטוואַרע, אָן טעלעמעטריע און אָן דרויסנדיקע אָפּהענגיקייטן.

- [פֿולע טעכנישע דאָקומענטאַציע (ענגליש)](../../README.md)
- [פּרעזענטאַציע־בלאַט](https://chiuta.github.io/SONDA/?lang=yi)

> די איבערזעצונג איז מאַשינעלע און וואַרט אויף איבערבליק דורך געבוירענע רעדנער. פֿאַרבעסערונגען זענען באַגריסט ווי pull requests.

</div>
