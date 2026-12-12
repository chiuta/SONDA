# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · **Ελληνικά** · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Πλατφόρμα clean-room για την αξιολόγηση και τον εντοπισμό σφαλμάτων ασφάλειας ιστοτόπων, παρόμοια με το scan.now. Node.js 24+, μηδέν εξαρτήσεις.

## Λειτουργίες

- Παθητικοί έλεγχοι: κεφαλίδες ασφαλείας, cookies, TLS, SPF/DKIM/DMARC, εκτεθειμένα αρχεία, βιβλιοθήκες JavaScript με γνωστά CVE, διαρροές μυστικών, ανάλυση CSP, κατάληψη υποτομέων
- Ενεργητικές, μη καταστροφικές δοκιμές (XSS, σφάλματα SQL, ανοιχτή ανακατεύθυνση, CORS…) μόνο σε τομείς των οποίων την κυριότητα έχετε επαληθεύσει
- Απόδοση JavaScript με Chrome, ανίχνευση πολλών σελίδων, απογραφή API, WebSockets και τρίτων
- Αναφορές HTML, PDF και SARIF, με ιστορικό και σύγκριση μεταξύ σαρώσεων
- Παρακολούθηση με ειδοποιήσεις webhook και e-mail, REST API, διακομιστής MCP και γραμμή εντολών

## Γρήγορη εκκίνηση

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Ασφαλές εκ σχεδιασμού

Προστασία SSRF, επαλήθευση κυριότητας πριν από κάθε ενεργητική δοκιμή, χωρίς ωμή βία ή εκμετάλλευση, τα μυστικά δεν αποθηκεύονται ποτέ στις αναφορές.

## Άδεια

Apache-2.0. Ελεύθερο λογισμικό, χωρίς τηλεμετρία και εξωτερικές εξαρτήσεις.

- [Πλήρης τεχνική τεκμηρίωση (αγγλικά)](../../README.md)
- [Σελίδα παρουσίασης](https://chiuta.github.io/SONDA/?lang=el)

> Η μετάφραση αυτή είναι αυτόματη και αναμένει έλεγχο από φυσικούς ομιλητές. Οι διορθώσεις είναι ευπρόσδεκτες ως pull requests.
