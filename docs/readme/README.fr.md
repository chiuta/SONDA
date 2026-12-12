# SONDA

[English](README.en.md) · [Română](README.ro.md) · **Français** · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Plateforme clean-room d'évaluation et de débogage de la sécurité des sites web, similaire à scan.now. Node.js 24+, aucune dépendance.

## Fonctionnalités

- Contrôles passifs : en-têtes de sécurité, cookies, TLS, SPF/DKIM/DMARC, fichiers exposés, bibliothèques JavaScript avec CVE connues, secrets divulgués, analyse CSP, prise de contrôle de sous-domaines
- Tests actifs non destructifs (XSS, erreurs SQL, redirection ouverte, CORS…) uniquement sur les domaines dont vous avez vérifié la propriété
- Rendu JavaScript avec Chrome, exploration multi-pages, inventaire des API, WebSockets et tiers
- Rapports HTML, PDF et SARIF, avec historique et comparaison entre analyses
- Surveillance avec alertes webhook et e-mail, API REST, serveur MCP et ligne de commande

## Démarrage rapide

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Sûr par conception

Protection SSRF, vérification de propriété avant tout test actif, ni force brute ni exploitation, les secrets ne sont jamais stockés dans les rapports.

## Licence

Apache-2.0. Logiciel libre, sans télémétrie, sans dépendances externes.

- [Documentation technique complète (anglais)](../../README.md)
- [Page de présentation](https://chiuta.github.io/SONDA/?lang=fr)

> Cette traduction est générée automatiquement et attend la relecture de locuteurs natifs. Les corrections sont bienvenues sous forme de pull requests.
