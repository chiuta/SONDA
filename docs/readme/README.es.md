# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · **Español** · [Português](README.pt.md) · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Plataforma clean-room para evaluar y depurar la seguridad de sitios web, similar a scan.now. Node.js 24+, cero dependencias.

## Funcionalidades

- Comprobaciones pasivas: cabeceras de seguridad, cookies, TLS, SPF/DKIM/DMARC, archivos expuestos, bibliotecas JavaScript con CVE conocidos, secretos filtrados, análisis de CSP, toma de control de subdominios
- Pruebas activas no destructivas (XSS, errores SQL, redirección abierta, CORS…) solo en dominios cuya propiedad hayas verificado
- Renderizado de JavaScript con Chrome, rastreo de varias páginas, inventario de API, WebSockets y terceros
- Informes en HTML, PDF y SARIF, con historial y comparación entre análisis
- Supervisión con alertas por webhook y correo electrónico, API REST, servidor MCP y línea de comandos

## Inicio rápido

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Seguro por diseño

Protección SSRF, verificación de propiedad antes de cualquier prueba activa, sin fuerza bruta ni explotación, los secretos nunca se guardan en los informes.

## Licencia

Apache-2.0. Software libre, sin telemetría, sin dependencias externas.

- [Documentación técnica completa (inglés)](../../README.md)
- [Página de presentación](https://chiuta.github.io/SONDA/?lang=es)

> Esta traducción es automática y está pendiente de revisión por hablantes nativos. Se agradecen correcciones mediante pull requests.
