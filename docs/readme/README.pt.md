# SONDA

[English](README.en.md) · [Română](README.ro.md) · [Français](README.fr.md) · [Italiano](README.it.md) · [Español](README.es.md) · **Português** · [Deutsch](README.de.md) · [Magyar](README.hu.md) · [Українська](README.uk.md) · [Српски](README.sr.md) · [Türkçe](README.tr.md) · [Slovenčina](README.sk.md) · [Български](README.bg.md) · [Polski](README.pl.md) · [Čeština](README.cs.md) · [Русский](README.ru.md) · [Ελληνικά](README.el.md) · [Հայերեն](README.hy.md) · [Hrvatski](README.hr.md) · [Shqip](README.sq.md) · [Македонски](README.mk.md) · [ייִדיש](README.yi.md) · [Qırımtatarca](README.crh.md) · [Romani](README.rom.md) · [Русиньскый](README.rue.md) · [Esperanto](README.eo.md) · [Latina](README.la.md)

Plataforma clean-room para avaliar e depurar a segurança de sites, semelhante ao scan.now. Node.js 24+, zero dependências.

## Funcionalidades

- Verificações passivas: cabeçalhos de segurança, cookies, TLS, SPF/DKIM/DMARC, ficheiros expostos, bibliotecas JavaScript com CVE conhecidos, segredos vazados, análise de CSP, tomada de subdomínios
- Testes ativos não destrutivos (XSS, erros SQL, redirecionamento aberto, CORS…) apenas em domínios cuja propriedade verificou
- Renderização de JavaScript com Chrome, rastreio de várias páginas, inventário de APIs, WebSockets e terceiros
- Relatórios em HTML, PDF e SARIF, com histórico e comparação entre análises
- Monitorização com alertas por webhook e e-mail, API REST, servidor MCP e linha de comandos

## Início rápido

```bash
npm start                      # http://localhost:8080
node src/cli.js example.com    # CLI
node src/cli.js example.com --html report.html --pdf report.pdf --sarif report.sarif
```

## Seguro por conceção

Proteção SSRF, verificação de propriedade antes de qualquer teste ativo, sem força bruta nem exploração, os segredos nunca são guardados nos relatórios.

## Licença

Apache-2.0. Software livre, sem telemetria, sem dependências externas.

- [Documentação técnica completa (inglês)](../../README.md)
- [Página de apresentação](https://chiuta.github.io/SONDA/?lang=pt)

> Esta tradução é automática e aguarda revisão por falantes nativos. Correções são bem-vindas através de pull requests.
