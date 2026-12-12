// Subset CURAT de avize pentru biblioteci JS frecvente (offline, fără telemetrie).
// NU este exhaustiv și nu înlocuiește NVD/OSV: pentru acoperire largă activați SONDA_OSV=1 (interogare opțională api.osv.dev).
// Format advisory: { below: 'versiune-reparată', from?: 'versiune-minimă-afectată', ids: [...], sev, summary }
export const LIBS = [
  { name: 'jQuery', npm: 'jquery',
    url: [/jquery[-.@/]v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i, /jquery\/(\d+\.\d+(?:\.\d+)?)\//i],
    banner: /jQuery(?: JavaScript Library)? v(\d+\.\d+(?:\.\d+)?)/,
    adv: [
      { below: '1.9.0', ids: ['CVE-2012-6708'], sev: 'medium', summary: 'XSS prin selector (jQuery(strInput))' },
      { below: '3.0.0', ids: ['CVE-2015-9251'], sev: 'medium', summary: 'XSS la cereri cross-domain Ajax fără dataType' },
      { below: '3.4.0', ids: ['CVE-2019-11358'], sev: 'medium', summary: 'Prototype pollution în $.extend(true, ...)' },
      { below: '3.5.0', ids: ['CVE-2020-11022', 'CVE-2020-11023'], sev: 'medium', summary: 'XSS în htmlPrefilter / manipulare HTML cu <option>' }] },
  { name: 'jQuery UI', npm: 'jquery-ui',
    url: [/jquery-ui[-.@/]v?(\d+\.\d+(?:\.\d+)?)/i], banner: /jQuery UI - v(\d+\.\d+(?:\.\d+)?)/,
    adv: [
      { below: '1.13.0', ids: ['CVE-2021-41182', 'CVE-2021-41183', 'CVE-2021-41184'], sev: 'medium', summary: 'XSS în datepicker / position / altField' },
      { below: '1.13.2', ids: ['CVE-2022-31160'], sev: 'medium', summary: 'XSS în checkboxradio' }] },
  { name: 'Bootstrap', npm: 'bootstrap',
    url: [/bootstrap[-.@/]v?(\d+\.\d+(?:\.\d+)?)/i], banner: /Bootstrap v(\d+\.\d+(?:\.\d+)?)/,
    adv: [
      { below: '3.4.0', ids: ['CVE-2018-14040', 'CVE-2018-14042'], sev: 'medium', summary: 'XSS în collapse/tooltip (data-*)' },
      { below: '4.1.2', from: '4.0.0', ids: ['CVE-2018-14040', 'CVE-2018-14041', 'CVE-2018-14042'], sev: 'medium', summary: 'XSS în collapse/scrollspy/tooltip (data-*)' },
      { below: '3.4.1', from: '3.0.0', ids: ['CVE-2019-8331'], sev: 'medium', summary: 'XSS în tooltip/popover (data-template)' },
      { below: '4.3.1', from: '4.0.0', ids: ['CVE-2019-8331'], sev: 'medium', summary: 'XSS în tooltip/popover (data-template)' }] },
  { name: 'lodash', npm: 'lodash',
    url: [/lodash[-.@/]v?(\d+\.\d+\.\d+)/i], banner: /lodash(?:\.js)? (?:v)?(\d+\.\d+\.\d+)/i,
    adv: [
      { below: '4.17.12', ids: ['CVE-2019-10744'], sev: 'critical', summary: 'Prototype pollution în defaultsDeep' },
      { below: '4.17.19', ids: ['CVE-2020-8203'], sev: 'high', summary: 'Prototype pollution în zipObjectDeep' },
      { below: '4.17.21', ids: ['CVE-2021-23337'], sev: 'high', summary: 'Injecție de comenzi prin _.template' }] },
  { name: 'Moment.js', npm: 'moment',
    url: [/moment(?:\.min)?[-.@/]v?(\d+\.\d+\.\d+)/i, /moment\.js\/(\d+\.\d+\.\d+)/i], banner: /moment\.js[\s\S]{0,40}?version\s*:\s*(\d+\.\d+\.\d+)/i,
    adv: [
      { below: '2.29.2', ids: ['CVE-2022-24785'], sev: 'high', summary: 'Path traversal în locale' },
      { below: '2.29.4', ids: ['CVE-2022-31129'], sev: 'high', summary: 'ReDoS la parsarea șirurilor lungi' }] },
  { name: 'Handlebars', npm: 'handlebars',
    url: [/handlebars[-.@/]v?(\d+\.\d+\.\d+)/i], banner: /Handlebars v(\d+\.\d+\.\d+)/,
    adv: [
      { below: '4.3.0', ids: ['CVE-2019-19919'], sev: 'critical', summary: 'Prototype pollution → execuție de cod' },
      { below: '4.7.7', ids: ['CVE-2021-23369', 'CVE-2021-23383'], sev: 'critical', summary: 'Execuție de cod prin template compilat' }] },
  { name: 'Underscore.js', npm: 'underscore',
    url: [/underscore[-.@/]v?(\d+\.\d+\.\d+)/i], banner: /Underscore\.js (\d+\.\d+\.\d+)/,
    adv: [{ below: '1.12.1', from: '1.3.2', ids: ['CVE-2021-23358'], sev: 'high', summary: 'Injecție de cod prin _.template' }] },
  { name: 'AngularJS', npm: 'angular',
    url: [/angular(?:js)?[-.@/](?:min\.js\/)?v?(1\.\d+\.\d+)/i, /angularjs\/(1\.\d+\.\d+)\//i], banner: /AngularJS v(1\.\d+\.\d+)/,
    adv: [
      { below: '1.8.0', ids: ['CVE-2020-7676'], sev: 'medium', summary: 'XSS prin elemente <option>/<select> în $sanitize' },
      { below: '2.0.0', ids: ['EOL-2021-12'], sev: 'medium', summary: 'AngularJS 1.x este la sfârșit de viață (decembrie 2021): fără patch-uri de securitate' }] },
  { name: 'Vue.js 2', npm: 'vue',
    url: [/vue(?:\.min)?[-.@/]v?(2\.\d+\.\d+)/i, /vue@(2\.\d+\.\d+)/i], banner: /Vue\.js v(2\.\d+\.\d+)/,
    adv: [{ below: '3.0.0', ids: ['EOL-2023-12'], sev: 'low', summary: 'Vue 2 este la sfârșit de viață (31 decembrie 2023)' }] },
  { name: 'DOMPurify', npm: 'dompurify',
    url: [/purify(?:\.min)?[-.@/]v?(\d+\.\d+\.\d+)/i, /dompurify[-.@/]v?(\d+\.\d+\.\d+)/i], banner: /DOMPurify (\d+\.\d+\.\d+)/,
    adv: [
      { below: '2.0.17', ids: ['CVE-2020-26870'], sev: 'medium', summary: 'Mutation XSS (ocolire de sanitizare)' },
      { below: '3.1.3', from: '3.0.0', ids: ['CVE-2024-45801'], sev: 'high', summary: 'Prototype pollution → ocolire sanitizare' }] },
  { name: 'axios', npm: 'axios',
    url: [/axios[-.@/]v?(\d+\.\d+\.\d+)/i], banner: /axios v(\d+\.\d+\.\d+)/i,
    adv: [
      { below: '0.21.1', ids: ['CVE-2020-28168'], sev: 'medium', summary: 'SSRF prin redirect' },
      { below: '1.6.0', ids: ['CVE-2023-45857'], sev: 'medium', summary: 'Scurgere de token XSRF către alte origini' }] },
];
