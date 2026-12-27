/**
 * Organizational domain for DMARC alignment.
 *
 * A full implementation needs the Public Suffix List, which is a large file that changes
 * regularly. To keep this library dependency-free and offline-capable, this uses a fixed
 * list of common multi-label public suffixes plus the usual "last two labels" fallback.
 * Consequence: for an unusual public suffix that is not in the list (for example a new
 * country-code second level), two unrelated domains could be treated as the same
 * organizational domain. The README says so too.
 */
const MULTI_LABEL_SUFFIXES = new Set([
  'ac.uk', 'co.uk', 'gov.uk', 'ltd.uk', 'me.uk', 'net.uk', 'nhs.uk', 'org.uk', 'plc.uk', 'sch.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'id.au', 'asn.au',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'ad.jp', 'ed.jp', 'gr.jp', 'lg.jp',
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
  'com.mx', 'net.mx', 'org.mx', 'gob.mx', 'edu.mx',
  'co.in', 'net.in', 'org.in', 'firm.in', 'gen.in', 'ind.in', 'ac.in', 'edu.in', 'gov.in', 'res.in',
  'co.za', 'net.za', 'org.za', 'gov.za', 'ac.za', 'web.za',
  'com.sg', 'net.sg', 'org.sg', 'gov.sg', 'edu.sg', 'per.sg',
  'com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr', 'av.tr', 'bel.tr', 'biz.tr', 'info.tr',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn',
  'com.hk', 'net.hk', 'org.hk', 'gov.hk', 'edu.hk', 'idv.hk',
  'com.tw', 'net.tw', 'org.tw', 'gov.tw', 'edu.tw', 'idv.tw',
  'co.kr', 'ne.kr', 'or.kr', 're.kr', 'go.kr', 'ac.kr', 'pe.kr',
  'com.ar', 'net.ar', 'org.ar', 'gov.ar', 'edu.ar',
  'com.co', 'net.co', 'org.co', 'gov.co', 'edu.co',
  'com.pe', 'net.pe', 'org.pe', 'gob.pe', 'edu.pe',
  'com.ve', 'net.ve', 'org.ve', 'gob.ve', 'edu.ve',
  'co.il', 'net.il', 'org.il', 'gov.il', 'ac.il', 'muni.il',
  'com.ua', 'net.ua', 'org.ua', 'gov.ua', 'edu.ua', 'kiev.ua',
  'com.pl', 'net.pl', 'org.pl', 'gov.pl', 'edu.pl', 'info.pl', 'biz.pl',
  'co.id', 'net.id', 'or.id', 'web.id', 'go.id', 'ac.id', 'sch.id',
  'co.th', 'in.th', 'or.th', 'go.th', 'ac.th', 'net.th',
  'co.ke', 'or.ke', 'ne.ke', 'go.ke', 'ac.ke', 'sc.ke',
  'com.ng', 'net.ng', 'org.ng', 'gov.ng', 'edu.ng',
  'com.eg', 'net.eg', 'org.eg', 'gov.eg', 'edu.eg',
  'com.sa', 'net.sa', 'org.sa', 'gov.sa', 'edu.sa', 'med.sa', 'sch.sa',
  'com.pk', 'net.pk', 'org.pk', 'gov.pk', 'edu.pk', 'gob.pk', 'web.pk',
  'com.bd', 'net.bd', 'org.bd', 'gov.bd', 'edu.bd', 'ac.bd',
  'com.my', 'net.my', 'org.my', 'gov.my', 'edu.my',
  'com.ph', 'net.ph', 'org.ph', 'gov.ph', 'edu.ph',
  'com.vn', 'net.vn', 'org.vn', 'gov.vn', 'edu.vn',
  'co.ae', 'net.ae', 'org.ae', 'gov.ae', 'ac.ae', 'sch.ae',
  'com.qa', 'net.qa', 'org.qa', 'gov.qa', 'edu.qa',
  'com.kw', 'net.kw', 'org.kw', 'gov.kw', 'edu.kw',
  'com.om', 'net.om', 'org.om', 'gov.om', 'edu.om',
  'com.bh', 'net.bh', 'org.bh', 'gov.bh', 'edu.bh',
  'co.ma', 'net.ma', 'org.ma', 'gov.ma', 'ac.ma', 'press.ma',
  'com.tn', 'net.tn', 'org.tn', 'gov.tn', 'edu.tn',
  'com.dz', 'net.dz', 'org.dz', 'gov.dz', 'edu.dz',
  'co.ug', 'or.ug', 'ne.ug', 'go.ug', 'ac.ug', 'sc.ug',
  'co.tz', 'or.tz', 'ne.tz', 'go.tz', 'ac.tz', 'sc.tz',
  'com.gh', 'net.gh', 'org.gh', 'gov.gh', 'edu.gh',
  'com.et', 'net.et', 'org.et', 'gov.et', 'edu.et',
  'com.ly', 'net.ly', 'org.ly', 'gov.ly', 'edu.ly',
  'com.sd', 'net.sd', 'org.sd', 'gov.sd', 'edu.sd',
  'co.zw', 'org.zw', 'gov.zw', 'ac.zw',
  'co.zm', 'org.zm', 'gov.zm', 'ac.zm',
  'co.bw', 'org.bw', 'gov.bw', 'ac.bw',
  'co.mz', 'org.mz', 'gov.mz', 'ac.mz',
  'com.na', 'org.na', 'gov.na', 'ac.na',
  'com.mt', 'net.mt', 'org.mt', 'gov.mt', 'edu.mt',
  'com.cy', 'net.cy', 'org.cy', 'gov.cy', 'ac.cy',
  'com.gr', 'net.gr', 'org.gr', 'gov.gr', 'edu.gr',
  'com.pt', 'net.pt', 'org.pt', 'gov.pt', 'edu.pt',
  'com.es', 'net.es', 'org.es', 'gob.es', 'edu.es',
  'com.ru', 'net.ru', 'org.ru', 'msk.ru', 'spb.ru',
  'com.by', 'net.by', 'org.by', 'gov.by', 'edu.by',
  'com.kz', 'net.kz', 'org.kz', 'gov.kz', 'edu.kz',
  'com.uz', 'net.uz', 'org.uz', 'gov.uz', 'edu.uz',
  'co.at', 'or.at', 'ac.at', 'gv.at', 'priv.at',
  'com.de', 'com.fr', 'asso.fr', 'nom.fr', 'prd.fr', 'tm.fr',
  'co.it', 'com.it', 'net.it', 'org.it', 'gov.it', 'edu.it',
  'com.nl', 'net.nl', 'org.nl', 'gov.nl', 'edu.nl',
  'com.se', 'net.se', 'org.se', 'gov.se', 'edu.se',
  'com.dk', 'net.dk', 'org.dk', 'gov.dk', 'edu.dk',
  'com.no', 'net.no', 'org.no', 'gov.no', 'edu.no',
  'com.fi', 'net.fi', 'org.fi', 'gov.fi', 'edu.fi',
  'com.ch', 'net.ch', 'org.ch', 'gov.ch', 'edu.ch',
  'com.ie', 'net.ie', 'org.ie', 'gov.ie', 'edu.ie',
  'com.hr', 'net.hr', 'org.hr', 'gov.hr', 'edu.hr',
  'com.ro', 'net.ro', 'org.ro', 'gov.ro', 'edu.ro',
  'com.rs', 'net.rs', 'org.rs', 'gov.rs', 'edu.rs',
  'com.bg', 'net.bg', 'org.bg', 'gov.bg', 'edu.bg',
  'com.hu', 'net.hu', 'org.hu', 'gov.hu', 'edu.hu',
  'com.cz', 'net.cz', 'org.cz', 'gov.cz', 'edu.cz',
  'com.sk', 'net.sk', 'org.sk', 'gov.sk', 'edu.sk',
  'com.si', 'net.si', 'org.si', 'gov.si', 'edu.si',
  'com.lt', 'net.lt', 'org.lt', 'gov.lt', 'edu.lt',
  'com.lv', 'net.lv', 'org.lv', 'gov.lv', 'edu.lv',
  'com.ee', 'net.ee', 'org.ee', 'gov.ee', 'edu.ee',
  'github.io', 'gitlab.io', 'herokuapp.com', 'pages.dev', 'workers.dev',
  'netlify.app', 'vercel.app', 'azurewebsites.net', 'cloudfront.net',
  'appspot.com', 'blogspot.com', 's3.amazonaws.com',
]);

/** The registrable domain: example.co.uk for mail.example.co.uk, example.com for a.example.com. */
export function organizationalDomain(domain: string): string {
  const labels = domain.toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  if (MULTI_LABEL_SUFFIXES.has(lastTwo)) {
    return labels.slice(-3).join('.');
  }
  return lastTwo;
}

export function sameDomain(a: string, b: string): boolean {
  return a.toLowerCase().replace(/\.$/, '') === b.toLowerCase().replace(/\.$/, '');
}

/** DMARC alignment: strict needs the same domain, relaxed the same organizational domain. */
export function isAligned(authDomain: string, fromDomain: string, mode: 'relaxed' | 'strict'): boolean {
  if (!authDomain || !fromDomain) return false;
  if (sameDomain(authDomain, fromDomain)) return true;
  if (mode === 'strict') return false;
  return organizationalDomain(authDomain) === organizationalDomain(fromDomain);
}
