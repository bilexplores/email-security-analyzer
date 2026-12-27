/** DMARC record parsing, per RFC 7489 section 6.3. */

export type DmarcPolicy = 'none' | 'quarantine' | 'reject';

export interface DmarcRecord {
  raw: string;
  policy: DmarcPolicy;
  subdomainPolicy?: DmarcPolicy;
  adkim: 'relaxed' | 'strict';
  aspf: 'relaxed' | 'strict';
  pct: number;
  rua: string[];
  ruf: string[];
  fo?: string;
}

export class DmarcSyntaxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DmarcSyntaxError';
  }
}

const POLICIES = new Set(['none', 'quarantine', 'reject']);

function parsePolicy(value: string, tag: string): DmarcPolicy {
  const policy = value.trim().toLowerCase();
  if (!POLICIES.has(policy)) throw new DmarcSyntaxError(`${tag}= must be none, quarantine or reject`);
  return policy as DmarcPolicy;
}

function parseAlignment(value: string, tag: string): 'relaxed' | 'strict' {
  const mode = value.trim().toLowerCase();
  if (mode === 's' || mode === 'strict') return 'strict';
  if (mode === 'r' || mode === 'relaxed') return 'relaxed';
  throw new DmarcSyntaxError(`${tag}= must be r or s`);
}

function parseUriList(value: string): string[] {
  return value
    .split(',')
    .map((uri) => uri.trim())
    .filter(Boolean);
}

export function parseDmarcRecord(text: string): DmarcRecord {
  const tags = new Map<string, string>();
  const parts = text.split(';');
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim().toLowerCase();
    if (!name) continue;
    tags.set(name, part.slice(eq + 1).trim());
  }
  if ((tags.get('v') ?? '').toUpperCase() !== 'DMARC1') {
    throw new DmarcSyntaxError('record does not start with v=DMARC1');
  }
  const policyTag = tags.get('p');
  if (!policyTag) throw new DmarcSyntaxError('record has no p= policy');

  const pctTag = tags.get('pct');
  let pct = 100;
  if (pctTag !== undefined) {
    if (!/^\d{1,3}$/.test(pctTag)) throw new DmarcSyntaxError('pct= must be a number between 0 and 100');
    pct = Number(pctTag);
    if (pct > 100) throw new DmarcSyntaxError('pct= must be a number between 0 and 100');
  }

  return {
    raw: text.trim(),
    policy: parsePolicy(policyTag, 'p'),
    subdomainPolicy: tags.has('sp') ? parsePolicy(tags.get('sp')!, 'sp') : undefined,
    adkim: tags.has('adkim') ? parseAlignment(tags.get('adkim')!, 'adkim') : 'relaxed',
    aspf: tags.has('aspf') ? parseAlignment(tags.get('aspf')!, 'aspf') : 'relaxed',
    pct,
    rua: parseUriList(tags.get('rua') ?? ''),
    ruf: parseUriList(tags.get('ruf') ?? ''),
    fo: tags.get('fo'),
  };
}

/** Pick the DMARC record from a set of TXT answers. More than one is a permanent error. */
export function selectDmarcRecord(txtRecords: string[][]): { record?: string; multiple: boolean } {
  const candidates = txtRecords
    .map((chunks) => chunks.join(''))
    .map((text) => text.trim())
    .filter((text) => /^v=DMARC1(\s*;|$)/i.test(text));
  if (candidates.length === 0) return { multiple: false };
  if (candidates.length > 1) return { multiple: true, record: candidates[0] };
  return { record: candidates[0], multiple: false };
}
