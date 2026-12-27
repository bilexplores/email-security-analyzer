import { promises as dns } from 'node:dns';

export interface MxRecord {
  priority: number;
  exchange: string;
}

/** The DNS queries the analyser needs. Implementations can be backed by a real resolver or fixtures. */
export interface Resolver {
  txt(name: string): Promise<string[][]>;
  a(name: string): Promise<string[]>;
  aaaa(name: string): Promise<string[]>;
  mx(name: string): Promise<MxRecord[]>;
  ptr(ip: string): Promise<string[]>;
}

/** A DNS failure that should be reported as a temporary error, not as "no record". */
export class DnsTemporaryError extends Error {
  constructor(
    message: string,
    readonly code: string,
  ) {
    super(message);
    this.name = 'DnsTemporaryError';
  }
}

const EMPTY_CODES = new Set(['ENOTFOUND', 'ENODATA', 'NXDOMAIN', 'ENOTIMP']);

function normalizeName(name: string): string {
  return name.trim().toLowerCase().replace(/\.$/, '');
}

async function attempt<T>(query: () => Promise<T>, empty: T): Promise<T> {
  try {
    return await query();
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? 'UNKNOWN';
    if (EMPTY_CODES.has(code)) return empty;
    throw new DnsTemporaryError(`DNS query failed (${code})`, code);
  }
}

/** Resolver backed by Node's DNS client: real queries, real answers. */
export class NodeResolver implements Resolver {
  async txt(name: string): Promise<string[][]> {
    return attempt(() => dns.resolveTxt(normalizeName(name)), []);
  }

  async a(name: string): Promise<string[]> {
    return attempt(() => dns.resolve4(normalizeName(name)), []);
  }

  async aaaa(name: string): Promise<string[]> {
    return attempt(() => dns.resolve6(normalizeName(name)), []);
  }

  async mx(name: string): Promise<MxRecord[]> {
    const records = await attempt(() => dns.resolveMx(normalizeName(name)), []);
    return records.map((r) => ({ priority: r.priority, exchange: normalizeName(r.exchange) }));
  }

  async ptr(ip: string): Promise<string[]> {
    const names = await attempt(() => dns.reverse(ip), []);
    return names.map(normalizeName);
  }
}

export interface FixtureData {
  txt?: Record<string, string[] | string[][]>;
  a?: Record<string, string[]>;
  aaaa?: Record<string, string[]>;
  mx?: Record<string, MxRecord[]>;
  ptr?: Record<string, string[]>;
}

/**
 * Resolver backed by a JSON fixture, so tests and demos run without network access.
 * Unknown names answer "no record", like a real resolver would for a missing name.
 */
export class FixtureResolver implements Resolver {
  private readonly txtMap = new Map<string, string[][]>();
  private readonly aMap = new Map<string, string[]>();
  private readonly aaaaMap = new Map<string, string[]>();
  private readonly mxMap = new Map<string, MxRecord[]>();
  private readonly ptrMap = new Map<string, string[]>();

  constructor(data: FixtureData) {
    for (const [name, records] of Object.entries(data.txt ?? {})) {
      this.txtMap.set(
        normalizeName(name),
        records.map((record) => (typeof record === 'string' ? [record] : record)),
      );
    }
    for (const [name, records] of Object.entries(data.a ?? {})) this.aMap.set(normalizeName(name), records);
    for (const [name, records] of Object.entries(data.aaaa ?? {})) this.aaaaMap.set(normalizeName(name), records);
    for (const [name, records] of Object.entries(data.mx ?? {})) {
      this.mxMap.set(
        normalizeName(name),
        records.map((r) => ({ priority: r.priority, exchange: normalizeName(r.exchange) })),
      );
    }
    for (const [name, records] of Object.entries(data.ptr ?? {})) this.ptrMap.set(normalizeName(name), records);
  }

  async txt(name: string): Promise<string[][]> {
    return this.txtMap.get(normalizeName(name)) ?? [];
  }

  async a(name: string): Promise<string[]> {
    return this.aMap.get(normalizeName(name)) ?? [];
  }

  async aaaa(name: string): Promise<string[]> {
    return this.aaaaMap.get(normalizeName(name)) ?? [];
  }

  async mx(name: string): Promise<MxRecord[]> {
    return this.mxMap.get(normalizeName(name)) ?? [];
  }

  async ptr(ip: string): Promise<string[]> {
    return this.ptrMap.get(ip) ?? [];
  }
}
