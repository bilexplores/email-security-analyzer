import { Buffer } from 'node:buffer';

/** Convert any mix of CRLF, LF and CR line endings to CRLF. */
function toCrlf(body: Buffer): string {
  return body
    .toString('latin1')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/\n/g, '\r\n');
}

/**
 * DKIM "simple" body canonicalization (RFC 6376 section 3.4.3):
 * ignore all empty lines at the end of the body, then ensure a single trailing CRLF.
 */
export function canonicalizeBodySimple(body: Buffer): Buffer {
  const text = toCrlf(body).replace(/(?:\r\n)+$/, '');
  return Buffer.from(text === '' ? '\r\n' : `${text}\r\n`, 'latin1');
}

/**
 * DKIM "relaxed" body canonicalization (RFC 6376 section 3.4.4):
 * reduce whitespace runs inside lines to one space, remove trailing whitespace,
 * ignore trailing empty lines, end with a single CRLF.
 */
export function canonicalizeBodyRelaxed(body: Buffer): Buffer {
  const text = toCrlf(body);
  const lines = text.split('\r\n').map((line) => line.replace(/[ \t]+/g, ' ').replace(/ $/, ''));
  const joined = lines.join('\r\n').replace(/(?:\r\n)+$/, '');
  return Buffer.from(joined === '' ? '\r\n' : `${joined}\r\n`, 'latin1');
}

/**
 * DKIM "relaxed" header canonicalization (RFC 6376 section 3.4.2):
 * lower-case the name, unfold, collapse whitespace, trim, no space after the colon.
 */
export function canonicalizeHeaderRelaxed(name: string, rawValue: string): Buffer {
  const unfolded = rawValue.replace(/\r?\n[ \t]+/g, ' ').replace(/[ \t]+/g, ' ').trim();
  return Buffer.from(`${name.toLowerCase()}:${unfolded}\r\n`, 'latin1');
}

/**
 * DKIM "simple" header canonicalization: the field exactly as transmitted,
 * with the trailing CRLF that ends the field not included.
 */
export function canonicalizeHeaderSimple(name: string, rawValue: string): Buffer {
  return Buffer.from(`${name}:${rawValue.replace(/[ \t]+$/, '')}\r\n`, 'latin1');
}

export function canonicalizeHeader(name: string, rawValue: string, mode: 'simple' | 'relaxed'): Buffer {
  return mode === 'relaxed' ? canonicalizeHeaderRelaxed(name, rawValue) : canonicalizeHeaderSimple(name, rawValue);
}

export function canonicalizeBody(body: Buffer, mode: 'simple' | 'relaxed'): Buffer {
  return mode === 'relaxed' ? canonicalizeBodyRelaxed(body) : canonicalizeBodySimple(body);
}
