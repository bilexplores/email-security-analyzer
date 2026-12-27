import { Buffer } from 'node:buffer';

export interface Header {
  name: string;
  /** Value exactly as transmitted, including folding (latin1-decoded so bytes survive). */
  rawValue: string;
  /** Value unfolded, whitespace-collapsed and RFC 2047 decoded, for display and parsing. */
  value: string;
}

export interface ParsedMessage {
  raw: Buffer;
  headers: Header[];
  body: Buffer;
}

export interface ContentType {
  /** Lower-case "type/subtype". */
  full: string;
  type: string;
  subtype: string;
  params: Record<string, string>;
}

export interface MimePart {
  headers: Header[];
  contentType: ContentType;
  encoding: string;
  /** Body after transfer decoding. */
  body: Buffer;
  /** Body exactly as transmitted (still transfer-encoded). */
  rawBody: Buffer;
  /** Header bytes + raw body, i.e. this part's slice of the message. */
  raw: Buffer;
  parts: MimePart[];
  filename?: string;
  contentId?: string;
}

export interface Mailbox {
  name: string;
  address: string;
  /** Lower-cased domain part. */
  domain: string;
}

const CRLF = '\r\n';

/** Split a message into its header block and body at the first blank line. */
export function splitHeaderBody(raw: Buffer): { headerBytes: Buffer; body: Buffer } {
  const crlfIdx = raw.indexOf('\r\n\r\n');
  const lfIdx = raw.indexOf('\n\n');
  let idx = -1;
  let sepLen = 0;
  if (crlfIdx !== -1 && (lfIdx === -1 || crlfIdx <= lfIdx)) {
    idx = crlfIdx;
    sepLen = 4;
  } else if (lfIdx !== -1) {
    idx = lfIdx;
    sepLen = 2;
  }
  if (idx === -1) return { headerBytes: raw, body: Buffer.alloc(0) };
  return { headerBytes: raw.subarray(0, idx), body: raw.subarray(idx + sepLen) };
}

function unfold(rawValue: string): string {
  return rawValue.replace(/\r?\n[ \t]+/g, ' ').replace(/[ \t]+/g, ' ').trim();
}

/** Decode RFC 2047 encoded words ("=?utf-8?B?...?="). */
export function decodeEncodedWords(input: string): string {
  return input.replace(/=\?([^?\s]+)\?([BbQq])\?([^?]*)\?=/g, (match, charset: string, enc: string, text: string) => {
    try {
      let bytes: Buffer;
      if (enc.toUpperCase() === 'B') {
        bytes = Buffer.from(text, 'base64');
      } else {
        const qp = text.replace(/_/g, ' ');
        const out: number[] = [];
        for (let i = 0; i < qp.length; i++) {
          const ch = qp[i];
          if (ch === '=' && /^[0-9A-Fa-f]{2}$/.test(qp.slice(i + 1, i + 3))) {
            out.push(parseInt(qp.slice(i + 1, i + 3), 16));
            i += 2;
          } else {
            out.push(qp.charCodeAt(i));
          }
        }
        bytes = Buffer.from(out);
      }
      const cs = charset.toLowerCase().replace(/^utf8$/, 'utf-8');
      if (cs === 'utf-8' || cs === 'us-ascii' || cs === 'ascii') return bytes.toString('utf8');
      if (cs === 'iso-8859-1' || cs === 'latin1' || cs === 'windows-1252') return bytes.toString('latin1');
      return bytes.toString('utf8');
    } catch {
      return match;
    }
  });
}

export function parseHeaders(headerBytes: Buffer): Header[] {
  const text = headerBytes.toString('latin1');
  const lines = text.split(/\r?\n/);
  const headers: Header[] = [];
  let currentName: string | null = null;
  let currentParts: string[] = [];
  const flush = (): void => {
    if (currentName === null) return;
    const rawValue = currentParts.join(CRLF);
    headers.push({
      name: currentName,
      rawValue,
      value: decodeEncodedWords(unfold(rawValue)),
    });
    currentName = null;
    currentParts = [];
  };
  for (const line of lines) {
    if (line === '') continue;
    if (/^[ \t]/.test(line) && currentName !== null) {
      currentParts.push(line);
      continue;
    }
    const colon = line.indexOf(':');
    if (colon <= 0) {
      // Not a header line and not a continuation: keep it out of the header list.
      if (currentName !== null) currentParts.push(line);
      continue;
    }
    flush();
    currentName = line.slice(0, colon).trim();
    currentParts = [line.slice(colon + 1)];
  }
  flush();
  return headers;
}

export function parseMessage(raw: Buffer | string): ParsedMessage {
  const buf = typeof raw === 'string' ? Buffer.from(raw, 'utf8') : raw;
  const { headerBytes, body } = splitHeaderBody(buf);
  return { raw: buf, headers: parseHeaders(headerBytes), body };
}

export function getHeader(headers: Header[], name: string): string | undefined {
  const lower = name.toLowerCase();
  const found = headers.find((h) => h.name.toLowerCase() === lower);
  return found ? found.value : undefined;
}

export function getHeaders(headers: Header[], name: string): Header[] {
  const lower = name.toLowerCase();
  return headers.filter((h) => h.name.toLowerCase() === lower);
}

/** Split on a separator that is not inside quotes or angle brackets. */
function splitTopLevel(input: string, sep: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let inQuote = false;
  let current = '';
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inQuote) {
      current += ch;
      if (ch === '\\' && i + 1 < input.length) {
        current += input[i + 1];
        i++;
      } else if (ch === '"') {
        inQuote = false;
      }
      continue;
    }
    if (ch === '"') {
      inQuote = true;
      current += ch;
      continue;
    }
    if (ch === '<' || ch === '(') depth++;
    if (ch === '>' || ch === ')') depth = Math.max(0, depth - 1);
    if (ch === sep && depth === 0) {
      out.push(current);
      current = '';
      continue;
    }
    current += ch;
  }
  out.push(current);
  return out;
}

function indexOfTopLevel(input: string, target: string): number {
  let depth = 0;
  let inQuote = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inQuote) {
      if (ch === '\\') i++;
      else if (ch === '"') inQuote = false;
      continue;
    }
    if (ch === '"') inQuote = true;
    else if (ch === '<' || ch === '(') depth++;
    else if (ch === '>' || ch === ')') depth = Math.max(0, depth - 1);
    else if (ch === target && depth === 0) return i;
  }
  return -1;
}

function unquoteDisplayName(value: string): string {
  const trimmed = value.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/\\(.)/g, '$1').trim();
  }
  return trimmed.replace(/^\(|\)$/g, '').trim();
}

function mailboxFrom(address: string, name: string): Mailbox | null {
  const addr = address.trim().replace(/^<|>$/g, '').trim();
  const at = addr.lastIndexOf('@');
  if (at <= 0 || at === addr.length - 1) return null;
  if (/[\s,;]/.test(addr)) return null;
  return {
    name: decodeEncodedWords(unquoteDisplayName(name)),
    address: `${addr.slice(0, at)}@${addr.slice(at + 1).toLowerCase()}`,
    domain: addr.slice(at + 1).toLowerCase().replace(/\.$/, ''),
  };
}

export function parseAddressList(input: string | undefined): Mailbox[] {
  if (!input) return [];
  const out: Mailbox[] = [];
  for (const token of splitTopLevel(input, ',')) {
    let t = token.trim();
    if (!t) continue;
    const colon = indexOfTopLevel(t, ':');
    if (colon !== -1 && !t.slice(0, colon).includes('@')) {
      // Group syntax: "Friends: a@b.example, c@d.example;"
      t = t.slice(colon + 1).trim();
    }
    t = t.replace(/;\s*$/, '').trim();
    if (!t) continue;
    const lt = t.lastIndexOf('<');
    const gt = t.lastIndexOf('>');
    if (lt !== -1 && gt > lt) {
      const mailbox = mailboxFrom(t.slice(lt + 1, gt), t.slice(0, lt));
      if (mailbox) out.push(mailbox);
      continue;
    }
    // Bare address, possibly with a trailing comment.
    const bare = t.replace(/\([^)]*\)/g, '').trim();
    const mailbox = mailboxFrom(bare, '');
    if (mailbox) out.push(mailbox);
  }
  return out;
}

export function parseContentType(value: string | undefined): ContentType {
  const raw = (value ?? 'text/plain; charset=us-ascii').trim();
  const segments = splitTopLevel(raw, ';');
  const [typePart = 'text/plain', ...paramParts] = segments;
  const slash = typePart.indexOf('/');
  const type = (slash === -1 ? typePart : typePart.slice(0, slash)).trim().toLowerCase();
  const subtype = (slash === -1 ? 'plain' : typePart.slice(slash + 1)).trim().toLowerCase();
  const params: Record<string, string> = {};
  for (const segment of paramParts) {
    const eq = segment.indexOf('=');
    if (eq === -1) continue;
    const name = segment.slice(0, eq).trim().toLowerCase();
    let val = segment.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) val = val.slice(1, -1);
    params[name] = val.replace(/\\(.)/g, '$1');
  }
  return { full: `${type}/${subtype}`, type, subtype, params };
}

function decodeQuotedPrintable(input: Buffer): Buffer {
  const text = input.toString('latin1');
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '=') {
      if (text[i + 1] === '\r' && text[i + 2] === '\n') {
        i += 2;
        continue;
      }
      if (text[i + 1] === '\n') {
        i += 1;
        continue;
      }
      const hex = text.slice(i + 1, i + 3);
      if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
        out.push(parseInt(hex, 16));
        i += 2;
        continue;
      }
    }
    out.push(text.charCodeAt(i) & 0xff);
  }
  return Buffer.from(out);
}

export function decodeTransferEncoding(body: Buffer, encoding: string): Buffer {
  const enc = encoding.trim().toLowerCase();
  if (enc === 'base64') {
    return Buffer.from(body.toString('latin1').replace(/[^A-Za-z0-9+/=]/g, ''), 'base64');
  }
  if (enc === 'quoted-printable') return decodeQuotedPrintable(body);
  return body;
}

/** Split a multipart body on its boundary delimiters, keeping each part's bytes. */
export function splitMultipart(body: Buffer, boundary: string): Buffer[] {
  const delim = Buffer.from(`--${boundary}`, 'latin1');
  const positions: number[] = [];
  let from = 0;
  for (;;) {
    const idx = body.indexOf(delim, from);
    if (idx === -1) break;
    const atLineStart = idx === 0 || body[idx - 1] === 0x0a;
    if (atLineStart) positions.push(idx);
    from = idx + delim.length;
  }
  const parts: Buffer[] = [];
  for (let i = 0; i < positions.length; i++) {
    const start = positions[i];
    const after = body.subarray(start + delim.length, start + delim.length + 2).toString('latin1');
    if (after.startsWith('--')) break; // closing delimiter
    const lineEnd = body.indexOf(0x0a, start + delim.length);
    if (lineEnd === -1) break;
    const partStart = lineEnd + 1;
    const partEnd = i + 1 < positions.length ? positions[i + 1] : body.length;
    let chunk = body.subarray(partStart, partEnd);
    // The CRLF before a boundary belongs to the boundary, not to the part.
    if (chunk.length >= 2 && chunk[chunk.length - 2] === 0x0d && chunk[chunk.length - 1] === 0x0a) {
      chunk = chunk.subarray(0, chunk.length - 2);
    } else if (chunk.length >= 1 && chunk[chunk.length - 1] === 0x0a) {
      chunk = chunk.subarray(0, chunk.length - 1);
    }
    parts.push(chunk);
  }
  return parts;
}

export function parseMimeEntity(raw: Buffer, depth = 0): MimePart {
  const { headerBytes, body } = splitHeaderBody(raw);
  const headers = parseHeaders(headerBytes);
  const contentType = parseContentType(getHeader(headers, 'content-type'));
  const encoding = (getHeader(headers, 'content-transfer-encoding') ?? '7bit').trim().toLowerCase();
  const part: MimePart = {
    headers,
    contentType,
    encoding,
    body: Buffer.alloc(0),
    rawBody: body,
    raw,
    parts: [],
    filename: contentType.params['name'],
    contentId: getHeader(headers, 'content-id')?.replace(/^<|>$/g, '').trim(),
  };
  if (contentType.type === 'multipart' && contentType.params['boundary'] && depth < 20) {
    const chunks = splitMultipart(body, contentType.params['boundary']);
    part.parts = chunks.map((chunk) => parseMimeEntity(chunk, depth + 1));
    part.body = body;
    return part;
  }
  part.body = decodeTransferEncoding(body, encoding);
  return part;
}

export function decodeText(part: MimePart): string {
  const charset = (part.contentType.params['charset'] ?? 'utf-8').toLowerCase();
  if (charset === 'iso-8859-1' || charset === 'latin1' || charset === 'windows-1252') {
    return part.body.toString('latin1');
  }
  return part.body.toString('utf8');
}

function stripHtml(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|tr|li|h[1-6])>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/** Best-effort readable body: the first text/plain part, else stripped text/html. */
export function extractTextBody(part: MimePart): string {
  if (part.parts.length > 0) {
    for (const child of part.parts) {
      if (child.contentType.full === 'text/plain') return decodeText(child);
    }
    for (const child of part.parts) {
      const text = extractTextBody(child);
      if (text) return text;
    }
    return '';
  }
  if (part.contentType.full === 'text/plain') return decodeText(part);
  if (part.contentType.full === 'text/html') return stripHtml(decodeText(part));
  return '';
}

/** Find the sending IP in the topmost Received header, if present. */
export function findSenderIp(headers: Header[]): string | undefined {
  const received = getHeaders(headers, 'received');
  for (const header of received) {
    const value = header.value;
    const bracket = /\[([0-9a-fA-F:.]+)\]/.exec(value);
    if (bracket) return bracket[1];
    const bare = /\bfrom\s+\S+\s+\(?[^;\n]*?(\d{1,3}(?:\.\d{1,3}){3})\b/.exec(value);
    if (bare) return bare[1];
  }
  const originating = getHeader(headers, 'x-originating-ip');
  if (originating) {
    const m = /\[?([0-9a-fA-F:.]+)\]?/.exec(originating);
    if (m) return m[1];
  }
  return undefined;
}
