import { Buffer } from 'node:buffer';

/** Minimal DER reader: enough for PKCS#7 SignedData, which is what S/MIME uses. */

export class DerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DerError';
  }
}

export interface DerNode {
  /** The identifier octet, e.g. 0x30 SEQUENCE, 0x31 SET, 0x04 OCTET STRING, 0xa0 [0] constructed. */
  tag: number;
  constructed: boolean;
  start: number;
  contentStart: number;
  contentLength: number;
  end: number;
  children: DerNode[];
}

export const TAG = {
  integer: 0x02,
  bitString: 0x03,
  octetString: 0x04,
  null: 0x05,
  oid: 0x06,
  sequence: 0x30,
  set: 0x31,
} as const;

export function parseDer(buf: Buffer, offset = 0, end = buf.length): DerNode {
  if (offset + 2 > end) throw new DerError('truncated DER element');
  const start = offset;
  const tag = buf[offset++];
  const constructed = (tag & 0x20) !== 0;

  if ((tag & 0x1f) === 0x1f) {
    // High tag number form: skip the remaining tag octets.
    let byte: number;
    do {
      if (offset >= end) throw new DerError('truncated tag');
      byte = buf[offset++];
    } while (byte & 0x80);
  }

  if (offset >= end) throw new DerError('truncated length');
  let length = buf[offset++];
  if (length & 0x80) {
    const octets = length & 0x7f;
    if (octets === 0) throw new DerError('indefinite length is not valid DER');
    if (octets > 4) throw new DerError('length field is too large');
    length = 0;
    for (let i = 0; i < octets; i++) {
      if (offset >= end) throw new DerError('truncated length');
      length = length * 256 + buf[offset++];
    }
  }

  const contentStart = offset;
  const nodeEnd = contentStart + length;
  if (nodeEnd > end) throw new DerError('element length exceeds the available bytes');

  const node: DerNode = { tag, constructed, start, contentStart, contentLength: length, end: nodeEnd, children: [] };
  if (constructed) {
    let childOffset = contentStart;
    while (childOffset < nodeEnd) {
      const child = parseDer(buf, childOffset, nodeEnd);
      node.children.push(child);
      childOffset = child.end;
    }
    if (childOffset !== nodeEnd) throw new DerError('child elements do not fill their parent');
  }
  return node;
}

export function nodeContent(buf: Buffer, node: DerNode): Buffer {
  return buf.subarray(node.contentStart, node.contentStart + node.contentLength);
}

export function nodeBytes(buf: Buffer, node: DerNode): Buffer {
  return buf.subarray(node.start, node.end);
}

export function decodeOid(buf: Buffer, node: DerNode): string {
  if (node.tag !== TAG.oid) throw new DerError('not an object identifier');
  const bytes = nodeContent(buf, node);
  if (bytes.length === 0) throw new DerError('empty object identifier');
  const parts: number[] = [];
  let value = 0;
  for (let i = 0; i < bytes.length; i++) {
    value = value * 128 + (bytes[i] & 0x7f);
    if ((bytes[i] & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  const first = parts.shift() ?? 0;
  const arcs = [Math.floor(first / 40), first % 40, ...parts];
  return arcs.join('.');
}

export function decodeInteger(buf: Buffer, node: DerNode): bigint {
  if (node.tag !== TAG.integer) throw new DerError('not an integer');
  const bytes = nodeContent(buf, node);
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

export function decodeString(buf: Buffer, node: DerNode): string {
  return nodeContent(buf, node).toString('utf8');
}

export function decodeTime(buf: Buffer, node: DerNode): string {
  const text = nodeContent(buf, node).toString('latin1');
  if (node.tag === 0x17) {
    // UTCTime: YYMMDDHHMMSSZ
    const year = Number(text.slice(0, 2));
    const fullYear = year >= 50 ? 1900 + year : 2000 + year;
    const rest = text.slice(2);
    return `${fullYear}-${rest.slice(0, 2)}-${rest.slice(2, 4)}T${rest.slice(4, 6)}:${rest.slice(6, 8)}:${rest.slice(8, 10)}Z`;
  }
  if (node.tag === 0x18) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    return `${text.slice(0, 4)}-${text.slice(4, 6)}-${text.slice(6, 8)}T${text.slice(8, 10)}:${text.slice(10, 12)}:${text.slice(12, 14)}Z`;
  }
  throw new DerError('not a time value');
}
