import { Buffer } from 'node:buffer';
import { decodeInteger, decodeOid, decodeTime, nodeBytes, nodeContent, parseDer, TAG, type DerNode } from './der.js';

/** PKCS#7 / CMS SignedData parsing for S/MIME: the parts needed to verify a signature. */

export const OID = {
  signedData: '1.2.840.113549.1.7.2',
  data: '1.2.840.113549.1.7.1',
  contentTypeAttribute: '1.2.840.113549.1.9.3',
  messageDigestAttribute: '1.2.840.113549.1.9.4',
  signingTimeAttribute: '1.2.840.113549.1.9.5',
} as const;

const DIGEST_OIDS: Record<string, string> = {
  '1.3.14.3.2.26': 'sha1',
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512',
  '1.2.840.113549.2.5': 'md5',
};

const SIGNATURE_OIDS: Record<string, { hash: string | null; kind: 'rsa' | 'ecdsa' | 'ed25519' }> = {
  '1.2.840.113549.1.1.1': { hash: null, kind: 'rsa' },
  '1.2.840.113549.1.1.5': { hash: 'sha1', kind: 'rsa' },
  '1.2.840.113549.1.1.11': { hash: 'sha256', kind: 'rsa' },
  '1.2.840.113549.1.1.12': { hash: 'sha384', kind: 'rsa' },
  '1.2.840.113549.1.1.13': { hash: 'sha512', kind: 'rsa' },
  '1.2.840.10045.4.1': { hash: 'sha1', kind: 'ecdsa' },
  '1.2.840.10045.4.3.2': { hash: 'sha256', kind: 'ecdsa' },
  '1.2.840.10045.4.3.3': { hash: 'sha384', kind: 'ecdsa' },
  '1.2.840.10045.4.3.4': { hash: 'sha512', kind: 'ecdsa' },
  '1.3.101.112': { hash: null, kind: 'ed25519' },
};

const DN_NAMES: Record<string, string> = {
  '2.5.4.3': 'CN',
  '2.5.4.5': 'serialNumber',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.9': 'street',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '2.5.4.17': 'postalCode',
  '1.2.840.113549.1.9.1': 'emailAddress',
  '0.9.2342.19200300.100.1.25': 'DC',
  '0.9.2342.19200300.100.1.1': 'UID',
};

export interface SignerInfo {
  /** Issuer distinguished name, for diagnostics only. */
  issuer?: string;
  /** Certificate serial number, upper-case hex without leading zeros. */
  serialNumber?: string;
  subjectKeyIdentifier?: Buffer;
  digestAlgorithm: string;
  signatureKind: 'rsa' | 'ecdsa' | 'ed25519';
  signatureHash: string;
  /** DER of the signed attributes, still tagged [0]; re-tag as SET before hashing. */
  signedAttrsDer?: Buffer;
  signature: Buffer;
  messageDigest?: Buffer;
  contentType?: string;
  signingTime?: string;
}

export interface SignedData {
  contentType: string;
  /** Present for opaque (application/pkcs7-mime) signed messages. */
  content?: Buffer;
  certificates: Buffer[];
  signerInfos: SignerInfo[];
}

export class Pkcs7Error extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'Pkcs7Error';
  }
}

function childAt(node: DerNode, index: number): DerNode {
  const child = node.children[index];
  if (!child) throw new Pkcs7Error('unexpected end of PKCS#7 structure');
  return child;
}

function decodeDirectoryString(buf: Buffer, node: DerNode): string {
  const bytes = nodeContent(buf, node);
  switch (node.tag) {
    case 0x1e: {
      // BMPString: UTF-16 big endian
      const swapped = Buffer.from(bytes);
      swapped.swap16();
      return swapped.toString('utf16le');
    }
    case 0x1c: // UniversalString
      return bytes.toString('utf8');
    default:
      return bytes.toString('utf8');
  }
}

/** Render a DER Name ("CN=X, O=Y") for diagnostics. */
export function decodeName(buf: Buffer, node: DerNode): string {
  if (node.tag !== TAG.sequence) return '';
  const parts: string[] = [];
  for (const rdn of node.children) {
    if (rdn.tag !== TAG.set) continue;
    for (const attribute of rdn.children) {
      if (attribute.tag !== TAG.sequence || attribute.children.length < 2) continue;
      const oid = decodeOid(buf, attribute.children[0]);
      const value = decodeDirectoryString(buf, attribute.children[1]);
      parts.push(`${DN_NAMES[oid] ?? oid}=${value}`);
    }
  }
  return parts.join(', ');
}

function attributeValues(node: DerNode, buf: Buffer): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  for (const attribute of node.children) {
    if (attribute.tag !== TAG.sequence || attribute.children.length < 2) continue;
    const oid = decodeOid(buf, attribute.children[0]);
    const first = attribute.children[1].children[0];
    if (first) out.set(oid, Buffer.from(nodeBytes(buf, first)));
  }
  return out;
}

function normalizeSerial(hex: string): string {
  const trimmed = hex.replace(/^0+/, '').toUpperCase();
  return trimmed === '' ? '0' : trimmed;
}

function parseSignerInfo(node: DerNode, buf: Buffer): SignerInfo {
  let index = 0;
  index++; // version

  const sid = childAt(node, index++);
  let issuer: string | undefined;
  let serialNumber: string | undefined;
  let subjectKeyIdentifier: Buffer | undefined;
  if (sid.tag === TAG.sequence) {
    const issuerNode = childAt(sid, 0);
    const serialNode = childAt(sid, 1);
    issuer = decodeName(buf, issuerNode);
    serialNumber = normalizeSerial(decodeInteger(buf, serialNode).toString(16));
  } else if ((sid.tag & 0xe0) === 0x80) {
    subjectKeyIdentifier = Buffer.from(nodeContent(buf, sid));
  }

  const digestAlgorithmNode = childAt(node, index++);
  const digestOid = decodeOid(buf, childAt(digestAlgorithmNode, 0));
  const digestAlgorithm = DIGEST_OIDS[digestOid];
  if (!digestAlgorithm) throw new Pkcs7Error(`unsupported digest algorithm ${digestOid}`);

  let signedAttrsDer: Buffer | undefined;
  let messageDigest: Buffer | undefined;
  let contentType: string | undefined;
  let signingTime: string | undefined;
  const next = node.children[index];
  if (next && (next.tag & 0xe0) === 0xa0) {
    const attrsNode = next;
    index++;
    signedAttrsDer = Buffer.from(nodeBytes(buf, attrsNode));
    const attrs = attributeValues(attrsNode, buf);

    const digestValue = attrs.get(OID.messageDigestAttribute);
    if (digestValue) {
      const parsed = parseDer(digestValue);
      if (parsed.tag !== TAG.octetString) throw new Pkcs7Error('messageDigest attribute is not an OCTET STRING');
      messageDigest = Buffer.from(nodeContent(digestValue, parsed));
    }
    const typeValue = attrs.get(OID.contentTypeAttribute);
    if (typeValue) {
      contentType = decodeOid(typeValue, parseDer(typeValue));
    }
    const timeValue = attrs.get(OID.signingTimeAttribute);
    if (timeValue) {
      const parsed = parseDer(timeValue);
      if (parsed.tag === 0x17 || parsed.tag === 0x18) {
        signingTime = decodeTime(timeValue, parsed);
      }
    }
  }

  const signatureAlgorithmNode = childAt(node, index++);
  const signatureOid = decodeOid(buf, childAt(signatureAlgorithmNode, 0));
  const signatureInfo = SIGNATURE_OIDS[signatureOid];
  if (!signatureInfo) throw new Pkcs7Error(`unsupported signature algorithm ${signatureOid}`);

  const signatureNode = childAt(node, index++);
  if (signatureNode.tag !== TAG.octetString) throw new Pkcs7Error('signature value is not an OCTET STRING');

  return {
    issuer,
    serialNumber,
    subjectKeyIdentifier,
    digestAlgorithm,
    signatureKind: signatureInfo.kind,
    signatureHash: signatureInfo.hash ?? digestAlgorithm,
    signedAttrsDer,
    signature: Buffer.from(nodeContent(buf, signatureNode)),
    messageDigest,
    contentType,
    signingTime,
  };
}

export function parsePkcs7(der: Buffer): SignedData {
  const root = parseDer(der);
  if (root.tag !== TAG.sequence) throw new Pkcs7Error('ContentInfo is not a SEQUENCE');
  const [contentTypeNode, explicitContent] = root.children;
  if (!contentTypeNode || !explicitContent) throw new Pkcs7Error('ContentInfo is incomplete');
  const contentTypeOid = decodeOid(der, contentTypeNode);
  if (contentTypeOid !== OID.signedData) {
    throw new Pkcs7Error(`not a SignedData structure (content type ${contentTypeOid})`);
  }

  const signedDataNode = childAt(explicitContent, 0);
  const children = signedDataNode.children;
  if (children.length < 4) throw new Pkcs7Error('SignedData is incomplete');

  const encap = children[2];
  const eContentType = decodeOid(der, childAt(encap, 0));
  let content: Buffer | undefined;
  if (encap.children[1]) {
    const octets = childAt(encap.children[1], 0);
    if (octets.tag === TAG.octetString) content = Buffer.from(nodeContent(der, octets));
  }

  const certificates: Buffer[] = [];
  let signerInfosNode: DerNode | undefined;
  for (const child of children.slice(3)) {
    if (child.tag === 0xa0) {
      for (const cert of child.children) {
        if (cert.tag === TAG.sequence) certificates.push(Buffer.from(nodeBytes(der, cert)));
      }
    } else if (child.tag === TAG.set) {
      signerInfosNode = child;
    }
  }
  if (!signerInfosNode) throw new Pkcs7Error('SignedData has no signerInfos');

  const signerInfos = signerInfosNode.children
    .filter((node) => node.tag === TAG.sequence)
    .map((node) => parseSignerInfo(node, der));

  return { contentType: eContentType, content, certificates, signerInfos };
}

/** Re-tag the signed attributes from [0] IMPLICIT to SET: the signature is computed over the SET form. */
export function signedAttrsAsSet(signedAttrsDer: Buffer): Buffer {
  const copy = Buffer.from(signedAttrsDer);
  copy[0] = TAG.set;
  return copy;
}
