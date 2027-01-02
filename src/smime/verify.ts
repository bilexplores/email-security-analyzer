import { Buffer } from 'node:buffer';
import { constants, createHash, timingSafeEqual, verify as verifySignature, X509Certificate } from 'node:crypto';
import type { ParsedMessage } from '../raw/parse.js';
import { parseMimeEntity } from '../raw/parse.js';
import type { CertInfo, SmimeResult } from '../types.js';
import { parsePkcs7, Pkcs7Error, signedAttrsAsSet, OID, type SignedData, type SignerInfo } from './pkcs7.js';
import { findSystemIssuer, isSystemRoot, safeCheckIssued } from './trust-store.js';

export interface SmimeOptions {
  now?: Date;
}

const EXTENDED_KEY_USAGE: Record<string, string> = {
  '1.3.6.1.5.5.7.3.1': 'serverAuth',
  '1.3.6.1.5.5.7.3.2': 'clientAuth',
  '1.3.6.1.5.5.7.3.3': 'codeSigning',
  '1.3.6.1.5.5.7.3.4': 'emailProtection',
  '1.3.6.1.5.5.7.3.8': 'timeStamping',
  '1.3.6.1.5.5.7.3.9': 'OCSPSigning',
  '2.5.29.37.0': 'anyExtendedKeyUsage',
};

function describeUsages(usages: string[]): string[] {
  return usages.map((usage) => EXTENDED_KEY_USAGE[usage] ?? usage);
}

function emailsFromCertificate(cert: X509Certificate): string[] {
  const emails = new Set<string>();
  const san = cert.subjectAltName ?? '';
  for (const match of san.matchAll(/email:([^,\s]+)/gi)) emails.add(match[1].toLowerCase());
  for (const match of cert.subject.matchAll(/emailAddress=([^,\n]+)/gi)) emails.add(match[1].toLowerCase());
  return [...emails];
}

function certificateInfo(cert: X509Certificate, now: Date): CertInfo {
  const validFrom = new Date(cert.validFrom);
  const validTo = new Date(cert.validTo);
  return {
    subject: cert.subject.replace(/\n/g, ', '),
    issuer: cert.issuer.replace(/\n/g, ', '),
    serialNumber: cert.serialNumber,
    validFrom: validFrom.toISOString(),
    validTo: validTo.toISOString(),
    expired: now.getTime() > validTo.getTime(),
    notYetValid: now.getTime() < validFrom.getTime(),
    isCA: cert.ca,
    extendedKeyUsage: describeUsages(cert.keyUsage ?? []),
    emailAddresses: emailsFromCertificate(cert),
    fingerprint256: cert.fingerprint256,
  };
}

function normalizeSerial(serial: string): string {
  const trimmed = serial.replace(/^0+/, '').toUpperCase();
  return trimmed === '' ? '0' : trimmed;
}

function pickSignerCertificate(certificates: X509Certificate[], signerInfo: SignerInfo): X509Certificate | undefined {
  if (signerInfo.serialNumber) {
    const matches = certificates.filter((cert) => normalizeSerial(cert.serialNumber) === signerInfo.serialNumber);
    if (matches.length === 1) return matches[0];
    if (matches.length > 1) {
      const withIssuer = matches.find((cert) => signerInfo.issuer && cert.issuer.replace(/\n/g, ', ') === signerInfo.issuer);
      return withIssuer ?? matches[0];
    }
  }
  if (certificates.length === 1) return certificates[0];
  return undefined;
}

export interface ChainResult {
  chain: X509Certificate[];
  complete: boolean;
  trusted: boolean;
  errors: string[];
}

function describe(cert: X509Certificate): string {
  return cert.subject.replace(/\n/g, ', ');
}

/**
 * Walk from the signer certificate up through the certificates included in the message.
 *
 * An issuer has to be a CA: RFC 5280 section 6.1 only lets a certificate with basicConstraints
 * cA set issue another one, so a certificate that merely chains to a root must not be allowed to
 * sign something else on its way there.
 */
export function buildChain(leaf: X509Certificate, certificates: X509Certificate[], now: Date): ChainResult {
  const chain: X509Certificate[] = [leaf];
  const errors: string[] = [];
  let current = leaf;
  let complete = false;
  let trusted = false;

  for (let depth = 0; depth < 10; depth++) {
    if (safeCheckIssued(current, current)) {
      complete = true;
      trusted = isSystemRoot(current);
      break;
    }
    const issuer =
      certificates.find((candidate) => candidate.fingerprint256 !== current.fingerprint256 && candidate.subject === current.issuer && safeCheckIssued(current, candidate)) ??
      undefined;
    if (issuer) {
      if (!issuer.ca) {
        errors.push(
          `"${describe(issuer)}" is not a CA certificate (basicConstraints cA is not true), so it cannot have issued "${describe(current)}".`,
        );
        break;
      }
      chain.push(issuer);
      if (isSystemRoot(issuer)) {
        complete = true;
        trusted = true;
        break;
      }
      current = issuer;
      continue;
    }
    const systemIssuer = findSystemIssuer(current);
    if (systemIssuer) {
      chain.push(systemIssuer);
      complete = true;
      trusted = true;
      break;
    }
    errors.push(`No certificate found that issued "${current.subject.replace(/\n/g, ', ')}" (issuer "${current.issuer.replace(/\n/g, ', ')}").`);
    break;
  }

  for (const cert of chain) {
    const validTo = new Date(cert.validTo);
    const validFrom = new Date(cert.validFrom);
    if (now.getTime() > validTo.getTime()) {
      errors.push(`Certificate "${cert.subject.replace(/\n/g, ', ')}" expired on ${validTo.toISOString()}.`);
    }
    if (now.getTime() < validFrom.getTime()) {
      errors.push(`Certificate "${cert.subject.replace(/\n/g, ', ')}" is not valid before ${validFrom.toISOString()}.`);
    }
  }

  return { chain, complete, trusted, errors };
}

function unsigned(message: string): SmimeResult {
  return {
    status: 'unsigned',
    signatureValid: false,
    contentDigestValid: false,
    chainComplete: false,
    trustedAnchor: false,
    chain: [],
    errors: [],
    explanation: message,
  };
}

function unparsed(message: string): SmimeResult {
  return {
    status: 'unparsed',
    signatureValid: false,
    contentDigestValid: false,
    chainComplete: false,
    trustedAnchor: false,
    chain: [],
    errors: [message],
    explanation: message,
  };
}

/** Verify an S/MIME signature: digest, signature, certificate chain and trust anchor. */
export function verifySmime(message: ParsedMessage, options: SmimeOptions = {}): SmimeResult {
  const now = options.now ?? new Date();
  const entity = parseMimeEntity(message.raw);

  let content: Buffer | undefined;
  let signatureDer: Buffer | undefined;
  let signedContentType: string | undefined;
  let opaque = false;

  if (entity.contentType.full === 'multipart/signed') {
    const protocol = (entity.contentType.params['protocol'] ?? '').toLowerCase();
    if (!protocol.includes('pkcs7-signature')) {
      return unsigned(`The message is multipart/signed but not with a PKCS#7 signature (protocol "${protocol}").`);
    }
    const [signedPart, signaturePart] = entity.parts;
    if (!signedPart || !signaturePart) {
      return unparsed('The multipart/signed body does not contain both a signed part and a signature part.');
    }
    content = signedPart.raw;
    signedContentType = signedPart.contentType.full;
    signatureDer = signaturePart.body;
  } else if (
    (entity.contentType.full === 'application/pkcs7-mime' || entity.contentType.full === 'application/x-pkcs7-mime') &&
    (entity.contentType.params['smime-type'] ?? '').toLowerCase() === 'signed-data'
  ) {
    opaque = true;
    signatureDer = entity.body;
  } else {
    return unsigned('The message is not S/MIME signed: it has no multipart/signed or signed-data part.');
  }

  let signed: SignedData;
  try {
    signed = parsePkcs7(signatureDer);
  } catch (error) {
    return unparsed(`The S/MIME signature could not be parsed: ${(error as Error).message}`);
  }
  if (signed.signerInfos.length === 0) return unparsed('The S/MIME signature contains no signer information.');
  if (opaque) {
    content = signed.content;
    signedContentType = signed.contentType === OID.data ? 'application/pkcs7-mime (data)' : signed.contentType;
    if (!content) return unparsed('The signed-data message does not contain the signed content.');
  }
  if (!content) return unparsed('The signed content is missing.');

  const signerInfo = signed.signerInfos[0];
  const errors: string[] = [];

  const certificates: X509Certificate[] = [];
  for (const der of signed.certificates) {
    try {
      certificates.push(new X509Certificate(der));
    } catch (error) {
      errors.push(`A certificate in the message could not be parsed: ${(error as Error).message}`);
    }
  }
  const signerCert = pickSignerCertificate(certificates, signerInfo);
  if (!signerCert) {
    return {
      status: 'invalid',
      signedContentType,
      signatureValid: false,
      contentDigestValid: false,
      chainComplete: false,
      trustedAnchor: false,
      chain: certificates.map((cert) => certificateInfo(cert, now)),
      errors: [...errors, 'The signer certificate is not included in the message.'],
      explanation: 'The S/MIME signature names a signer certificate that is not included, so the signature cannot be checked.',
    };
  }

  let contentDigestValid = false;
  if (signerInfo.messageDigest) {
    const computed = createHash(signerInfo.digestAlgorithm).update(content).digest();
    contentDigestValid =
      computed.length === signerInfo.messageDigest.length && timingSafeEqual(computed, signerInfo.messageDigest);
    if (!contentDigestValid) errors.push('The message digest in the signed attributes does not match the signed content.');
  } else {
    contentDigestValid = true;
  }

  let signatureValid = false;
  try {
    const data = signerInfo.signedAttrsDer ? signedAttrsAsSet(signerInfo.signedAttrsDer) : content;
    const key = signerCert.publicKey;
    if (signerInfo.signatureKind === 'ed25519') {
      signatureValid = verifySignature(null, data, key, signerInfo.signature);
    } else if (signerInfo.signatureKind === 'ecdsa') {
      signatureValid = verifySignature(signerInfo.signatureHash, data, key, signerInfo.signature);
    } else {
      signatureValid = verifySignature(
        signerInfo.signatureHash,
        data,
        { key, padding: constants.RSA_PKCS1_PADDING },
        signerInfo.signature,
      );
    }
  } catch (error) {
    errors.push(`The signature check failed: ${(error as Error).message}`);
  }
  if (!signatureValid && signerInfo.signedAttrsDer) errors.push('The signature over the signed attributes does not verify.');

  const chainResult = buildChain(signerCert, certificates, now);
  errors.push(...chainResult.errors);

  const fromAddress = (entity.headers.find((h) => h.name.toLowerCase() === 'from')?.value ?? '').toLowerCase();
  const signerEmails = emailsFromCertificate(signerCert);
  const fromMatch = fromAddress.match(/[^\s<>,;"]+@[^\s<>,;"]+/);
  const matchesFrom = signerEmails.length === 0 || !fromMatch ? null : signerEmails.includes(fromMatch[0].toLowerCase());

  const valid = signatureValid && contentDigestValid;
  let explanation: string;
  if (!valid) {
    explanation = `The S/MIME signature is invalid: ${errors[0] ?? 'the signature or the content digest did not verify'}.`;
  } else if (chainResult.trusted) {
    explanation = `The S/MIME signature is valid and the signer certificate chains to a root in the system trust store (${signerCert.subject.replace(/\n/g, ', ')}).`;
  } else if (chainResult.complete) {
    explanation = `The S/MIME signature is valid. The certificate chain is complete, but it ends at a certificate that is not in the system trust store, so the signer's identity is not independently confirmed.`;
  } else {
    explanation = `The S/MIME signature is valid, but the certificate chain is incomplete, so the signer's identity is not confirmed.`;
  }

  return {
    status: valid ? 'valid' : 'invalid',
    signedContentType,
    signer: {
      subject: signerCert.subject.replace(/\n/g, ', '),
      emailAddresses: signerEmails,
      issuer: signerCert.issuer.replace(/\n/g, ', '),
      validFrom: new Date(signerCert.validFrom).toISOString(),
      validTo: new Date(signerCert.validTo).toISOString(),
      matchesFrom,
    },
    signatureValid,
    contentDigestValid,
    chainComplete: chainResult.complete,
    trustedAnchor: chainResult.trusted,
    chain: chainResult.chain.map((cert) => certificateInfo(cert, now)),
    errors,
    explanation,
  };
}
