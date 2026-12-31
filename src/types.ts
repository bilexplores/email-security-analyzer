/** Shared result types for the analyser. */

export type SpfStatus =
  | 'pass'
  | 'fail'
  | 'softfail'
  | 'neutral'
  | 'none'
  | 'permerror'
  | 'temperror';

export type DkimStatus = 'pass' | 'fail' | 'none' | 'permerror' | 'temperror';

export type DmarcStatus = 'pass' | 'fail' | 'none' | 'permerror' | 'temperror';

export type SmimeStatus = 'valid' | 'invalid' | 'unsigned' | 'unparsed';

/** Overall read on the message. */
export type Verdict = 'trusted' | 'suspicious' | 'unverified';

export interface SpfResult {
  status: SpfStatus;
  /** Domain whose SPF policy was evaluated (MAIL FROM domain, or HELO for a null sender). */
  domain: string;
  identity: 'mailfrom' | 'helo';
  ip: string;
  helo?: string;
  record?: string;
  /** The mechanism that decided the result, e.g. "include:_spf.example.net". */
  matchedMechanism?: string;
  dnsLookups: number;
  explanation: string;
  /** The text published in the domain's exp= record, when the result is a fail and it has one. */
  explanationText?: string;
  errors: string[];
}

export interface DkimResult {
  status: DkimStatus;
  /** The d= tag: the domain that takes responsibility for the signature. */
  domain: string;
  selector: string;
  algorithm: string;
  canonicalization: string;
  /** True when the body hash in the signature matches the message body. */
  bodyHashMatch: boolean;
  /** True when the cryptographic signature over the signed headers verifies. */
  signatureValid: boolean;
  /** The t= tag as an ISO timestamp, when the signer sent one. */
  signedAt?: string;
  /** The x= tag as an ISO timestamp, when the signer set an expiration. */
  expiresAt?: string;
  keyType?: string;
  keyBits?: number;
  signedHeaders: string[];
  errors: string[];
  explanation: string;
}

export interface CertInfo {
  subject: string;
  issuer: string;
  serialNumber: string;
  validFrom: string;
  validTo: string;
  expired: boolean;
  notYetValid: boolean;
  isCA: boolean;
  extendedKeyUsage: string[];
  emailAddresses: string[];
  fingerprint256: string;
}

export interface SmimeResult {
  status: SmimeStatus;
  /** Content type of the signed part, e.g. "text/plain". */
  signedContentType?: string;
  signer?: {
    subject: string;
    emailAddresses: string[];
    issuer: string;
    validFrom: string;
    validTo: string;
    matchesFrom: boolean | null;
  };
  /** Signature over the signed attributes or the content verified. */
  signatureValid: boolean;
  /** The message digest attribute matches the signed content. */
  contentDigestValid: boolean;
  /** Chain integrity: every certificate is signed by the next one in the chain. */
  chainComplete: boolean;
  /** The chain ends at a certificate from the Node.js bundled root store. */
  trustedAnchor: boolean;
  chain: CertInfo[];
  errors: string[];
  explanation: string;
}

export interface DmarcResult {
  status: DmarcStatus;
  /** The domain the policy was looked up for (the From header domain). */
  domain: string;
  /** Where the policy was found: the From domain itself or its organizational domain. */
  policyDomain?: string;
  record?: string;
  policy?: 'none' | 'quarantine' | 'reject';
  /** Policy that applies to this message (sp= when it came from the organizational domain). */
  effectivePolicy?: 'none' | 'quarantine' | 'reject';
  alignmentMode: { dkim: 'relaxed' | 'strict'; spf: 'relaxed' | 'strict' };
  /** SPF passed and its domain aligns with the From domain. */
  alignedSpf: boolean;
  /** At least one DKIM signature passed and its d= aligns with the From domain. */
  alignedDkim: boolean;
  pct?: number;
  disposition: 'none' | 'quarantine' | 'reject';
  explanation: string;
  errors: string[];
}

export type CheckName = 'spf' | 'dkim' | 'dmarc' | 'smime' | 'headers';

export interface Finding {
  check: CheckName;
  status: 'pass' | 'fail' | 'warn' | 'info';
  summary: string;
  detail?: string;
}

export interface AnalysisReport {
  from?: { name: string; address: string; domain: string };
  replyTo?: string;
  returnPath?: string;
  to: string[];
  subject?: string;
  date?: string;
  messageId?: string;
  senderIp?: string;
  spf: SpfResult;
  dkim: DkimResult[];
  dmarc: DmarcResult;
  smime: SmimeResult;
  findings: Finding[];
  verdict: Verdict;
  /** One-line conclusion plus the reasons that led to it. */
  summary: string[];
}
