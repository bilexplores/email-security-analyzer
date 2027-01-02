/** email-security-analyzer: email authentication and S/MIME analysis with plain-language explanations. */

export { analyzeEmail, FixtureResolver, type AnalyzeOptions, type FixtureData } from './analyze.js';
export type {
  AnalysisReport,
  CertInfo,
  CheckName,
  DkimResult,
  DkimStatus,
  DmarcResult,
  DmarcStatus,
  Finding,
  SmimeResult,
  SmimeStatus,
  SpfResult,
  SpfStatus,
  Verdict,
} from './types.js';

export { NodeResolver, DnsTemporaryError, type MxRecord, type Resolver } from './dns/resolver.js';
export { organizationalDomain, isAligned } from './dns/org-domain.js';

export { parseMessage, parseAddressList, parseMimeEntity, extractTextBody, getHeader, type Header, type Mailbox, type MimePart, type ParsedMessage } from './raw/parse.js';

export { evaluateSpf, type SpfEvaluationOptions } from './spf/evaluate.js';
export { parseSpfRecord, selectSpfRecord, type SpfRecord, type Mechanism } from './spf/record.js';
export { verifyDkim, type DkimOptions } from './dkim/verify.js';
export { evaluateDmarc, type DmarcEvaluationOptions } from './dmarc/evaluate.js';
export { parseDmarcRecord, type DmarcRecord } from './dmarc/record.js';
export { verifySmime, buildChain, type ChainResult, type SmimeOptions } from './smime/verify.js';
export { canonicalizeBodyRelaxed, canonicalizeBodySimple, canonicalizeHeaderRelaxed, canonicalizeHeaderSimple } from './dkim/canonicalize.js';
