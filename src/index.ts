export {
  DEFAULT_USER_AGENT,
  extractRegistrableApex,
  normalizeDomain,
  validatePublicDomain,
} from "./domain.js";

export {
  DEFAULT_DKIM_SELECTORS,
  analyzeSpf,
  countSpfLookups,
  detectDkimSelectors,
  inferDnsHost,
  inferEmailProvider,
  isDmarcRecord,
  isSpfRecord,
  parseCaaTextValue,
  parseDmarcPolicy,
  parseDmarcRecords,
  parseMtaStsRecord,
  type CaaRecord,
  type DmarcAnalysis,
  type DmarcPolicy,
  type DnsResolverLike,
  type MtaStsAnalysis,
  type MxRecord,
  type SpfAnalysis,
  type TxtResolver,
} from "./dns-parser.js";

export {
  DEFAULT_DOH_ENDPOINT,
  createDohResolver,
  type DohAnswer,
  type DohClientOptions,
  type DohRecordType,
  type DohResponse,
} from "./doh.js";

export {
  hasRdapNsMismatch,
  isDateWithinDays,
  lookupRdap,
  normalizeRegistrar,
  type RdapClientOptions,
  type RdapResult,
} from "./rdap.js";

export {
  analyzeCspHeader,
  analyzeHstsHeader,
  analyzeSecurityHeaders,
  detectEolSoftware,
  detectMixedContentUrls,
  followRedirectChain,
  inspectHttp,
  parseHstsMaxAge,
  type CspAnalysis,
  type HstsAnalysis,
  type HttpInspectOptions,
  type HttpInspectionResult,
  type RedirectChainResult,
  type SecurityHeadersAnalysis,
} from "./http-hygiene.js";

export {
  captureDnsSnapshot,
  diffDnsCutover,
  renderDnsCutoverMarkdown,
  type DnsCutoverCheck,
  type DnsCutoverDiffResult,
  type DnsSnapshotRecord,
} from "./snapshot.js";

export {
  SEVERITY_RANK,
  buildAuditFindings,
  isFindingSeverity,
  meetsFailThreshold,
  type AuditFinding,
  type FindingCategory,
  type FindingSeverity,
} from "./findings.js";

export {
  auditDomain,
  type AuditDomainOptions,
  type DnsAuditResult,
  type TlsAuditResult,
} from "./audit.js";
