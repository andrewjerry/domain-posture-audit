import {
  DEFAULT_DKIM_SELECTORS,
  analyzeSpf,
  detectDkimSelectors,
  inferDnsHost,
  inferEmailProvider,
  parseDmarcRecords,
  parseMtaStsRecord,
  type CaaRecord,
  type DmarcAnalysis,
  type DnsResolverLike,
  type MtaStsAnalysis,
  type MxRecord,
  type SpfAnalysis,
} from "./dns-parser.js";
import { DEFAULT_DOH_ENDPOINT, createDohResolver } from "./doh.js";
import { DEFAULT_USER_AGENT, extractRegistrableApex, validatePublicDomain } from "./domain.js";
import { buildAuditFindings, type AuditFinding } from "./findings.js";
import { inspectHttp, type HttpInspectionResult } from "./http-hygiene.js";
import { lookupRdap, normalizeRegistrar, type RdapResult } from "./rdap.js";

export interface TlsAuditResult {
  valid: boolean;
  issuer: string | null;
  subject: string | null;
  sanNames: string[];
  sanValid: boolean | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  expiringSoon: boolean;
  protocol: string | null;
  cipher: string | null;
  error: string | null;
}

export interface AuditDomainOptions {
  resolver?: DnsResolverLike;
  dohEndpoint?: string;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  userAgent?: string;
  dkimSelectors?: readonly string[];
  includeRdap?: boolean;
  includeHttp?: boolean;
  tlsInspector?: (host: string, timeoutMs: number) => Promise<TlsAuditResult>;
  now?: Date;
}

export interface DnsAuditResult {
  domain: string;
  apexDomain: string;
  nameservers: string[];
  aRecords: string[];
  aaaaRecords: string[];
  wwwCnames: string[];
  mxRecords: MxRecord[];
  caaRecords: CaaRecord[];
  spf: SpfAnalysis;
  dmarc: DmarcAnalysis;
  mtaSts: MtaStsAnalysis;
  dkimSelectorsFound: string[];
  rdap: RdapResult;
  detectedRegistrar: string | null;
  dnsHost: string | null;
  detectedEmailProvider: string | null;
  http: HttpInspectionResult | null;
  tls: TlsAuditResult | null;
  findings: AuditFinding[];
  scannedAt: string;
}

async function safeResolve<T>(fn: () => Promise<T>, fallback: T): Promise<T> {
  try {
    return await fn();
  } catch {
    return fallback;
  }
}

export async function auditDomain(
  rawDomain: string,
  options: AuditDomainOptions = {},
): Promise<DnsAuditResult> {
  const domain = validatePublicDomain(rawDomain);
  if (!domain) {
    throw new Error(`Invalid or reserved domain: ${rawDomain}`);
  }

  const apexDomain = extractRegistrableApex(domain);
  const timeoutMs = options.timeoutMs ?? 5000;
  const userAgent = options.userAgent ?? DEFAULT_USER_AGENT;
  const fetchFn = options.fetchFn ?? fetch;
  const now = options.now ?? new Date();
  const resolver =
    options.resolver ??
    createDohResolver({
      endpoint: options.dohEndpoint ?? DEFAULT_DOH_ENDPOINT,
      fetchFn,
      timeoutMs,
      userAgent,
    });
  const selectors = options.dkimSelectors ?? DEFAULT_DKIM_SELECTORS;
  const includeRdap = options.includeRdap ?? true;
  const includeHttp = options.includeHttp ?? true;

  const [
    nameservers,
    aRecords,
    aaaaRecords,
    wwwCnames,
    mxRecords,
    txtChunks,
    dmarcChunks,
    mtaStsChunks,
    caaRecords,
    dkimResult,
  ] = await Promise.all([
    safeResolve(() => resolver.resolveNs(apexDomain), []),
    safeResolve(() => resolver.resolve4(domain), []),
    safeResolve(() => resolver.resolve6(domain), []),
    safeResolve(() => resolver.resolveCname(`www.${domain}`), []),
    safeResolve(() => resolver.resolveMx(domain), []),
    safeResolve(() => resolver.resolveTxt(domain), []),
    safeResolve(() => resolver.resolveTxt(`_dmarc.${domain}`), []),
    safeResolve(() => resolver.resolveTxt(`_mta-sts.${domain}`), []),
    resolver.resolveCaa
      ? safeResolve(() => resolver.resolveCaa!(domain), [])
      : Promise.resolve([]),
    detectDkimSelectors(domain, resolver, selectors),
  ]);

  const flatTxt = txtChunks.map((parts) => parts.join("").trim()).filter(Boolean);
  const flatDmarcTxt = dmarcChunks.map((parts) => parts.join("").trim()).filter(Boolean);
  const flatMtaStsTxt = mtaStsChunks.map((parts) => parts.join("").trim()).filter(Boolean);

  const txtResolver = async (target: string): Promise<string[]> => {
    const chunks = await safeResolve(() => resolver.resolveTxt(target), []);
    return chunks.map((parts) => parts.join("").trim()).filter(Boolean);
  };

  const [spf, rdap, http] = await Promise.all([
    analyzeSpf(domain, flatTxt, txtResolver),
    includeRdap
      ? lookupRdap(apexDomain, nameservers, { fetchFn, timeoutMs, userAgent, now })
      : Promise.resolve<RdapResult>({
          registrar: null,
          expirationDate: null,
          daysUntilExpiration: null,
          nameservers: [],
          status: [],
          nsMismatch: false,
          expiringSoon: false,
        }),
    includeHttp
      ? inspectHttp(domain, { fetchFn, timeoutMs, userAgent })
      : Promise.resolve(null),
  ]);

  const dmarc = parseDmarcRecords(flatDmarcTxt);
  const mtaSts = parseMtaStsRecord(flatMtaStsTxt);

  const tlsHost = (() => {
    if (http?.finalUrl?.startsWith("https://")) {
      try {
        return new URL(http.finalUrl).hostname;
      } catch {
        return domain;
      }
    }
    return domain;
  })();

  const tls =
    options.tlsInspector && (http === null || http.httpsSupported)
      ? await options.tlsInspector(tlsHost, timeoutMs)
      : null;

  const baseAudit: Omit<DnsAuditResult, "findings"> = {
    domain,
    apexDomain,
    nameservers: [...nameservers].sort(),
    aRecords: [...aRecords].sort(),
    aaaaRecords: [...aaaaRecords].sort(),
    wwwCnames: [...wwwCnames].sort(),
    mxRecords: [...mxRecords].sort(
      (a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange),
    ),
    caaRecords,
    spf,
    dmarc,
    mtaSts,
    dkimSelectorsFound: dkimResult.selectorsFound,
    rdap,
    detectedRegistrar: normalizeRegistrar(rdap.registrar, nameservers),
    dnsHost: inferDnsHost(nameservers),
    detectedEmailProvider: inferEmailProvider(mxRecords, spf.record, domain),
    http,
    tls,
    scannedAt: now.toISOString(),
  };

  return {
    ...baseAudit,
    findings: buildAuditFindings(baseAudit),
  };
}
