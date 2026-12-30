export type DmarcPolicy = "none" | "quarantine" | "reject";

export interface MxRecord {
  exchange: string;
  priority: number;
}

export interface CaaRecord {
  flags: number;
  tag: string;
  value: string;
}

export interface DnsResolverLike {
  resolveNs: (hostname: string) => Promise<string[]>;
  resolve4: (hostname: string) => Promise<string[]>;
  resolve6: (hostname: string) => Promise<string[]>;
  resolveCname: (hostname: string) => Promise<string[]>;
  resolveMx: (hostname: string) => Promise<MxRecord[]>;
  resolveTxt: (hostname: string) => Promise<string[][]>;
  resolveCaa?: (hostname: string) => Promise<CaaRecord[]>;
}

export type TxtResolver = (domain: string) => Promise<string[]>;

export interface SpfAnalysis {
  record: string | null;
  recordCount: number;
  lookupCount: number | null;
  permerrorRisk: boolean;
  allQualifier: "+" | "-" | "~" | "?" | null;
  hasPtrMechanism: boolean;
  hasRedirect: boolean;
  maxDepthReached: boolean;
  cycleDetected: boolean;
}

export interface DmarcAnalysis {
  record: string | null;
  recordCount: number;
  valid: boolean;
  policy: DmarcPolicy | null;
  subdomainPolicy: DmarcPolicy | null;
  pct: number | null;
  rua: string[];
  ruf: string[];
  adkim: "r" | "s" | null;
  aspf: "r" | "s" | null;
  malformedTags: string[];
  duplicateTags: string[];
  errors: string[];
}

export interface MtaStsAnalysis {
  record: string | null;
  valid: boolean;
  id: string | null;
}

export const DEFAULT_DKIM_SELECTORS = [
  "google",
  "selector1",
  "selector2",
  "default",
  "s1",
  "s2",
  "k1",
  "resend",
  "dkim",
  "mail",
  "zmail",
  "m1",
  "fm1",
  "fm2",
  "fm3",
  "protonmail",
  "sig1",
] as const;

const DNS_HOST_PATTERNS: Array<[RegExp, string]> = [
  [/(?:^|\.)cloudflare\.com$/, "cloudflare"],
  [/(?:^|\.)domaincontrol\.com$/, "godaddy"],
  [/(?:^|\.)wixdns\.net$/, "wix"],
  [/(?:^|\.)(?:squarespacedns\.com|googledomains\.com)$/, "squarespace"],
  [/(?:^|\.)registrar-servers\.com$/, "namecheap"],
  [/(?:^|\.)porkbun\.com$/, "porkbun"],
  [/(?:^|\.)name\.com$/, "name_com"],
  [/(?:^|\.)cprapid\.com$/, "cpanel"],
  [/awsdns-/, "aws_route53"],
  [/(?:^|\.)worldnic\.com$|networksolutions/, "network_solutions"],
  [/(?:^|\.)digitalocean\.com$/, "digitalocean"],
  [/(?:^|\.)bluehost\.com$/, "bluehost"],
  [/(?:^|\.)hostgator\.com$/, "hostgator"],
  [/ui-dns\.|1and1\./, "ionos"],
  [/(?:^|\.)linode\.com$/, "linode"],
  [/(?:^|\.)azure-dns\.(?:com|net|org|info)$/, "azure_dns"],
  [/(?:^|\.)dreamhost\.com$/, "dreamhost"],
  [/(?:^|\.)(?:siteground\.net|siteground\.com|sgded\.com)$/, "siteground"],
  [/(?:^|\.)(?:dns-parking\.com|hostinger\.com)$/, "hostinger"],
  [/(?:^|\.)spaceship\.net$/, "spaceship"],
  [/(?:^|\.)one\.com$/, "one_com"],
  // Generic NS1 fallback last so more specific providers match first.
  [/(?:^|\.)nsone\.net$/, "ns1"],
];

const MX_HOST_PATTERNS: Array<[RegExp, string]> = [
  [/(?:^|\.)(?:google\.com|googlemail\.com)$/, "google_workspace"],
  [/(?:^|\.)(?:outlook\.com|protection\.outlook\.com)$/, "microsoft_365"],
  [/(?:^|\.)ppe-hosted\.com$/, "proofpoint_essentials"],
  [/(?:^|\.)pphosted\.com$/, "proofpoint"],
  [/(?:^|\.)mimecast\.com$/, "mimecast"],
  [/(?:^|\.)barracudanetworks\.com$/, "barracuda"],
  [/(?:^|\.)(?:zoho\.com|zoho\.eu|zoho\.in|zohomail\.com)$/, "zoho"],
  [/(?:^|\.)emailsrvr\.com$/, "rackspace_email"],
  [/(?:^|\.)(?:protonmail\.ch|proton\.ch)$/, "proton"],
  [/(?:^|\.)messagingengine\.com$/, "fastmail"],
  [/(?:^|\.)privateemail\.com$/, "namecheap_privateemail"],
  [/(?:^|\.)(?:ionos\.com|perfora\.net)$/, "ionos"],
  [/(?:^|\.)titan\.email$/, "titan"],
  [/(?:^|\.)secureserver\.net$/, "godaddy_email"],
  [/(?:^|\.)iphmx\.com$/, "cisco_ironport"],
  [/(?:^|\.)mailspamprotection\.com$/, "siteground_mail"],
  [/(?:^|\.)one\.com$/, "one_com_mail"],
];

export function inferDnsHost(ns: string[]): string | null {
  const cleaned = ns.map((raw) => raw.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean);
  for (const [pattern, canonical] of DNS_HOST_PATTERNS) {
    if (cleaned.some((host) => pattern.test(host))) return canonical;
  }
  return null;
}

export function inferEmailProvider(
  mx: Array<{ exchange: string }>,
  spf: string | null,
  domain?: string,
): string | null {
  const exchanges = mx
    .map((m) => m.exchange.trim().toLowerCase().replace(/\.$/, ""))
    .filter(Boolean);

  for (const ex of exchanges) {
    for (const [pattern, provider] of MX_HOST_PATTERNS) {
      if (pattern.test(ex)) return provider;
    }
  }

  if (domain) {
    const clean = domain.trim().toLowerCase().replace(/\.$/, "");
    if (clean && exchanges.some((ex) => ex === clean || ex.endsWith(`.${clean}`))) {
      return "self_hosted";
    }
  }

  if (exchanges.length > 0) return "unknown_mx";

  const spfLower = (spf ?? "").toLowerCase();
  if (spfLower.includes("secureserver.net")) return "godaddy_email";
  if (spfLower.includes("emailsrvr.com")) return "rackspace_email";

  return null;
}

export function isSpfRecord(txt: string): boolean {
  const trimmed = txt.trim().toLowerCase();
  return trimmed === "v=spf1" || trimmed.startsWith("v=spf1 ");
}

export function isDmarcRecord(txt: string): boolean {
  return /^v=dmarc1(?:\s*;|\s*$)/i.test(txt.trim());
}

export function parseDmarcPolicy(dmarcRecord: string | null): DmarcPolicy | null {
  if (!dmarcRecord) return null;
  const match = /(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b/i.exec(dmarcRecord);
  if (!match?.[1]) return null;
  const policy = match[1].toLowerCase();
  if (policy === "none" || policy === "quarantine" || policy === "reject") {
    return policy;
  }
  return null;
}

const KNOWN_DMARC_TAGS = new Set([
  "v",
  "p",
  "sp",
  "pct",
  "rua",
  "ruf",
  "adkim",
  "aspf",
  "fo",
  "rf",
  "ri",
]);

function parseMailtoList(value: string): string[] {
  return value
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

export function parseDmarcRecords(txtRecords: string[]): DmarcAnalysis {
  const dmarcRecords = txtRecords.map((t) => t.trim()).filter(isDmarcRecord);
  if (dmarcRecords.length === 0) {
    return {
      record: null,
      recordCount: 0,
      valid: false,
      policy: null,
      subdomainPolicy: null,
      pct: null,
      rua: [],
      ruf: [],
      adkim: null,
      aspf: null,
      malformedTags: [],
      duplicateTags: [],
      errors: [],
    };
  }

  const record = dmarcRecords[0] ?? "";
  const seenTags = new Set<string>();
  const duplicateTags: string[] = [];
  const malformedTags: string[] = [];
  const errors: string[] = [];

  let policy: DmarcPolicy | null = null;
  let subdomainPolicy: DmarcPolicy | null = null;
  let pct: number | null = null;
  let rua: string[] = [];
  let ruf: string[] = [];
  let adkim: "r" | "s" | null = null;
  let aspf: "r" | "s" | null = null;

  if (dmarcRecords.length > 1) {
    errors.push(`Multiple DMARC records found (${dmarcRecords.length}); only 1 is allowed.`);
  }

  const parts = record.split(";");
  for (let i = 0; i < parts.length; i++) {
    const rawPart = (parts[i] ?? "").trim();
    if (!rawPart) continue;
    const eqIdx = rawPart.indexOf("=");
    if (eqIdx <= 0) {
      malformedTags.push(rawPart);
      continue;
    }
    const key = rawPart.slice(0, eqIdx).trim().toLowerCase();
    const val = rawPart.slice(eqIdx + 1).trim();

    if (!KNOWN_DMARC_TAGS.has(key) || !val) {
      malformedTags.push(rawPart);
      continue;
    }
    if (seenTags.has(key)) {
      duplicateTags.push(key);
      continue;
    }
    seenTags.add(key);

    if (i === 0 && (key !== "v" || val !== "DMARC1")) {
      errors.push("DMARC record must start with v=DMARC1.");
    }

    switch (key) {
      case "p": {
        const lower = val.toLowerCase();
        if (lower === "none" || lower === "quarantine" || lower === "reject") {
          policy = lower;
        } else {
          malformedTags.push(rawPart);
          errors.push(`Invalid DMARC p= policy: ${val}`);
        }
        break;
      }
      case "sp": {
        const lower = val.toLowerCase();
        if (lower === "none" || lower === "quarantine" || lower === "reject") {
          subdomainPolicy = lower;
        } else {
          malformedTags.push(rawPart);
          errors.push(`Invalid DMARC sp= policy: ${val}`);
        }
        break;
      }
      case "pct": {
        if (/^\d{1,3}$/.test(val)) {
          const parsed = Number.parseInt(val, 10);
          if (parsed >= 0 && parsed <= 100) {
            pct = parsed;
          } else {
            malformedTags.push(rawPart);
            errors.push(`DMARC pct= out of range (0-100): ${val}`);
          }
        } else {
          malformedTags.push(rawPart);
          errors.push(`Invalid DMARC pct= value: ${val}`);
        }
        break;
      }
      case "rua": {
        const uris = parseMailtoList(val);
        if (uris.length === 0 || uris.some((u) => !/^mailto:/i.test(u))) {
          malformedTags.push(rawPart);
          errors.push("DMARC rua= entries must use mailto: URIs.");
        } else {
          rua = uris;
        }
        break;
      }
      case "ruf": {
        const uris = parseMailtoList(val);
        if (uris.length === 0 || uris.some((u) => !/^mailto:/i.test(u))) {
          malformedTags.push(rawPart);
          errors.push("DMARC ruf= entries must use mailto: URIs.");
        } else {
          ruf = uris;
        }
        break;
      }
      case "adkim": {
        const lower = val.toLowerCase();
        if (lower === "r" || lower === "s") adkim = lower;
        else malformedTags.push(rawPart);
        break;
      }
      case "aspf": {
        const lower = val.toLowerCase();
        if (lower === "r" || lower === "s") aspf = lower;
        else malformedTags.push(rawPart);
        break;
      }
      default:
        break;
    }
  }

  if (!policy) {
    errors.push("DMARC record is missing a valid p= policy tag.");
  }
  if (duplicateTags.length > 0) {
    errors.push(`Duplicate DMARC tag(s): ${duplicateTags.join(", ")}`);
  }

  return {
    record,
    recordCount: dmarcRecords.length,
    valid: errors.length === 0 && malformedTags.length === 0 && dmarcRecords.length === 1,
    policy,
    subdomainPolicy,
    pct,
    rua,
    ruf,
    adkim,
    aspf,
    malformedTags,
    duplicateTags,
    errors,
  };
}

export function parseMtaStsRecord(txtRecords: string[]): MtaStsAnalysis {
  const match = txtRecords
    .map((t) => t.trim())
    .find((t) => /^v=stsv1(?:\s*;|\s*$)/i.test(t));
  if (!match) {
    return { record: null, valid: false, id: null };
  }
  const idMatch = /(?:^|;)\s*id\s*=\s*([a-zA-Z0-9]{1,32})\s*(?:;|$)/i.exec(match);
  return {
    record: match,
    valid: Boolean(idMatch?.[1]),
    id: idMatch?.[1] ?? null,
  };
}

export function parseCaaTextValue(raw: string): CaaRecord | null {
  const match = /^(\d{1,3})\s+([a-zA-Z0-9]+)\s+"?([^"]*)"?$/.exec(raw.trim());
  if (!match?.[1] || !match[2]) return null;
  const flags = Number.parseInt(match[1], 10);
  if (!Number.isFinite(flags) || flags < 0 || flags > 255) return null;
  return {
    flags,
    tag: match[2].toLowerCase(),
    value: (match[3] ?? "").trim(),
  };
}

/**
 * Count DNS-querying mechanisms across nested SPF `include:` and `redirect=` targets.
 * Per RFC 7208 §4.6.4, exceeding 10 lookups yields a permerror.
 */
export async function countSpfLookups(
  domain: string,
  spfRecord: string | null,
  resolveTxt: TxtResolver,
  options?: { maxDepth?: number; maxCount?: number },
): Promise<number | null> {
  if (!spfRecord) return null;
  const result = await analyzeSpf(domain, [spfRecord], resolveTxt, options);
  return result.lookupCount;
}

export async function analyzeSpf(
  domain: string,
  txtRecords: string[],
  resolveTxt: TxtResolver,
  options?: { maxDepth?: number; maxCount?: number },
): Promise<SpfAnalysis> {
  const spfRecords = txtRecords.map((t) => t.trim()).filter(isSpfRecord);
  if (spfRecords.length === 0) {
    return {
      record: null,
      recordCount: 0,
      lookupCount: null,
      permerrorRisk: false,
      allQualifier: null,
      hasPtrMechanism: false,
      hasRedirect: false,
      maxDepthReached: false,
      cycleDetected: false,
    };
  }

  const record = spfRecords[0] ?? "";
  const maxDepth = options?.maxDepth ?? 6;
  const maxCount = options?.maxCount ?? 20;
  const visited = new Set<string>([domain.toLowerCase()]);

  let total = 0;
  let allQualifier: "+" | "-" | "~" | "?" | null = null;
  let hasPtrMechanism = false;
  let hasRedirect = false;
  let maxDepthReached = false;
  let cycleDetected = false;

  async function walk(current: string, depth: number, isRoot: boolean): Promise<void> {
    if (depth > maxDepth) {
      maxDepthReached = true;
      return;
    }
    if (total >= maxCount) return;

    const tokens = current.trim().split(/\s+/);
    for (const rawToken of tokens) {
      if (total >= maxCount) break;
      const qualifierMatch = /^([+\-~?])(.+)$/.exec(rawToken);
      const qualifier = qualifierMatch?.[1] as "+" | "-" | "~" | "?" | undefined;
      const body = (qualifierMatch?.[2] ?? rawToken).toLowerCase();

      if (body === "v=spf1" || !body) continue;

      if (isRoot && body === "all") {
        // Unqualified `all` is equivalent to `+all` per RFC 7208 §5.1.
        allQualifier = qualifier ?? "+";
        continue;
      }

      if (body.startsWith("include:")) {
        total += 1;
        const target = body.slice("include:".length).trim().replace(/\.$/, "");
        if (!target) continue;
        if (visited.has(target)) {
          cycleDetected = true;
          continue;
        }
        visited.add(target);
        const txts = await resolveTxt(target).catch(() => [] as string[]);
        const nested = txts.map((t) => t.trim()).find(isSpfRecord);
        if (nested) await walk(nested, depth + 1, false);
      } else if (body.startsWith("redirect=")) {
        if (isRoot) hasRedirect = true;
        total += 1;
        const target = body.slice("redirect=".length).trim().replace(/\.$/, "");
        if (!target) continue;
        if (visited.has(target)) {
          cycleDetected = true;
          continue;
        }
        visited.add(target);
        const txts = await resolveTxt(target).catch(() => [] as string[]);
        const nested = txts.map((t) => t.trim()).find(isSpfRecord);
        if (nested) await walk(nested, depth + 1, false);
      } else if (
        body === "a" ||
        body.startsWith("a:") ||
        body.startsWith("a/") ||
        body === "mx" ||
        body.startsWith("mx:") ||
        body.startsWith("mx/") ||
        body.startsWith("exists:")
      ) {
        total += 1;
      } else if (body === "ptr" || body.startsWith("ptr:")) {
        hasPtrMechanism = true;
        total += 1;
      }
    }
  }

  await walk(record, 0, true);

  return {
    record,
    recordCount: spfRecords.length,
    lookupCount: total,
    permerrorRisk: spfRecords.length > 1 || total > 10 || cycleDetected,
    allQualifier,
    hasPtrMechanism,
    hasRedirect,
    maxDepthReached,
    cycleDetected,
  };
}

export async function detectDkimSelectors(
  domain: string,
  resolver: Pick<DnsResolverLike, "resolveTxt" | "resolveCname">,
  selectors: readonly string[] = DEFAULT_DKIM_SELECTORS,
): Promise<{ selectorsFound: string[]; records: Record<string, string[]> }> {
  const results = await Promise.all(
    selectors.map(async (sel) => {
      const host = `${sel}._domainkey.${domain}`;
      const txtChunks = await resolver.resolveTxt(host).catch(() => [] as string[][]);
      const flattened = txtChunks
        .map((parts) => parts.join("").trim())
        .filter(Boolean)
        .sort();
      if (flattened.length > 0) {
        return { sel, found: true, records: flattened };
      }
      const cnames = await resolver.resolveCname(host).catch(() => [] as string[]);
      const normalizedCnames = cnames.map((c) => c.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean);
      if (normalizedCnames.length > 0) {
        return { sel, found: true, records: normalizedCnames.map((c) => `CNAME:${c}`) };
      }
      return { sel, found: false, records: [] as string[] };
    }),
  );

  const selectorsFound: string[] = [];
  const records: Record<string, string[]> = {};
  for (const r of results) {
    if (r.found) {
      selectorsFound.push(r.sel);
      records[r.sel] = r.records;
    }
  }
  selectorsFound.sort();
  return { selectorsFound, records };
}
