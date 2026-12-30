import {
  DEFAULT_DKIM_SELECTORS,
  detectDkimSelectors,
  inferEmailProvider,
  isDmarcRecord,
  isSpfRecord,
  type CaaRecord,
  type DnsResolverLike,
  type MxRecord,
} from "./dns-parser.js";
import { createDohResolver } from "./doh.js";
import { validatePublicDomain } from "./domain.js";

export interface DnsSnapshotRecord {
  schemaVersion: 1;
  domain: string;
  capturedAt: string;
  records: {
    ns: string[];
    a: string[];
    aaaa: string[];
    cname: string[];
    wwwCname: string[];
    mx: MxRecord[];
    txt: string[];
    dmarcTxt: string[];
    mtaStsTxt: string[];
    caa: CaaRecord[];
    dkimRecords: Record<string, string[]>;
  };
  emailSummary: {
    provider: string | null;
    spfRecords: string[];
    dmarcRecords: string[];
    dkimSelectors: string[];
  };
}

export interface DnsCutoverCheck {
  id: string;
  severity: "pass" | "fail" | "warn" | "info";
  summary: string;
}

export interface DnsCutoverDiffResult {
  ok: boolean;
  emailRecordsPreserved: boolean;
  checks: DnsCutoverCheck[];
  webChanges: string[];
}

const VERIFICATION_TXT_PREFIXES = [
  "google-site-verification=",
  "ms=",
  "facebook-domain-verification=",
  "apple-domain-verification=",
  "openai-domain-verification=",
];

async function safeResolve<T>(fn: () => Promise<T>, fallback: T): Promise<T> {
  try {
    return await fn();
  } catch {
    return fallback;
  }
}

function normalizeTxtChunks(chunks: string[][]): string[] {
  return chunks
    .map((parts) => parts.join("").trim())
    .filter(Boolean)
    .sort();
}

export async function captureDnsSnapshot(
  rawDomain: string,
  opts?: {
    resolver?: DnsResolverLike;
    selectors?: readonly string[];
    now?: () => Date;
  },
): Promise<DnsSnapshotRecord> {
  const domain = validatePublicDomain(rawDomain);
  if (!domain) {
    throw new Error(`Invalid or reserved domain: ${rawDomain}`);
  }
  const resolver = opts?.resolver ?? createDohResolver();
  const selectors = opts?.selectors ?? DEFAULT_DKIM_SELECTORS;
  const capturedAt = (opts?.now ? opts.now() : new Date()).toISOString();

  const [
    nsRaw,
    aRaw,
    aaaaRaw,
    cnameRaw,
    wwwCnameRaw,
    mxRaw,
    txtRaw,
    dmarcRaw,
    mtaStsRaw,
    caaRaw,
    dkimResult,
  ] = await Promise.all([
    safeResolve(() => resolver.resolveNs(domain), []),
    safeResolve(() => resolver.resolve4(domain), []),
    safeResolve(() => resolver.resolve6(domain), []),
    safeResolve(() => resolver.resolveCname(domain), []),
    safeResolve(() => resolver.resolveCname(`www.${domain}`), []),
    safeResolve(() => resolver.resolveMx(domain), []),
    safeResolve(() => resolver.resolveTxt(domain), []),
    safeResolve(() => resolver.resolveTxt(`_dmarc.${domain}`), []),
    safeResolve(() => resolver.resolveTxt(`_mta-sts.${domain}`), []),
    resolver.resolveCaa ? safeResolve(() => resolver.resolveCaa!(domain), []) : Promise.resolve([]),
    detectDkimSelectors(domain, resolver, selectors),
  ]);

  const ns = nsRaw.map((s) => s.trim().toLowerCase().replace(/\.$/, "")).sort();
  const a = [...aRaw].sort();
  const aaaa = [...aaaaRaw].sort();
  const cname = cnameRaw.map((s) => s.trim().toLowerCase().replace(/\.$/, "")).sort();
  const wwwCname = wwwCnameRaw.map((s) => s.trim().toLowerCase().replace(/\.$/, "")).sort();
  const mx = mxRaw
    .map((r) => ({
      exchange: r.exchange.trim().toLowerCase().replace(/\.$/, ""),
      priority: r.priority,
    }))
    .sort((x, y) => x.priority - y.priority || x.exchange.localeCompare(y.exchange));
  const txt = normalizeTxtChunks(txtRaw);
  const dmarcTxt = normalizeTxtChunks(dmarcRaw);
  const mtaStsTxt = normalizeTxtChunks(mtaStsRaw);
  const caa = [...caaRaw].sort(
    (x, y) => x.tag.localeCompare(y.tag) || x.value.localeCompare(y.value) || x.flags - y.flags,
  );

  const spfRecords = txt.filter(isSpfRecord);
  const dmarcRecords = dmarcTxt.filter(isDmarcRecord);
  const provider = inferEmailProvider(mx, spfRecords[0] ?? null, domain);

  return {
    schemaVersion: 1,
    domain,
    capturedAt,
    records: {
      ns,
      a,
      aaaa,
      cname,
      wwwCname,
      mx,
      txt,
      dmarcTxt,
      mtaStsTxt,
      caa,
      dkimRecords: dkimResult.records,
    },
    emailSummary: {
      provider,
      spfRecords,
      dmarcRecords,
      dkimSelectors: dkimResult.selectorsFound,
    },
  };
}

function diffStringSet(label: string, before: string[], after: string[], changes: string[]): void {
  const beforeSet = new Set(before);
  const afterSet = new Set(after);
  for (const item of beforeSet) {
    if (!afterSet.has(item)) changes.push(`${label} removed: ${item}`);
  }
  for (const item of afterSet) {
    if (!beforeSet.has(item)) changes.push(`${label} added: ${item}`);
  }
}

export function diffDnsCutover(
  baseline: DnsSnapshotRecord,
  current: DnsSnapshotRecord,
): DnsCutoverDiffResult {
  const checks: DnsCutoverCheck[] = [];

  const currentMxKeys = new Set(
    current.records.mx.map((r) => `${r.priority}:${r.exchange.toLowerCase()}`),
  );
  const missingMx = baseline.records.mx.filter(
    (r) => !currentMxKeys.has(`${r.priority}:${r.exchange.toLowerCase()}`),
  );
  if (baseline.records.mx.length === 0) {
    checks.push({ id: "mx_preserved", severity: "info", summary: "No MX records in baseline" });
  } else if (missingMx.length > 0) {
    checks.push({
      id: "mx_preserved",
      severity: "fail",
      summary: `Missing/changed MX record(s): ${missingMx.map((r) => `${r.priority} ${r.exchange}`).join(", ")}`,
    });
  } else {
    checks.push({
      id: "mx_preserved",
      severity: "pass",
      summary: `All ${baseline.records.mx.length} MX record(s) preserved`,
    });
  }

  const currentSpf = new Set(current.emailSummary.spfRecords);
  const missingSpf = baseline.emailSummary.spfRecords.filter((s) => !currentSpf.has(s));
  const brokenSpfAdded = current.emailSummary.spfRecords.some(
    (s) => /(?:^|\s)\+?all(?:\s|$)/i.test(s),
  );
  if (brokenSpfAdded) {
    checks.push({
      id: "spf_preserved",
      severity: "fail",
      summary: "Current SPF record allows all senders (+all or unqualified all).",
    });
  } else if (baseline.emailSummary.spfRecords.length === 0) {
    checks.push({ id: "spf_preserved", severity: "info", summary: "No SPF record in baseline" });
  } else if (missingSpf.length > 0) {
    checks.push({
      id: "spf_preserved",
      severity: "fail",
      summary: `SPF record dropped or modified: ${missingSpf.join(" | ")}`,
    });
  } else {
    checks.push({ id: "spf_preserved", severity: "pass", summary: "SPF record preserved" });
  }

  const currentDmarc = new Set(current.emailSummary.dmarcRecords);
  const missingDmarc = baseline.emailSummary.dmarcRecords.filter((d) => !currentDmarc.has(d));
  if (baseline.emailSummary.dmarcRecords.length === 0) {
    checks.push({
      id: "dmarc_preserved",
      severity: "info",
      summary: "No DMARC record in baseline",
    });
  } else if (missingDmarc.length > 0) {
    checks.push({
      id: "dmarc_preserved",
      severity: "fail",
      summary: `DMARC record dropped or modified: ${missingDmarc.join(" | ")}`,
    });
  } else {
    checks.push({ id: "dmarc_preserved", severity: "pass", summary: "DMARC record preserved" });
  }

  const currentDkim = new Set(current.emailSummary.dkimSelectors);
  const missingDkim = baseline.emailSummary.dkimSelectors.filter((sel) => !currentDkim.has(sel));
  if (baseline.emailSummary.dkimSelectors.length === 0) {
    checks.push({
      id: "dkim_preserved",
      severity: "info",
      summary: "No DKIM selectors in baseline",
    });
  } else if (missingDkim.length > 0) {
    checks.push({
      id: "dkim_preserved",
      severity: "fail",
      summary: `DKIM selector(s) dropped: ${missingDkim.join(", ")}`,
    });
  } else {
    checks.push({
      id: "dkim_preserved",
      severity: "pass",
      summary: `All ${baseline.emailSummary.dkimSelectors.length} DKIM selector(s) preserved`,
    });
  }

  const baselineVerifications = baseline.records.txt.filter((t) =>
    VERIFICATION_TXT_PREFIXES.some((p) => t.toLowerCase().startsWith(p)),
  );
  const currentTxtSet = new Set(current.records.txt);
  const missingVerifications = baselineVerifications.filter((t) => !currentTxtSet.has(t));
  if (baselineVerifications.length === 0) {
    checks.push({
      id: "verification_txt_preserved",
      severity: "info",
      summary: "No domain-verification TXT records in baseline",
    });
  } else if (missingVerifications.length > 0) {
    checks.push({
      id: "verification_txt_preserved",
      severity: "fail",
      summary: `Domain-verification TXT dropped: ${missingVerifications.join(" | ")}`,
    });
  } else {
    checks.push({
      id: "verification_txt_preserved",
      severity: "pass",
      summary: `All ${baselineVerifications.length} verification TXT record(s) preserved`,
    });
  }

  const webChanges: string[] = [];
  diffStringSet("NS", baseline.records.ns, current.records.ns, webChanges);
  diffStringSet("A", baseline.records.a, current.records.a, webChanges);
  diffStringSet("AAAA", baseline.records.aaaa, current.records.aaaa, webChanges);
  diffStringSet("CNAME", baseline.records.cname, current.records.cname, webChanges);
  diffStringSet("www CNAME", baseline.records.wwwCname, current.records.wwwCname, webChanges);
  diffStringSet(
    "CAA",
    (baseline.records.caa ?? []).map((r) => `${r.flags} ${r.tag} ${r.value}`),
    (current.records.caa ?? []).map((r) => `${r.flags} ${r.tag} ${r.value}`),
    webChanges,
  );
  diffStringSet(
    "MTA-STS",
    baseline.records.mtaStsTxt ?? [],
    current.records.mtaStsTxt ?? [],
    webChanges,
  );

  const hasFail = checks.some((c) => c.severity === "fail");
  return {
    ok: !hasFail,
    emailRecordsPreserved: !hasFail,
    checks,
    webChanges,
  };
}

export function renderDnsCutoverMarkdown(diff: DnsCutoverDiffResult, domain: string): string {
  const lines = [
    `# DNS Cutover Verification — ${domain}`,
    "",
    `- **Status:** ${diff.ok ? "PASS (email & verification records preserved)" : "FAIL (email/verification regression detected)"}`,
    "",
    "## Email & Verification Checks",
  ];
  for (const c of diff.checks) {
    lines.push(`- **[${c.severity.toUpperCase()}] \`${c.id}\`:** ${c.summary}`);
  }
  if (diff.webChanges.length > 0) {
    lines.push("", "## Web / Nameserver / Policy Changes");
    for (const w of diff.webChanges) {
      lines.push(`- ${w}`);
    }
  }
  return lines.join("\n");
}
