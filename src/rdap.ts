import { inferDnsHost } from "./dns-parser.js";
import { DEFAULT_USER_AGENT } from "./domain.js";

export interface RdapResult {
  registrar: string | null;
  expirationDate: string | null;
  daysUntilExpiration: number | null;
  nameservers: string[];
  status: string[];
  nsMismatch: boolean;
  expiringSoon: boolean;
}

export interface RdapClientOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  userAgent?: string;
  now?: Date;
  bootstrapUrl?: string;
  useBootstrap?: boolean;
  expiringSoonDays?: number;
}

const FALLBACK_RDAP_SERVERS: Record<string, string> = {
  com: "https://rdap.verisign.com/com/v1/",
  net: "https://rdap.verisign.com/net/v1/",
  org: "https://rdap.publicinterestregistry.org/rdap/",
  io: "https://rdap.identitydigital.services/rdap/",
  co: "https://rdap.registry.co/rdap/",
  us: "https://rdap.nic.us/",
  biz: "https://rdap.nic.biz/",
  info: "https://rdap.identitydigital.services/rdap/",
  me: "https://rdap.identitydigital.services/rdap/",
  dev: "https://rdap.nic.google/",
  app: "https://rdap.nic.google/",
};

const REGISTRAR_PATTERNS: Array<[RegExp, string]> = [
  [/godaddy/i, "godaddy"],
  [/squarespace|google\s*domains|google\s*llc/i, "squarespace"],
  [/\bwix\.com\b|\bwix\b/i, "wix"],
  [/cloudflare/i, "cloudflare"],
  [/namecheap/i, "namecheap"],
  [/porkbun/i, "porkbun"],
  [/network\s*solutions/i, "network_solutions"],
  [/publicdomainregistry|\bpdr\b/i, "pdr"],
  [/tucows/i, "tucows"],
  [/\benom\b/i, "enom"],
  [/ionos|1&1/i, "ionos"],
  [/bluehost/i, "bluehost"],
  [/hostgator/i, "hostgator"],
  [/\bhover\b/i, "hover"],
  [/dreamhost/i, "dreamhost"],
  [/amazon\s*registrar|route\s*53/i, "aws_route53"],
  [/markmonitor/i, "markmonitor"],
  [/gandi/i, "gandi"],
  [/dynadot/i, "dynadot"],
  [/name\.com/i, "name_com"],
  [/spaceship/i, "spaceship"],
  [/\bone\.com\b/i, "one_com"],
  [/siteground/i, "siteground"],
  [/hostinger/i, "hostinger"],
];

export function normalizeRegistrar(
  rdapRegistrar: string | null,
  nameservers: string[],
): string | null {
  if (rdapRegistrar && rdapRegistrar.trim()) {
    const raw = rdapRegistrar.trim();
    for (const [pattern, canonical] of REGISTRAR_PATTERNS) {
      if (pattern.test(raw)) return canonical;
    }
    return raw;
  }
  return inferDnsHost(nameservers);
}

export function hasRdapNsMismatch(liveNs: string[], rdapNs: string[]): boolean {
  if (liveNs.length === 0 || rdapNs.length === 0) return false;
  const liveSet = new Set(liveNs.map((n) => n.trim().toLowerCase().replace(/\.$/, "")));
  const rdapSet = new Set(rdapNs.map((n) => n.trim().toLowerCase().replace(/\.$/, "")));
  for (const ns of liveSet) {
    if (!rdapSet.has(ns)) return true;
  }
  for (const ns of rdapSet) {
    if (!liveSet.has(ns)) return true;
  }
  return false;
}

export function isDateWithinDays(
  isoDate: string | null,
  days: number,
  nowMs = Date.now(),
): boolean {
  if (!isoDate) return false;
  const targetMs = Date.parse(isoDate);
  if (!Number.isFinite(targetMs)) return false;
  return targetMs - nowMs <= days * 86_400_000;
}

let cachedBootstrap: Map<string, string> | null = null;

async function fetchBootstrap(
  bootstrapUrl: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  userAgent: string,
): Promise<Map<string, string>> {
  const map = new Map<string, string>(Object.entries(FALLBACK_RDAP_SERVERS));
  try {
    const res = await fetchFn(bootstrapUrl, {
      headers: {
        Accept: "application/json",
        "User-Agent": userAgent,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return map;
    const data = (await res.json()) as { services?: Array<[string[], string[]]> };
    for (const [tlds, urls] of data.services ?? []) {
      const base = urls[0];
      if (!base) continue;
      const normalized = base.endsWith("/") ? base : `${base}/`;
      for (const tld of tlds) {
        map.set(tld.toLowerCase(), normalized);
      }
    }
  } catch {
    // Keep fallback map populated.
  }
  return map;
}

export async function lookupRdap(
  domain: string,
  liveNameservers: string[] = [],
  options: RdapClientOptions = {},
): Promise<RdapResult> {
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5000;
  const userAgent = options.userAgent ?? DEFAULT_USER_AGENT;
  const now = options.now ?? new Date();
  const expiringSoonDays = options.expiringSoonDays ?? 60;
  const useBootstrap = options.useBootstrap ?? true;

  const empty: RdapResult = {
    registrar: null,
    expirationDate: null,
    daysUntilExpiration: null,
    nameservers: [],
    status: [],
    nsMismatch: false,
    expiringSoon: false,
  };

  const tld = domain.split(".").pop()?.toLowerCase();
  if (!tld) return empty;

  let servers: Map<string, string>;
  if (options.fetchFn || !useBootstrap) {
    servers = new Map<string, string>(Object.entries(FALLBACK_RDAP_SERVERS));
    if (options.bootstrapUrl && useBootstrap) {
      servers = await fetchBootstrap(options.bootstrapUrl, fetchFn, timeoutMs, userAgent);
    }
  } else {
    if (!cachedBootstrap) {
      cachedBootstrap = await fetchBootstrap(
        options.bootstrapUrl ?? "https://data.iana.org/rdap/dns.json",
        fetchFn,
        timeoutMs,
        userAgent,
      );
    }
    servers = cachedBootstrap;
  }

  const base = servers.get(tld);
  if (!base) return empty;

  try {
    const res = await fetchFn(`${base}domain/${encodeURIComponent(domain)}`, {
      headers: {
        Accept: "application/rdap+json",
        "User-Agent": userAgent,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return empty;

    const data = (await res.json()) as {
      entities?: Array<{
        roles?: string[];
        vcardArray?: [string, Array<[string, unknown, string, string]>];
      }>;
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      nameservers?: Array<{ ldhName?: string }>;
      status?: string[];
    };

    const registrarEntity = data.entities?.find((e) => e.roles?.includes("registrar"));
    const fn = registrarEntity?.vcardArray?.[1]?.find((entry) => entry[0] === "fn")?.[3];
    const registrar = typeof fn === "string" && fn.trim() ? fn.trim() : null;
    const expirationDate =
      data.events?.find((e) => e.eventAction === "expiration")?.eventDate ?? null;
    const expirationMs = expirationDate ? Date.parse(expirationDate) : Number.NaN;
    const daysUntilExpiration = Number.isFinite(expirationMs)
      ? Math.floor((expirationMs - now.getTime()) / 86_400_000)
      : null;
    const nameservers = (data.nameservers ?? [])
      .map((n) => n.ldhName?.trim().toLowerCase().replace(/\.$/, ""))
      .filter((n): n is string => Boolean(n))
      .sort();
    const status = Array.isArray(data.status) ? data.status : [];

    return {
      registrar,
      expirationDate,
      daysUntilExpiration,
      nameservers,
      status,
      nsMismatch: hasRdapNsMismatch(liveNameservers, nameservers),
      expiringSoon: isDateWithinDays(expirationDate, expiringSoonDays, now.getTime()),
    };
  } catch {
    return empty;
  }
}
