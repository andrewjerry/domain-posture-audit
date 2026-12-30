import { parseCaaTextValue, type CaaRecord, type DnsResolverLike, type MxRecord } from "./dns-parser.js";
import { DEFAULT_USER_AGENT } from "./domain.js";

export const DEFAULT_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";

export interface DohAnswer {
  name?: string;
  type?: number;
  TTL?: number;
  data?: string;
}

export interface DohResponse {
  Status?: number;
  Answer?: DohAnswer[];
}

export interface DohClientOptions {
  endpoint?: string;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  userAgent?: string;
}

export type DohRecordType = "NS" | "A" | "AAAA" | "CNAME" | "MX" | "TXT" | "CAA";

function stripTxtQuotes(raw: string): string {
  const trimmed = raw.trim();
  // DoH JSON returns quoted strings like `"part1" "part2"`.
  if (!trimmed.includes('"')) return trimmed;
  const parts: string[] = [];
  const re = /"((?:\\.|[^"\\])*)"/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(trimmed)) !== null) {
    parts.push((match[1] ?? "").replace(/\\"/g, '"').replace(/\\\\/g, "\\"));
  }
  if (parts.length > 0) return parts.join("");
  return trimmed.replace(/^"|"$/g, "");
}

function normalizeHost(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.$/, "");
}

export function createDohResolver(options: DohClientOptions = {}): DnsResolverLike {
  const endpoint = options.endpoint ?? DEFAULT_DOH_ENDPOINT;
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5000;
  const userAgent = options.userAgent ?? DEFAULT_USER_AGENT;

  async function query(name: string, type: DohRecordType): Promise<DohAnswer[]> {
    const separator = endpoint.includes("?") ? "&" : "?";
    const url = `${endpoint}${separator}name=${encodeURIComponent(name)}&type=${type}`;
    const res = await fetchFn(url, {
      method: "GET",
      headers: {
        Accept: "application/dns-json",
        "User-Agent": userAgent,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return [];
    const data = (await res.json()) as DohResponse;
    return Array.isArray(data.Answer) ? data.Answer : [];
  }

  return {
    async resolveNs(hostname: string): Promise<string[]> {
      const answers = await query(hostname, "NS");
      return answers
        .filter((a) => a.type === undefined || a.type === 2)
        .map((a) => normalizeHost(a.data ?? ""))
        .filter(Boolean);
    },

    async resolve4(hostname: string): Promise<string[]> {
      const answers = await query(hostname, "A");
      return answers
        .filter((a) => a.type === undefined || a.type === 1)
        .map((a) => (a.data ?? "").trim())
        .filter(Boolean);
    },

    async resolve6(hostname: string): Promise<string[]> {
      const answers = await query(hostname, "AAAA");
      return answers
        .filter((a) => a.type === undefined || a.type === 28)
        .map((a) => (a.data ?? "").trim())
        .filter(Boolean);
    },

    async resolveCname(hostname: string): Promise<string[]> {
      const answers = await query(hostname, "CNAME");
      return answers
        .filter((a) => a.type === undefined || a.type === 5)
        .map((a) => normalizeHost(a.data ?? ""))
        .filter(Boolean);
    },

    async resolveMx(hostname: string): Promise<MxRecord[]> {
      const answers = await query(hostname, "MX");
      const out: MxRecord[] = [];
      for (const a of answers) {
        if (a.type !== undefined && a.type !== 15) continue;
        const parts = (a.data ?? "").trim().split(/\s+/);
        if (parts.length >= 2) {
          const priority = Number.parseInt(parts[0] ?? "0", 10);
          const exchange = normalizeHost(parts[1] ?? "");
          if (exchange && Number.isFinite(priority)) {
            out.push({ priority, exchange });
          }
        }
      }
      return out;
    },

    async resolveTxt(hostname: string): Promise<string[][]> {
      const answers = await query(hostname, "TXT");
      return answers
        .filter((a) => a.type === undefined || a.type === 16)
        .map((a) => stripTxtQuotes(a.data ?? ""))
        .filter(Boolean)
        .map((text) => [text]);
    },

    async resolveCaa(hostname: string): Promise<CaaRecord[]> {
      const answers = await query(hostname, "CAA");
      const out: CaaRecord[] = [];
      for (const a of answers) {
        if (a.type !== undefined && a.type !== 257) continue;
        const parsed = parseCaaTextValue(a.data ?? "");
        if (parsed) out.push(parsed);
      }
      return out;
    },
  };
}
