import { parseCaaTextValue, type CaaRecord, type DnsResolverLike, type MxRecord } from "./dns-parser.js";
import { DEFAULT_USER_AGENT } from "./domain.js";

export const DEFAULT_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";
export const DEFAULT_MAX_DOH_RESPONSE_BYTES = 262_144;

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
  allowInsecureHttp?: boolean;
  maxResponseBytes?: number;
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

function validateDohEndpoint(endpoint: string, allowInsecureHttp: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch {
    throw new Error(`Invalid DoH endpoint URL: ${endpoint}`);
  }
  if (parsed.protocol === "https:") return endpoint;
  if (allowInsecureHttp && parsed.protocol === "http:") return endpoint;
  throw new Error(
    `DoH endpoint must use https: (got ${parsed.protocol}); pass allowInsecureHttp: true only for local tests`,
  );
}

async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const contentLength = res.headers?.get?.("content-length");
  if (contentLength) {
    const parsedLength = Number.parseInt(contentLength, 10);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      throw new Error(`DoH response exceeds maxResponseBytes (${parsedLength} > ${maxBytes})`);
    }
  }

  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel();
            throw new Error(`DoH response exceeds maxResponseBytes (${total} > ${maxBytes})`);
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    const combined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder().decode(combined);
  }

  const text = await res.text();
  const byteLength = new TextEncoder().encode(text).byteLength;
  if (byteLength > maxBytes) {
    throw new Error(`DoH response exceeds maxResponseBytes (${byteLength} > ${maxBytes})`);
  }
  return text;
}

export function createDohResolver(options: DohClientOptions = {}): DnsResolverLike {
  const endpoint = validateDohEndpoint(
    options.endpoint ?? DEFAULT_DOH_ENDPOINT,
    options.allowInsecureHttp ?? false,
  );
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5000;
  const userAgent = options.userAgent ?? DEFAULT_USER_AGENT;
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_DOH_RESPONSE_BYTES;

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
    const text = await readBoundedText(res, maxResponseBytes);
    const data = JSON.parse(text) as DohResponse;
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
