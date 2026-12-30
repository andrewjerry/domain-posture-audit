import { DEFAULT_USER_AGENT, validatePublicDomain } from "./domain.js";

export interface HstsAnalysis {
  present: boolean;
  maxAge: number | null;
  includeSubDomains: boolean;
  preload: boolean;
  enabled: boolean;
  weak: boolean;
}

export interface CspAnalysis {
  present: boolean;
  weak: boolean;
  issues: string[];
}

export interface SecurityHeadersAnalysis {
  hsts: HstsAnalysis;
  csp: CspAnalysis;
  xContentTypeOptions: string | null;
  xFrameOptions: string | null;
  referrerPolicy: string | null;
  permissionsPolicy: string | null;
  exposedSoftware: string[];
  eolSoftwareWarnings: string[];
  missingHeaders: string[];
}

export interface RedirectChainResult {
  startUrl: string;
  finalUrl: string | null;
  finalStatus: number | null;
  chain: Array<{ url: string; status: number; location: string | null }>;
  redirectsToHttps: boolean;
  redirectLoop: boolean;
  httpsDowngrade: boolean;
  blockedUnsafeRedirect: boolean;
  error: string | null;
}

export interface HttpInspectionResult {
  reachable: boolean;
  httpStatus: number | null;
  finalUrl: string | null;
  httpsSupported: boolean;
  httpRedirect: RedirectChainResult;
  httpsRedirect: RedirectChainResult | null;
  headers: Record<string, string>;
  securityHeaders: SecurityHeadersAnalysis;
  mixedContentUrls: string[];
}

export interface HttpInspectOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  userAgent?: string;
  maxRedirects?: number;
  maxHtmlBytes?: number;
}

const CAPTURED_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-content-type-options",
  "x-frame-options",
  "referrer-policy",
  "permissions-policy",
  "server",
  "x-powered-by",
  "x-generator",
] as const;

const MIN_RECOMMENDED_HSTS_SECONDS = 15_552_000; // 180 days
const IGNORED_HTTP_NAMESPACES = ["w3.org", "schema.org", "gmpg.org", "ogp.me", "xmlns"];

export function parseHstsMaxAge(header: string | null): number | null {
  if (!header) return null;
  const match = /\bmax-age\s*=\s*(\d+)/i.exec(header);
  if (!match?.[1]) return null;
  const value = Number.parseInt(match[1], 10);
  return Number.isFinite(value) ? value : null;
}

export function analyzeHstsHeader(header: string | null): HstsAnalysis {
  if (!header || !header.trim()) {
    return {
      present: false,
      maxAge: null,
      includeSubDomains: false,
      preload: false,
      enabled: false,
      weak: true,
    };
  }
  const maxAge = parseHstsMaxAge(header);
  const includeSubDomains = /\bincludeSubDomains\b/i.test(header);
  const preload = /\bpreload\b/i.test(header);
  const enabled = maxAge !== null && maxAge > 0;
  const weak = !enabled || maxAge < MIN_RECOMMENDED_HSTS_SECONDS;
  return { present: true, maxAge, includeSubDomains, preload, enabled, weak };
}

export function analyzeCspHeader(header: string | null): CspAnalysis {
  if (!header || !header.trim()) {
    return { present: false, weak: true, issues: ["missing"] };
  }

  const directives = new Map<string, string>();
  for (const rawDirective of header.split(";")) {
    const trimmed = rawDirective.trim();
    if (!trimmed) continue;
    const spaceIdx = trimmed.indexOf(" ");
    const name = (spaceIdx === -1 ? trimmed : trimmed.slice(0, spaceIdx)).toLowerCase();
    const value = spaceIdx === -1 ? "" : trimmed.slice(spaceIdx + 1).trim();
    directives.set(name, value);
  }

  const issues: string[] = [];
  const defaultSrc = directives.get("default-src") ?? "";
  const scriptSrc = directives.get("script-src") ?? defaultSrc;
  const objectSrc = directives.get("object-src") ?? defaultSrc;
  const frameAncestors = directives.get("frame-ancestors");

  if (!directives.has("default-src") && !directives.has("script-src")) {
    issues.push("missing_default_or_script_src");
  }
  if (/'unsafe-inline'/i.test(scriptSrc)) {
    issues.push("script_unsafe_inline");
  }
  if (/'unsafe-eval'/i.test(scriptSrc)) {
    issues.push("script_unsafe_eval");
  }
  if (/(?:^|\s)\*(?:\s|$)/.test(scriptSrc)) {
    issues.push("script_wildcard");
  }
  if (/\bhttp:/i.test(scriptSrc)) {
    issues.push("script_insecure_http");
  }
  if (!objectSrc || !/'none'/i.test(objectSrc)) {
    issues.push("object_src_not_none");
  }
  if (!frameAncestors) {
    issues.push("missing_frame_ancestors");
  }

  return {
    present: true,
    weak: issues.length > 0,
    issues,
  };
}

export function detectEolSoftware(exposed: string[]): string[] {
  const warnings: string[] = [];
  for (const item of exposed) {
    const php = /php\/(\d+)\.(\d+)/i.exec(item);
    if (php) {
      const major = Number(php[1]);
      const minor = Number(php[2]);
      if (major < 8 || (major === 8 && minor < 2)) {
        warnings.push(`${item} (EOL)`);
      }
    }
    const wp = /wordpress\s+(\d+)/i.exec(item);
    if (wp && Number(wp[1]) < 6) warnings.push(`${item} (EOL)`);
    const drupal = /drupal\s+(\d+)/i.exec(item);
    if (drupal && Number(drupal[1]) < 10) warnings.push(`${item} (EOL)`);
    const joomla = /joomla!?\s+(\d+)/i.exec(item);
    if (joomla && Number(joomla[1]) < 4) warnings.push(`${item} (EOL)`);
    const iis = /microsoft-iis\/(\d+)/i.exec(item);
    if (iis && Number(iis[1]) < 10) warnings.push(`${item} (EOL)`);
  }
  return Array.from(new Set(warnings));
}

export function detectMixedContentUrls(html: string, finalUrl: string | null): string[] {
  if (!finalUrl || !finalUrl.startsWith("https://")) return [];
  const found = new Set<string>();
  const matches = html.matchAll(/(?:src|href)=["'](http:\/\/[^"'\s>]+)["']/gi);
  for (const match of matches) {
    const url = match[1];
    if (!url) continue;
    const lower = url.toLowerCase();
    if (IGNORED_HTTP_NAMESPACES.some((ns) => lower.includes(ns))) continue;
    const fullAttr = match[0].toLowerCase();
    if (fullAttr.startsWith("href=")) {
      const idx = match.index ?? 0;
      const context = html.slice(Math.max(0, idx - 80), idx + match[0].length + 40).toLowerCase();
      if (
        !context.includes("stylesheet") &&
        !context.includes("icon") &&
        !context.includes("preload")
      ) {
        continue;
      }
    }
    found.add(url);
    if (found.size >= 10) break;
  }
  return Array.from(found);
}

export function analyzeSecurityHeaders(
  headers: Headers,
  html = "",
): SecurityHeadersAnalysis {
  const hsts = analyzeHstsHeader(headers.get("strict-transport-security"));
  const csp = analyzeCspHeader(headers.get("content-security-policy"));
  const xContentTypeOptions = headers.get("x-content-type-options")?.trim() || null;
  const xFrameOptions = headers.get("x-frame-options")?.trim() || null;
  const referrerPolicy = headers.get("referrer-policy")?.trim() || null;
  const permissionsPolicy = headers.get("permissions-policy")?.trim() || null;

  const missingHeaders: string[] = [];
  if (!hsts.present) missingHeaders.push("strict-transport-security");
  if (!csp.present) missingHeaders.push("content-security-policy");
  if (!xContentTypeOptions) missingHeaders.push("x-content-type-options");
  if (!xFrameOptions && !csp.present) missingHeaders.push("x-frame-options");
  if (!referrerPolicy) missingHeaders.push("referrer-policy");
  if (!permissionsPolicy) missingHeaders.push("permissions-policy");

  const exposedSet = new Set<string>();
  const poweredBy = headers.get("x-powered-by")?.trim();
  if (poweredBy) exposedSet.add(poweredBy);
  const serverHeader = headers.get("server")?.trim();
  if (serverHeader && /\d/.test(serverHeader)) exposedSet.add(serverHeader);
  const generatorHeader = headers.get("x-generator")?.trim();
  if (generatorHeader) exposedSet.add(generatorHeader);
  const metaGen =
    /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["'][^>]*>/i.exec(html) ??
    /<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["'][^>]*>/i.exec(html);
  if (metaGen?.[1]?.trim()) exposedSet.add(metaGen[1].trim());

  const exposedSoftware = Array.from(exposedSet);
  const eolSoftwareWarnings = detectEolSoftware(exposedSoftware);

  return {
    hsts,
    csp,
    xContentTypeOptions,
    xFrameOptions,
    referrerPolicy,
    permissionsPolicy,
    exposedSoftware,
    eolSoftwareWarnings,
    missingHeaders,
  };
}

async function readHeadChunk(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) {
    try {
      return (await res.text()).slice(0, maxBytes);
    } catch {
      return "";
    }
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let out = "";
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      total += value.byteLength;
      out += decoder.decode(value, { stream: true });
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  return out;
}

export async function followRedirectChain(
  startUrl: string,
  options: HttpInspectOptions = {},
): Promise<{ redirect: RedirectChainResult; headers: Headers | null; html: string }> {
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5000;
  const userAgent = options.userAgent ?? DEFAULT_USER_AGENT;
  const maxRedirects = options.maxRedirects ?? 6;
  const maxHtmlBytes = options.maxHtmlBytes ?? 128 * 1024;

  const chain: Array<{ url: string; status: number; location: string | null }> = [];
  const seen = new Set<string>();
  let currentUrl = startUrl;
  let httpsDowngrade = false;
  let redirectLoop = false;
  let blockedUnsafeRedirect = false;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    if (seen.has(currentUrl)) {
      redirectLoop = true;
      return {
        redirect: {
          startUrl,
          finalUrl: currentUrl,
          finalStatus: chain.at(-1)?.status ?? null,
          chain,
          redirectsToHttps: false,
          redirectLoop: true,
          httpsDowngrade,
          blockedUnsafeRedirect,
          error: "redirect_loop",
        },
        headers: null,
        html: "",
      };
    }
    seen.add(currentUrl);

    try {
      const res = await fetchFn(currentUrl, {
        method: "GET",
        redirect: "manual",
        headers: {
          Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
          "User-Agent": userAgent,
        },
        signal: AbortSignal.timeout(timeoutMs),
      });

      const isRedirect = res.status >= 300 && res.status < 400;
      const location = isRedirect ? res.headers.get("location") : null;
      chain.push({ url: currentUrl, status: res.status, location });

      if (isRedirect && location) {
        await res.body?.cancel().catch(() => {});
        let nextUrl: URL;
        try {
          nextUrl = new URL(location, currentUrl);
        } catch {
          return {
            redirect: {
              startUrl,
              finalUrl: currentUrl,
              finalStatus: res.status,
              chain,
              redirectsToHttps: false,
              redirectLoop: false,
              httpsDowngrade,
              blockedUnsafeRedirect: true,
              error: "invalid_redirect_url",
            },
            headers: null,
            html: "",
          };
        }

        if (nextUrl.protocol !== "https:" && nextUrl.protocol !== "http:") {
          blockedUnsafeRedirect = true;
          return {
            redirect: {
              startUrl,
              finalUrl: currentUrl,
              finalStatus: res.status,
              chain,
              redirectsToHttps: false,
              redirectLoop: false,
              httpsDowngrade,
              blockedUnsafeRedirect,
              error: "unsafe_redirect_scheme",
            },
            headers: null,
            html: "",
          };
        }

        if (!validatePublicDomain(nextUrl.hostname)) {
          blockedUnsafeRedirect = true;
          return {
            redirect: {
              startUrl,
              finalUrl: currentUrl,
              finalStatus: res.status,
              chain,
              redirectsToHttps: false,
              redirectLoop: false,
              httpsDowngrade,
              blockedUnsafeRedirect,
              error: "unsafe_redirect_host",
            },
            headers: null,
            html: "",
          };
        }

        if (currentUrl.startsWith("https://") && nextUrl.protocol === "http:") {
          httpsDowngrade = true;
        }

        const nextStr = nextUrl.toString();
        if (seen.has(nextStr)) {
          redirectLoop = true;
          return {
            redirect: {
              startUrl,
              finalUrl: nextStr,
              finalStatus: res.status,
              chain,
              redirectsToHttps: false,
              redirectLoop: true,
              httpsDowngrade,
              blockedUnsafeRedirect,
              error: "redirect_loop",
            },
            headers: null,
            html: "",
          };
        }

        currentUrl = nextStr;
        continue;
      }

      if (isRedirect && !location) {
        await res.body?.cancel().catch(() => {});
        return {
          redirect: {
            startUrl,
            finalUrl: currentUrl,
            finalStatus: res.status,
            chain,
            redirectsToHttps: false,
            redirectLoop: false,
            httpsDowngrade,
            blockedUnsafeRedirect: false,
            error: "missing_location_header",
          },
          headers: res.headers,
          html: "",
        };
      }

      const html = await readHeadChunk(res, maxHtmlBytes);
      const redirectsToHttps =
        startUrl.startsWith("http://") &&
        currentUrl.startsWith("https://") &&
        chain.some((step) => step.status >= 300 && step.status < 400);

      return {
        redirect: {
          startUrl,
          finalUrl: currentUrl,
          finalStatus: res.status,
          chain,
          redirectsToHttps,
          redirectLoop,
          httpsDowngrade,
          blockedUnsafeRedirect,
          error: null,
        },
        headers: res.headers,
        html,
      };
    } catch (err) {
      return {
        redirect: {
          startUrl,
          finalUrl: null,
          finalStatus: null,
          chain,
          redirectsToHttps: false,
          redirectLoop,
          httpsDowngrade,
          blockedUnsafeRedirect,
          error: err instanceof Error ? err.message : "fetch_error",
        },
        headers: null,
        html: "",
      };
    }
  }

  return {
    redirect: {
      startUrl,
      finalUrl: currentUrl,
      finalStatus: chain.at(-1)?.status ?? null,
      chain,
      redirectsToHttps: false,
      redirectLoop: true,
      httpsDowngrade,
      blockedUnsafeRedirect,
      error: "max_redirects_exceeded",
    },
    headers: null,
    html: "",
  };
}

export async function inspectHttp(
  domain: string,
  options: HttpInspectOptions = {},
): Promise<HttpInspectionResult> {
  const [httpsAttempt, httpAttempt] = await Promise.all([
    followRedirectChain(`https://${domain}/`, options),
    followRedirectChain(`http://${domain}/`, options),
  ]);

  const effective = httpsAttempt.headers ? httpsAttempt : httpAttempt;
  const captured: Record<string, string> = {};
  if (effective.headers) {
    for (const name of CAPTURED_HEADERS) {
      const value = effective.headers.get(name);
      if (value) captured[name] = value;
    }
  }

  const securityHeaders = effective.headers
    ? analyzeSecurityHeaders(effective.headers, effective.html)
    : analyzeSecurityHeaders(new Headers(), "");

  const finalUrl = effective.redirect.finalUrl;
  const httpsSupported =
    httpsAttempt.redirect.finalStatus !== null &&
    httpsAttempt.redirect.finalUrl !== null &&
    httpsAttempt.redirect.finalUrl.startsWith("https://") &&
    !httpsAttempt.redirect.httpsDowngrade;

  return {
    reachable: effective.redirect.finalStatus !== null,
    httpStatus: effective.redirect.finalStatus,
    finalUrl,
    httpsSupported,
    httpRedirect: httpAttempt.redirect,
    httpsRedirect: httpsAttempt.redirect,
    headers: captured,
    securityHeaders,
    mixedContentUrls: detectMixedContentUrls(effective.html, finalUrl),
  };
}
