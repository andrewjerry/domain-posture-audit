export const DEFAULT_USER_AGENT = "domain-posture-audit/0.1";

const RESERVED_TLDS = new Set([
  "local",
  "internal",
  "localhost",
  "lan",
  "home",
  "corp",
  "arpa",
  "example",
  "invalid",
  "test",
  "onion",
]);

const TWO_PART_PUBLIC_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "gov.uk",
  "ac.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.nz",
  "co.jp",
  "com.br",
  "co.in",
  "com.mx",
]);

function isIpv4OrNumericHost(host: string): boolean {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return true;
  // Reject integer/hex/octal single-label numeric hosts (e.g. 2130706433, 0x7f000001).
  if (/^(?:\d+|0x[\da-f]+)$/i.test(host)) return true;
  // Reject dotted hex/octal IPv4 encodings (e.g. 0x7f.0.0.1).
  if (/^(?:0x[\da-f]+|\d+)(?:\.(?:0x[\da-f]+|\d+)){1,3}$/i.test(host)) return true;
  return false;
}

/**
 * Strip scheme, path, query, fragment, port, trailing dot, and leading `www.`.
 * Returns a lowercase string suitable for validation, without accepting it as safe.
 */
export function normalizeDomain(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";

  let candidate = trimmed;
  if (/^https?:\/\//i.test(candidate)) {
    try {
      candidate = new URL(candidate).hostname;
    } catch {
      return "";
    }
  } else {
    candidate = candidate.replace(/[/?#].*$/, "").replace(/:\d+$/, "");
  }

  return candidate
    .replace(/\.$/, "")
    .replace(/^www\./i, "")
    .toLowerCase();
}

/**
 * Validate that an input resolves to a safe, public ASCII DNS hostname.
 * Rejects reserved TLDs (`localhost`, `.internal`, `.local`, etc.), IP literals,
 * non-ASCII/unencoded IDNs, oversized labels (>63 bytes) or names (>253 bytes),
 * and malformed punycode labels.
 */
export function validatePublicDomain(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;
  // Reject credentials or unexpected control characters before URL parsing.
  if (trimmed.includes("@") || /[\u0000-\u001f\u007f]/.test(trimmed)) return null;
  // Reject non-ASCII inputs directly; callers must supply valid A-label (punycode) form.
  if (/[^\x20-\x7e]/.test(trimmed)) return null;

  let candidate = trimmed;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
    if (!/^https?:\/\//i.test(candidate)) return null;
    try {
      const parsed = new URL(candidate);
      if (parsed.username || parsed.password) return null;
      candidate = parsed.hostname;
    } catch {
      return null;
    }
  } else {
    candidate = candidate.replace(/[/?#].*$/, "").replace(/:\d+$/, "");
  }

  // Trailing root dot is allowed once; multiple trailing dots are malformed.
  if (candidate.endsWith("..")) return null;
  candidate = candidate
    .replace(/\.$/, "")
    .replace(/^www\./i, "")
    .toLowerCase();

  if (!candidate || candidate.length > 253) return null;
  if (candidate.includes(":") || candidate.includes("[") || candidate.includes("]")) return null;
  if (candidate.includes("\\") || candidate.includes("%")) return null;
  if (isIpv4OrNumericHost(candidate)) return null;

  const labels = candidate.split(".");
  if (labels.length < 2) return null;

  const tld = labels[labels.length - 1] ?? "";
  if (!tld || RESERVED_TLDS.has(tld) || /^\d+$/.test(tld)) return null;

  for (const label of labels) {
    if (!label || label.length > 63) return null;
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return null;
    // Reject empty or malformed punycode ACE labels (RFC 3492).
    if (label.startsWith("xn--")) {
      const suffix = label.slice(4);
      if (!suffix || suffix.endsWith("-")) return null;
    }
  }

  return candidate;
}

export function extractRegistrableApex(domain: string): string {
  const clean = normalizeDomain(domain);
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join(".");
  if (TWO_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}
