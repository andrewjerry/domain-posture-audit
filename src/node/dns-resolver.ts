import dns from "node:dns/promises";
import type { CaaRecord, DnsResolverLike, MxRecord } from "../dns-parser.js";

function mapCaaRecord(raw: {
  critical?: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
  contactemail?: string;
  contactphone?: string;
}): CaaRecord | null {
  const flags = raw.critical === 128 ? 128 : 0;
  if (raw.issue !== undefined) return { flags, tag: "issue", value: raw.issue };
  if (raw.issuewild !== undefined) return { flags, tag: "issuewild", value: raw.issuewild };
  if (raw.iodef !== undefined) return { flags, tag: "iodef", value: raw.iodef };
  if (raw.contactemail !== undefined) return { flags, tag: "contactemail", value: raw.contactemail };
  if (raw.contactphone !== undefined) return { flags, tag: "contactphone", value: raw.contactphone };
  return null;
}

export function createNodeDnsResolver(): DnsResolverLike {
  return {
    resolveNs: (hostname: string) => dns.resolveNs(hostname),
    resolve4: (hostname: string) => dns.resolve4(hostname),
    resolve6: (hostname: string) => dns.resolve6(hostname),
    resolveCname: (hostname: string) => dns.resolveCname(hostname),
    resolveMx: (hostname: string): Promise<MxRecord[]> => dns.resolveMx(hostname),
    resolveTxt: (hostname: string) => dns.resolveTxt(hostname),
    resolveCaa: async (hostname: string): Promise<CaaRecord[]> => {
      const records = await dns.resolveCaa(hostname);
      return records.map(mapCaaRecord).filter((r): r is CaaRecord => r !== null);
    },
  };
}
