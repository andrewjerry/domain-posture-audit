import { describe, expect, it } from "vitest";
import {
  analyzeSpf,
  countSpfLookups,
  createDohResolver,
  inferDnsHost,
  inferEmailProvider,
  parseCaaTextValue,
  parseDmarcPolicy,
  parseDmarcRecords,
  parseMtaStsRecord,
} from "../src/index.js";

describe("analyzeSpf & countSpfLookups", () => {
  it("walks nested include and redirect records and flags >10 lookups", async () => {
    const records: Record<string, string[]> = {
      "a.example.org": ["v=spf1 include:b.example.org include:c.example.org ~all"],
      "b.example.org": ["v=spf1 a mx exists:%{i}.example.org ~all"],
      "c.example.org": ["v=spf1 include:d.example.org include:e.example.org ~all"],
      "d.example.org": ["v=spf1 a mx a:mail.example.org ~all"],
      "e.example.org": ["v=spf1 mx:relay.example.org ~all"],
    };
    const root = "v=spf1 include:a.example.org redirect=e.example.org";
    const analysis = await analyzeSpf("example.com", [root], async (d) => records[d] ?? []);

    expect(analysis.lookupCount).toBe(13);
    expect(analysis.permerrorRisk).toBe(true);
    expect(analysis.hasRedirect).toBe(true);

    const count = await countSpfLookups("example.com", root, async (d) => records[d] ?? []);
    expect(count).toBe(13);
  });

  it("detects +all and unqualified all as critical pass-all", async () => {
    const plusAll = await analyzeSpf(
      "example.com",
      ["v=spf1 include:_spf.example.org +all"],
      async () => [],
    );
    expect(plusAll.allQualifier).toBe("+");

    const bareAll = await analyzeSpf("example.com", ["v=spf1 all"], async () => []);
    expect(bareAll.allQualifier).toBe("+");
  });

  it("detects multiple SPF records, include cycles, and deprecated ptr", async () => {
    const multi = await analyzeSpf(
      "example.com",
      ["v=spf1 -all", "v=spf1 ~all"],
      async () => [],
    );
    expect(multi.recordCount).toBe(2);
    expect(multi.permerrorRisk).toBe(true);

    const cycle = await analyzeSpf(
      "example.com",
      ["v=spf1 include:loop.example.org ptr -all"],
      async () => ["v=spf1 include:loop.example.org -all"],
    );
    expect(cycle.cycleDetected).toBe(true);
    expect(cycle.permerrorRisk).toBe(true);
    expect(cycle.hasPtrMechanism).toBe(true);
  });
});

describe("parseDmarcRecords", () => {
  it("parses valid enforcing DMARC records", () => {
    const res = parseDmarcRecords([
      "v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.com; adkim=s; aspf=r",
    ]);
    expect(res.valid).toBe(true);
    expect(res.policy).toBe("reject");
    expect(res.subdomainPolicy).toBe("quarantine");
    expect(res.pct).toBe(100);
    expect(res.rua).toEqual(["mailto:dmarc@example.com"]);
    expect(res.adkim).toBe("s");
    expect(res.aspf).toBe("r");
  });

  it("flags p=none, missing rua, malformed tags, duplicates, and invalid p=", () => {
    const weak = parseDmarcRecords(["v=DMARC1; p=none;"]);
    expect(weak.valid).toBe(true);
    expect(weak.policy).toBe("none");
    expect(weak.rua).toEqual([]);

    const malformed = parseDmarcRecords([
      "v=DMARC1; p=block; rua=https://example.com/report; p=reject; badtag",
    ]);
    expect(malformed.valid).toBe(false);
    expect(malformed.malformedTags.length).toBeGreaterThan(0);
    expect(malformed.duplicateTags).toContain("p");
    expect(malformed.errors.length).toBeGreaterThan(0);

    expect(parseDmarcPolicy("v=DMARC1; p=quarantine;")).toBe("quarantine");
    expect(parseDmarcPolicy("v=DMARC1; p=invalid;")).toBeNull();
  });
});

describe("CAA, MTA-STS, provider inference, and DoH resolver", () => {
  it("parses CAA and MTA-STS records", () => {
    expect(parseCaaTextValue('0 issue "letsencrypt.org"')).toEqual({
      flags: 0,
      tag: "issue",
      value: "letsencrypt.org",
    });
    expect(parseMtaStsRecord(["v=STSv1; id=20261230T000000"])).toEqual({
      record: "v=STSv1; id=20261230T000000",
      valid: true,
      id: "20261230T000000",
    });
  });

  it("infers DNS host and email provider without agency heuristics", () => {
    expect(inferDnsHost(["ns1.cloudflare.com"])).toBe("cloudflare");
    expect(inferDnsHost(["ns1.example.com"])).toBeNull();
    expect(inferEmailProvider([{ exchange: "aspmx.l.google.com" }], null)).toBe("google_workspace");
    expect(inferEmailProvider([{ exchange: "mail.example.com" }], null, "example.com")).toBe(
      "self_hosted",
    );
  });

  it("parses DoH JSON responses including multi-segment TXT strings", async () => {
    const resolver = createDohResolver({
      endpoint: "https://doh.example.org/dns-query",
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes("type=MX")) {
          return new Response(
            JSON.stringify({ Answer: [{ type: 15, data: "10 mail.example.org." }] }),
            { status: 200 },
          );
        }
        if (url.includes("type=TXT")) {
          return new Response(
            JSON.stringify({ Answer: [{ type: 16, data: '"v=spf1 " "-all"' }] }),
            { status: 200 },
          );
        }
        if (url.includes("type=CAA")) {
          return new Response(
            JSON.stringify({ Answer: [{ type: 257, data: '0 issue "letsencrypt.org"' }] }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ Answer: [] }), { status: 200 });
      },
    });

    expect(await resolver.resolveMx("example.com")).toEqual([
      { priority: 10, exchange: "mail.example.org" },
    ]);
    expect(await resolver.resolveTxt("example.com")).toEqual([["v=spf1 -all"]]);
    expect(await resolver.resolveCaa?.("example.com")).toEqual([
      { flags: 0, tag: "issue", value: "letsencrypt.org" },
    ]);
  });
});
