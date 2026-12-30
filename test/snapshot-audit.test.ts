import { execFile } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
import {
  auditDomain,
  captureDnsSnapshot,
  diffDnsCutover,
  meetsFailThreshold,
  renderDnsCutoverMarkdown,
  type DnsResolverLike,
} from "../src/index.js";

const execFileAsync = promisify(execFile);

function makeResolver(overrides: Partial<DnsResolverLike> = {}): DnsResolverLike {
  return {
    resolveNs: async () => ["ns1.cloudflare.com", "ns2.cloudflare.com"],
    resolve4: async () => ["192.0.2.10"],
    resolve6: async () => ["2001:db8::10"],
    resolveCname: async () => [],
    resolveMx: async () => [{ exchange: "aspmx.l.google.com", priority: 1 }],
    resolveTxt: async (host: string) => {
      if (host === "_dmarc.example.com") {
        return [["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]];
      }
      if (host === "_mta-sts.example.com") {
        return [["v=STSv1; id=20261230"]];
      }
      if (host === "google._domainkey.example.com") {
        return [["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"]];
      }
      if (host === "example.com") {
        return [["v=spf1 include:_spf.example.org -all"], ["google-site-verification=abc123"]];
      }
      return [];
    },
    resolveCaa: async () => [{ flags: 0, tag: "issue", value: "letsencrypt.org" }],
    ...overrides,
  };
}

describe("captureDnsSnapshot & diffDnsCutover", () => {
  it("passes safe web IP cutover and catches dropped MX or broken SPF (+all)", async () => {
    const baseline = await captureDnsSnapshot("example.com", {
      resolver: makeResolver(),
      now: () => new Date("2026-12-30T12:00:00.000Z"),
    });

    const safe = await captureDnsSnapshot("example.com", {
      resolver: makeResolver({ resolve4: async () => ["198.51.100.20"] }),
      now: () => new Date("2026-12-30T12:05:00.000Z"),
    });
    const safeDiff = diffDnsCutover(baseline, safe);
    expect(safeDiff.ok).toBe(true);
    expect(safeDiff.webChanges).toContain("A added: 198.51.100.20");
    expect(renderDnsCutoverMarkdown(safeDiff, "example.com")).toContain("PASS");

    const broken = await captureDnsSnapshot("example.com", {
      resolver: makeResolver({
        resolveMx: async () => [],
        resolveTxt: async (host) =>
          host === "example.com" ? [["v=spf1 +all"]] : [],
      }),
    });
    const brokenDiff = diffDnsCutover(baseline, broken);
    expect(brokenDiff.ok).toBe(false);
    const failedIds = brokenDiff.checks.filter((c) => c.severity === "fail").map((c) => c.id);
    expect(failedIds).toEqual([
      "mx_preserved",
      "spf_preserved",
      "dmarc_preserved",
      "dkim_preserved",
      "verification_txt_preserved",
    ]);
  });
});

describe("auditDomain", () => {
  it("produces clean posture with minimal findings on a hardened domain", async () => {
    const result = await auditDomain("example.com", {
      resolver: makeResolver(),
      includeRdap: false,
      fetchFn: async (input) => {
        const url = String(input);
        if (url.startsWith("http://")) {
          return new Response(null, { status: 301, headers: { location: "https://example.com/" } });
        }
        return new Response("<html></html>", {
          status: 200,
          headers: {
            "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
            "content-security-policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=()",
          },
        });
      },
      now: new Date("2026-12-30T12:00:00.000Z"),
    });

    expect(result.findings).toEqual([]);
    expect(meetsFailThreshold(result.findings, "info")).toBe(false);
  });

  it("ranks critical SPF +all and HTTPS downgrade findings first", async () => {
    const result = await auditDomain("example.com", {
      resolver: makeResolver({
        resolveTxt: async (host) => {
          if (host === "example.com") return [["v=spf1 +all"]];
          if (host === "_dmarc.example.com") return [["v=DMARC1; p=none;"]];
          return [];
        },
        resolveCaa: async () => [],
      }),
      includeRdap: false,
      fetchFn: async (input) => {
        const url = String(input);
        if (url.startsWith("https://")) {
          return new Response(null, {
            status: 302,
            headers: { location: "http://example.com/insecure" },
          });
        }
        return new Response("<html></html>", { status: 200 });
      },
    });

    expect(result.findings[0]?.severity).toBe("critical");
    const codes = result.findings.map((f) => f.code);
    expect(codes).toContain("spf_plus_all");
    expect(codes).toContain("https_downgrade");
    expect(codes).toContain("dmarc_policy_none");
    expect(codes).toContain("dmarc_missing_rua");
    expect(codes).toContain("caa_missing");
    expect(meetsFailThreshold(result.findings, "critical")).toBe(true);
  });

  it("rejects reserved domains", async () => {
    await expect(auditDomain("router.local")).rejects.toThrow(/Invalid or reserved domain/);
  });
});

describe("CLI", () => {
  it("supports --help and rejects invalid domain with exit code 2", async () => {
    const cliPath = path.resolve(import.meta.dirname, "../dist/cli.js");
    const help = await execFileAsync(process.execPath, [cliPath, "--help"]);
    expect(help.stdout).toContain("domain-posture-audit audit <domain>");

    await expect(
      execFileAsync(process.execPath, [cliPath, "audit", "localhost"]),
    ).rejects.toMatchObject({ code: 2 });
  });
});
