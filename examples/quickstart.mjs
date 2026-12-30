import {
  auditDomain,
  captureDnsSnapshot,
  createDohResolver,
  diffDnsCutover,
} from "../dist/index.js";

const mockRecords = {
  "example.com": {
    NS: [{ type: 2, data: "ns1.cloudflare.com." }],
    A: [{ type: 1, data: "192.0.2.10" }],
    MX: [{ type: 15, data: "10 mail.example.org." }],
    TXT: [{ type: 16, data: '"v=spf1 include:_spf.example.org ~all"' }],
    CAA: [{ type: 257, data: '0 issue "letsencrypt.org"' }],
  },
  "_dmarc.example.com": {
    TXT: [{ type: 16, data: '"v=DMARC1; p=none;"' }],
  },
  "_spf.example.org": {
    TXT: [{ type: 16, data: '"v=spf1 ip4:198.51.100.0/24 -all"' }],
  },
};

const mockFetch = async (input) => {
  const url = new URL(String(input));
  if (url.hostname === "doh.example.org") {
    const name = url.searchParams.get("name") ?? "";
    const type = url.searchParams.get("type") ?? "";
    const answers = mockRecords[name]?.[type] ?? [];
    return new Response(JSON.stringify({ Status: 0, Answer: answers }), { status: 200 });
  }
  if (url.protocol === "http:") {
    return new Response(null, { status: 301, headers: { location: "https://example.com/" } });
  }
  return new Response("<html></html>", {
    status: 200,
    headers: {
      "strict-transport-security": "max-age=31536000; includeSubDomains",
      "x-content-type-options": "nosniff",
    },
  });
};

const resolver = createDohResolver({
  endpoint: "https://doh.example.org/dns-query",
  fetchFn: mockFetch,
});

const audit = await auditDomain("example.com", {
  resolver,
  fetchFn: mockFetch,
  includeRdap: false,
  now: new Date("2026-12-30T12:00:00.000Z"),
});

console.log(`Audit: ${audit.domain} (${audit.findings.length} findings)`);
for (const f of audit.findings) {
  console.log(`  [${f.severity.toUpperCase()}] ${f.code}`);
}

const before = await captureDnsSnapshot("example.com", { resolver });
const after = await captureDnsSnapshot("example.com", {
  resolver: { ...resolver, resolve4: async () => ["198.51.100.20"] },
});
const diff = diffDnsCutover(before, after);
console.log(`Cutover diff: ok=${diff.ok}, webChanges=${diff.webChanges.length}`);
