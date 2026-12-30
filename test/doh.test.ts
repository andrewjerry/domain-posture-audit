import { describe, expect, it } from "vitest";

import { createDohResolver, DEFAULT_MAX_DOH_RESPONSE_BYTES } from "../src/doh.js";

describe("createDohResolver", () => {
  it("rejects http:// endpoints by default", () => {
    expect(() =>
      createDohResolver({ endpoint: "http://dns.example.test/dns-query" }),
    ).toThrow(/https:/);
  });

  it("rejects non-http(s) schemes even when allowInsecureHttp is true", () => {
    expect(() =>
      createDohResolver({
        endpoint: "file:///etc/hosts",
        allowInsecureHttp: true,
      }),
    ).toThrow(/https:/);
  });

  it("allows http:// endpoints when allowInsecureHttp is true", async () => {
    const resolver = createDohResolver({
      endpoint: "http://localhost:8053/dns-query",
      allowInsecureHttp: true,
      fetchFn: async () =>
        new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, data: "93.184.216.34" }] }),
          { status: 200, headers: { "content-type": "application/dns-json" } },
        ),
    });

    const ips = await resolver.resolve4("example.com");
    expect(ips).toEqual(["93.184.216.34"]);
  });

  it("rejects oversized responses declared via Content-Length", async () => {
    const resolver = createDohResolver({
      maxResponseBytes: 64,
      fetchFn: async () =>
        new Response("{}", {
          status: 200,
          headers: { "content-length": "128" },
        }),
    });

    await expect(resolver.resolve4("example.com")).rejects.toThrow(/maxResponseBytes/);
  });

  it("rejects oversized streaming responses exceeding maxResponseBytes", async () => {
    const payload = JSON.stringify({
      Status: 0,
      Answer: [{ type: 16, data: `"${"a".repeat(256)}"` }],
    });
    const resolver = createDohResolver({
      maxResponseBytes: 64,
      fetchFn: async () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode(payload));
              controller.close();
            },
          }),
          { status: 200 },
        ),
    });

    await expect(resolver.resolveTxt("example.com")).rejects.toThrow(/maxResponseBytes/);
  });

  it("defaults maxResponseBytes to 262144 bytes", () => {
    expect(DEFAULT_MAX_DOH_RESPONSE_BYTES).toBe(262_144);
  });
});
