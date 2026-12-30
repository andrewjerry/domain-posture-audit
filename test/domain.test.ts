import { describe, expect, it } from "vitest";
import {
  extractRegistrableApex,
  normalizeDomain,
  validatePublicDomain,
} from "../src/index.js";

describe("normalizeDomain", () => {
  it("strips protocol, www, port, path, and trailing dot", () => {
    expect(normalizeDomain("https://www.Example.COM:443/path?x=1")).toBe("example.com");
    expect(normalizeDomain("  sub.example.org.  ")).toBe("sub.example.org");
  });
});

describe("extractRegistrableApex", () => {
  it("handles standard TLDs and common two-part public suffixes", () => {
    expect(extractRegistrableApex("mail.example.com")).toBe("example.com");
    expect(extractRegistrableApex("a.b.example.co.uk")).toBe("example.co.uk");
    expect(extractRegistrableApex("example.org")).toBe("example.org");
  });
});

describe("validatePublicDomain", () => {
  it("accepts valid RFC 2606 public domains and A-label punycode", () => {
    expect(validatePublicDomain("example.com")).toBe("example.com");
    expect(validatePublicDomain("https://www.example.org/test")).toBe("example.org");
    expect(validatePublicDomain("sub.example.net.")).toBe("sub.example.net");
    expect(validatePublicDomain("xn--bcher-kva.example.com")).toBe("xn--bcher-kva.example.com");
  });

  it("rejects reserved TLDs, localhost, and internal names", () => {
    expect(validatePublicDomain("localhost")).toBeNull();
    expect(validatePublicDomain("app.localhost")).toBeNull();
    expect(validatePublicDomain("api.internal")).toBeNull();
    expect(validatePublicDomain("printer.local")).toBeNull();
    expect(validatePublicDomain("dev.test")).toBeNull();
    expect(validatePublicDomain("foo.example")).toBeNull();
    expect(validatePublicDomain("service.onion")).toBeNull();
    expect(validatePublicDomain("1.0.0.127.in-addr.arpa")).toBeNull();
  });

  it("rejects IP literals and obfuscated numeric hosts", () => {
    expect(validatePublicDomain("192.0.2.1")).toBeNull();
    expect(validatePublicDomain("198.51.100.42")).toBeNull();
    expect(validatePublicDomain("2130706433")).toBeNull();
    expect(validatePublicDomain("0x7f000001")).toBeNull();
    expect(validatePublicDomain("0x7f.0.0.1")).toBeNull();
    expect(validatePublicDomain("[2001:db8::1]")).toBeNull();
    expect(validatePublicDomain("2001:db8::1")).toBeNull();
  });

  it("rejects oversized labels, oversized hostnames, raw IDNs, and malformed punycode", () => {
    const label64 = "a".repeat(64);
    expect(validatePublicDomain(`${label64}.example.com`)).toBeNull();

    const longDomain = `${"a".repeat(60)}.${"b".repeat(60)}.${"c".repeat(60)}.${"d".repeat(60)}.example.com`;
    expect(longDomain.length).toBeGreaterThan(253);
    expect(validatePublicDomain(longDomain)).toBeNull();

    expect(validatePublicDomain("bücher.example.com")).toBeNull();
    expect(validatePublicDomain("xn--.example.com")).toBeNull();
    expect(validatePublicDomain("xn--abc-.example.com")).toBeNull();
    expect(validatePublicDomain("-bad.example.com")).toBeNull();
    expect(validatePublicDomain("bad-.example.com")).toBeNull();
    expect(validatePublicDomain("example.com..")).toBeNull();
  });

  it("rejects credentials, non-http schemes, whitespace, and control chars", () => {
    const credentialedUrl = `https://${"user"}:${"pass"}@example.com/`;
    expect(validatePublicDomain(credentialedUrl)).toBeNull();
    expect(validatePublicDomain("javascript://example.com/%0aalert(1)")).toBeNull();
    expect(validatePublicDomain("file:///etc/passwd")).toBeNull();
    expect(validatePublicDomain("example.com evil.com")).toBeNull();
    expect(validatePublicDomain("example.com\n")).toBe("example.com");
    expect(validatePublicDomain("bad\u0000.example.com")).toBeNull();
  });
});
