import { describe, expect, it } from "vitest";
import {
  analyzeCspHeader,
  analyzeHstsHeader,
  analyzeSecurityHeaders,
  detectMixedContentUrls,
  followRedirectChain,
  inspectHttp,
} from "../src/index.js";

describe("HSTS and CSP analysis", () => {
  it("flags missing, disabled, and weak HSTS headers", () => {
    expect(analyzeHstsHeader(null).present).toBe(false);
    expect(analyzeHstsHeader("max-age=0").enabled).toBe(false);
    expect(analyzeHstsHeader("max-age=3600").weak).toBe(true);
    const strong = analyzeHstsHeader("max-age=31536000; includeSubDomains; preload");
    expect(strong.enabled).toBe(true);
    expect(strong.weak).toBe(false);
    expect(strong.includeSubDomains).toBe(true);
    expect(strong.preload).toBe(true);
  });

  it("flags weak CSP directives and accepts strict policies", () => {
    expect(analyzeCspHeader(null).present).toBe(false);
    const weak = analyzeCspHeader("script-src 'unsafe-inline' 'unsafe-eval' * http://cdn.example.org");
    expect(weak.weak).toBe(true);
    expect(weak.issues).toEqual(
      expect.arrayContaining([
        "script_unsafe_inline",
        "script_unsafe_eval",
        "script_wildcard",
        "script_insecure_http",
        "object_src_not_none",
        "missing_frame_ancestors",
      ]),
    );

    const strict = analyzeCspHeader(
      "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
    );
    expect(strict.weak).toBe(false);
    expect(strict.issues).toEqual([]);
  });

  it("detects EOL software and mixed content", () => {
    const sec = analyzeSecurityHeaders(
      new Headers({ "x-powered-by": "PHP/7.4.33", server: "nginx/1.24.0" }),
    );
    expect(sec.eolSoftwareWarnings).toEqual(["PHP/7.4.33 (EOL)"]);

    const mixed = detectMixedContentUrls(
      '<img src="http://cdn.example.org/a.png"><a href="http://example.org/page">link</a>',
      "https://example.com/",
    );
    expect(mixed).toEqual(["http://cdn.example.org/a.png"]);
  });
});

describe("followRedirectChain & inspectHttp", () => {
  it("detects redirect loops", async () => {
    const result = await followRedirectChain("https://example.com/", {
      fetchFn: async (input) => {
        const url = String(input);
        const next = url.includes("a") ? "https://example.com/b" : "https://example.com/a";
        return new Response(null, { status: 302, headers: { location: next } });
      },
    });
    expect(result.redirect.redirectLoop).toBe(true);
    expect(result.redirect.error).toBe("redirect_loop");
  });

  it("detects HTTPS-to-HTTP downgrade", async () => {
    const result = await followRedirectChain("https://example.com/", {
      fetchFn: async (input) => {
        const url = String(input);
        if (url.startsWith("https://")) {
          return new Response(null, {
            status: 301,
            headers: { location: "http://example.com/landing" },
          });
        }
        return new Response("ok", { status: 200 });
      },
    });
    expect(result.redirect.httpsDowngrade).toBe(true);
  });

  it("blocks redirects targeting reserved internal hosts (SSRF defense)", async () => {
    const result = await followRedirectChain("https://example.com/", {
      fetchFn: async () =>
        new Response(null, {
          status: 302,
          headers: { location: "http://metadata.internal/latest" },
        }),
    });
    expect(result.redirect.blockedUnsafeRedirect).toBe(true);
    expect(result.redirect.error).toBe("unsafe_redirect_host");
  });

  it("reports clean HTTP-to-HTTPS redirect and headers", async () => {
    const res = await inspectHttp("example.com", {
      fetchFn: async (input) => {
        const url = String(input);
        if (url.startsWith("http://")) {
          return new Response(null, {
            status: 301,
            headers: { location: "https://example.com/" },
          });
        }
        return new Response("<html></html>", {
          status: 200,
          headers: {
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "geolocation=()",
          },
        });
      },
    });

    expect(res.httpsSupported).toBe(true);
    expect(res.httpRedirect.redirectsToHttps).toBe(true);
    expect(res.securityHeaders.hsts.weak).toBe(false);
    expect(res.securityHeaders.csp.weak).toBe(false);
  });
});
