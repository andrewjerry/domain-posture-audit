import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import tls from "node:tls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createNodeDnsResolver, inspectTls } from "../src/node/index.js";

describe("node:tls loopback inspection", () => {
  let dir: string;
  let server: tls.Server;
  let port: number;
  let certPem: Buffer;

  beforeAll(async () => {
    dir = mkdtempSync(path.join(tmpdir(), "dpa-tls-test-"));
    const keyPath = path.join(dir, "key.pem");
    const certPath = path.join(dir, "cert.pem");

    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        keyPath,
        "-out",
        certPath,
        "-days",
        "45",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost,DNS:example.com",
      ],
      { stdio: "ignore" },
    );

    const keyPem = readFileSync(keyPath);
    certPem = readFileSync(certPath);

    server = tls.createServer({ key: keyPem, cert: certPem }, (socket) => {
      socket.end();
    });

    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => {
        port = (server.address() as AddressInfo).port;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(dir, { recursive: true, force: true });
  });

  it("validates a trusted loopback certificate and reports SAN, protocol, and cipher", async () => {
    const res = await inspectTls("example.com", {
      connectHost: "127.0.0.1",
      port,
      ca: certPem,
      timeoutMs: 3000,
    });

    expect(res.valid).toBe(true);
    expect(res.sanValid).toBe(true);
    expect(res.sanNames).toContain("example.com");
    expect(res.protocol).toMatch(/^TLSv1\.[23]$/);
    expect(res.cipher).toBeTruthy();
    expect(res.daysRemaining).toBeGreaterThan(30);
    expect(res.error).toBeNull();
  });

  it("flags an untrusted self-signed certificate and SAN hostname mismatch", async () => {
    const untrusted = await inspectTls("example.com", {
      connectHost: "127.0.0.1",
      port,
      timeoutMs: 3000,
    });
    expect(untrusted.valid).toBe(false);
    expect(untrusted.error).toBeTruthy();

    const mismatch = await inspectTls("other.example.org", {
      connectHost: "127.0.0.1",
      port,
      ca: certPem,
      timeoutMs: 3000,
    });
    expect(mismatch.valid).toBe(false);
    expect(mismatch.sanValid).toBe(false);
    expect(mismatch.error).toMatch(/does not match|altname/i);
  });

  it("exposes createNodeDnsResolver with expected methods", () => {
    const resolver = createNodeDnsResolver();
    expect(typeof resolver.resolveNs).toBe("function");
    expect(typeof resolver.resolve4).toBe("function");
    expect(typeof resolver.resolve6).toBe("function");
    expect(typeof resolver.resolveCname).toBe("function");
    expect(typeof resolver.resolveMx).toBe("function");
    expect(typeof resolver.resolveTxt).toBe("function");
    expect(typeof resolver.resolveCaa).toBe("function");
  });
});
