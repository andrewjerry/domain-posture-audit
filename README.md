# domain-posture-audit

[![CI](https://github.com/andrewjerry/domain-posture-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/domain-posture-audit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/domain-posture-audit)](https://github.com/andrewjerry/domain-posture-audit/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](package.json)

Zero-dependency TypeScript library and CLI that audits external domain DNS, email authentication, RDAP, HTTP header/redirect hygiene, TLS certificates, and pre/post-cutover DNS snapshots in both Node.js and Worker-safe runtimes.

## Quickstart

```sh
npm install domain-posture-audit
```

```js
import { auditDomain, captureDnsSnapshot, diffDnsCutover } from "domain-posture-audit";
import { inspectTls } from "domain-posture-audit/node";

const result = await auditDomain("example.com", {
  tlsInspector: (host, timeoutMs) => inspectTls(host, { timeoutMs }),
});
console.log(result.findings.map((f) => `[${f.severity.toUpperCase()}] ${f.code}`));
```

Run the deterministic offline quickstart example included in this repo:

```sh
npm run build && npm run quickstart
```

```text
Audit: example.com (8 findings)
  [MEDIUM] csp_missing
  [MEDIUM] dmarc_policy_none
  [LOW] clickjacking_protection_missing
  [LOW] dkim_not_found
  [LOW] dmarc_missing_rua
  [INFO] mta_sts_missing
  [INFO] permissions_policy_missing
  [INFO] referrer_policy_missing
Cutover diff: ok=true, webChanges=2
```

CLI usage:

```sh
npx domain-posture-audit audit example.com --fail-on high --json
npx domain-posture-audit snapshot example.com > before.json
npx domain-posture-audit diff before.json after.json
```

## Scope & Non-Goals

**Does**
- Validate public ASCII/punycode domains and audit NS, A, AAAA, CNAME, MX, SPF (recursive RFC 7208 10-lookup walking), DMARC, DKIM selectors, CAA, MTA-STS, RDAP registration/nameserver drift, HTTP security headers, and redirect chains.
- Capture normalized DNS snapshots and diff pre/post-cutover snapshots to catch dropped MX, SPF, DMARC, DKIM, or verification TXT records and broken `+all` SPF policies.
- Provide a zero-`node:*` Worker-safe core (`.`) with configurable DoH/fetch/User-Agent options alongside a Node-native adapter (`./node`) using `node:dns/promises` and `node:tls`.

**Does not**
- Perform active exploitation, subdomain brute-forcing, port scanning, or authenticated crawling.
- Score sales leads, fingerprint commercial agency stacks, or couple to PageSpeed/external databases.
- Modify DNS records, certificates, or third-party infrastructure.

## Design Notes

- **Worker-safe boundary:** Core exports under `.` contain zero `node:*` imports (enforced by `npm run lint`), relying exclusively on standard Web `fetch` and `AbortSignal.timeout`. Socket-level `node:tls` certificate inspection and `node:dns/promises` live strictly under `./node`.
- **SSRF & redirect guardrails:** Both input domains and every HTTP redirect hop are validated with `validatePublicDomain`, blocking reserved TLDs (`localhost`, `.internal`, `.local`, `.arpa`, `.onion`), IP/numeric literals, raw non-ASCII IDNs, credentials, and non-HTTP(S) schemes while flagging redirect loops and HTTPS-to-HTTP downgrades.
- **Deterministic severity ranking:** Findings use five ordered levels (`critical`, `high`, `medium`, `low`, `info`), sorted highest-severity first so CI gates can fail cleanly via `--fail-on <severity>` or `meetsFailThreshold`.

## Status

Active v0.x — APIs may shift before v1.0.

## License

Licensed under the [Apache License 2.0](LICENSE).
