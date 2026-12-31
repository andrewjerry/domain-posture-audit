# domain-posture-audit

[![CI](https://github.com/andrewjerry/domain-posture-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/domain-posture-audit/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/domain-posture-audit)](https://www.npmjs.com/package/domain-posture-audit)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

Zero-dependency TypeScript library and CLI for auditing external domain DNS, email authentication, RDAP, HTTP header/redirect hygiene, TLS certificates, and pre/post-cutover DNS snapshots in Node.js and Worker runtimes.

Try the [browser DoH audit and cutover diff tool](https://andrewjerry.github.io/domain-posture-audit/). It queries Cloudflare DoH directly from your browser with no backend proxy for DNS/email posture and snapshot diffs; use the CLI below when you also need HTTP, RDAP, and TLS socket checks.

## Quickstart

```sh
npm install domain-posture-audit
```

```js
import { auditDomain } from "domain-posture-audit";
import { inspectTls } from "domain-posture-audit/node";

const result = await auditDomain("example.com", {
  tlsInspector: (host, timeoutMs) => inspectTls(host, { timeoutMs }),
});
console.log(result.findings.map((f) => `[${f.severity.toUpperCase()}] ${f.code}`));
```

Run the offline quickstart example included in this repo:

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

## What It Checks

- Validates public ASCII/punycode domains and audits NS, A, AAAA, CNAME, MX, SPF (recursive RFC 7208 10-lookup walking), DMARC, DKIM selectors, CAA, MTA-STS, RDAP registration/nameserver drift, HTTP security headers, and redirect chains.
- Captures normalized DNS snapshots and diffs pre/post-cutover snapshots to catch dropped MX, SPF, DMARC, DKIM, or verification TXT records and broken `+all` SPF policies.
- Ships a Worker-safe core (`.`) with no `node:*` imports alongside a Node-native adapter (`./node`) using `node:dns/promises` and `node:tls`.

This package only reads external posture and local snapshots. Active exploitation, subdomain brute-forcing, port scanning, authenticated crawling, and mutating DNS or certificate records are out of scope.

## Design Notes

- **Worker-safe boundary:** Core exports under `.` contain no `node:*` imports (enforced by `npm run lint`), relying on Web `fetch` and `AbortSignal.timeout`. Socket-level `node:tls` inspection and `node:dns/promises` stay under `./node`.
- **DoH & SSRF guardrails:** `createDohResolver` requires `https:` by default (with `allowInsecureHttp: true` for local tests) and caps response bodies at `262144` bytes before JSON parsing. Input domains and every HTTP redirect hop pass `validatePublicDomain`, blocking reserved TLDs (`localhost`, `.internal`, `.local`, `.arpa`, `.onion`), IP/numeric literals, raw non-ASCII IDNs, credentials, and non-HTTP(S) schemes while flagging redirect loops and HTTPS-to-HTTP downgrades.
- **Deterministic severity ranking:** Findings use five ordered levels (`critical`, `high`, `medium`, `low`, `info`), sorted highest-severity first so CI gates can fail cleanly via `--fail-on <severity>` or `meetsFailThreshold`.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
