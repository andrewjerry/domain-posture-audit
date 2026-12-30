# domain-posture-audit

External domain, SPF/DMARC/DKIM, RDAP, TLS, HTTP hygiene, and DNS cutover posture auditor.

**Target format:** TypeScript / npm CLI + Worker-safe DoH library mode

## Planned Capabilities

- Recursive RFC 7208 SPF 10-lookup walking to catch permerror exhaustion
- DMARC policy parsing and DKIM selector enumeration
- IANA RDAP bootstrap lookups with registrar-vs-live nameserver mismatch detection
- Raw TLS certificate/protocol inspection, HSTS, mixed-content, and EOL header checks
- Pre/post-DNS-cutover snapshot diffing to prevent email-auth outages

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
