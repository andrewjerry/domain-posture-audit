#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import {
  DEFAULT_DOH_ENDPOINT,
  auditDomain,
  captureDnsSnapshot,
  createDohResolver,
  diffDnsCutover,
  isFindingSeverity,
  meetsFailThreshold,
  renderDnsCutoverMarkdown,
  type DnsSnapshotRecord,
  type FindingSeverity,
} from "./index.js";
import { inspectTls } from "./node/index.js";

const USAGE = `Usage:
  domain-posture-audit audit <domain> [--json] [--doh <url>] [--timeout <ms>] [--fail-on <severity>]
  domain-posture-audit snapshot <domain> [--json] [--doh <url>] [--timeout <ms>]
  domain-posture-audit diff <before.json> <after.json> [--json]

Severities: info | low | medium | high | critical
`;

interface ParsedArgs {
  positionals: string[];
  json: boolean;
  dohEndpoint: string;
  timeoutMs: number;
  failOn: FindingSeverity | null;
  help: boolean;
}

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  let json = false;
  let dohEndpoint = DEFAULT_DOH_ENDPOINT;
  let timeoutMs = 5000;
  let failOn: FindingSeverity | null = null;
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (arg === "--json") {
      json = true;
    } else if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--doh") {
      const value = argv[++i];
      if (!value) throw new Error("Missing value for --doh");
      dohEndpoint = value;
    } else if (arg === "--timeout") {
      const value = argv[++i];
      const parsed = value ? Number.parseInt(value, 10) : Number.NaN;
      if (!Number.isFinite(parsed) || parsed <= 0) {
        throw new Error(`Invalid --timeout value: ${value ?? ""}`);
      }
      timeoutMs = parsed;
    } else if (arg === "--fail-on") {
      const value = (argv[++i] ?? "").toLowerCase();
      if (!isFindingSeverity(value)) {
        throw new Error(`Invalid --fail-on severity: ${value}`);
      }
      failOn = value;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, json, dohEndpoint, timeoutMs, failOn, help };
}

async function main(): Promise<number> {
  let parsed: ParsedArgs;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    console.error(USAGE);
    return 2;
  }

  if (parsed.help || parsed.positionals.length === 0) {
    console.log(USAGE);
    return parsed.help ? 0 : 2;
  }

  const [command, arg1, arg2] = parsed.positionals;

  if (command === "audit") {
    if (!arg1) {
      console.error("Missing <domain> argument.");
      return 2;
    }
    try {
      const result = await auditDomain(arg1, {
        dohEndpoint: parsed.dohEndpoint,
        timeoutMs: parsed.timeoutMs,
        tlsInspector: (host, timeoutMs) => inspectTls(host, { timeoutMs }),
      });

      if (parsed.json) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(`Domain posture audit: ${result.domain}`);
        console.log(`  DNS host: ${result.dnsHost ?? "unknown"} | Registrar: ${result.detectedRegistrar ?? "unknown"}`);
        console.log(`  Email provider: ${result.detectedEmailProvider ?? "none"} | SPF lookups: ${result.spf.lookupCount ?? "n/a"} | DMARC: ${result.dmarc.policy ?? "none"}`);
        console.log(`  Findings (${result.findings.length}):`);
        for (const f of result.findings) {
          console.log(`    [${f.severity.toUpperCase()}] ${f.code}: ${f.summary}`);
        }
      }

      if (parsed.failOn && meetsFailThreshold(result.findings, parsed.failOn)) {
        return 1;
      }
      return 0;
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      return 2;
    }
  }

  if (command === "snapshot") {
    if (!arg1) {
      console.error("Missing <domain> argument.");
      return 2;
    }
    try {
      const resolver = createDohResolver({
        endpoint: parsed.dohEndpoint,
        timeoutMs: parsed.timeoutMs,
      });
      const snapshot = await captureDnsSnapshot(arg1, { resolver });
      console.log(JSON.stringify(snapshot, null, 2));
      return 0;
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      return 2;
    }
  }

  if (command === "diff") {
    if (!arg1 || !arg2) {
      console.error("Usage: domain-posture-audit diff <before.json> <after.json> [--json]");
      return 2;
    }
    try {
      const before = JSON.parse(await readFile(arg1, "utf8")) as DnsSnapshotRecord;
      const after = JSON.parse(await readFile(arg2, "utf8")) as DnsSnapshotRecord;
      const diff = diffDnsCutover(before, after);
      if (parsed.json) {
        console.log(JSON.stringify(diff, null, 2));
      } else {
        console.log(renderDnsCutoverMarkdown(diff, before.domain));
      }
      return diff.ok ? 0 : 1;
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      return 2;
    }
  }

  console.error(`Unknown command: ${command}`);
  console.error(USAGE);
  return 2;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 2;
  });
