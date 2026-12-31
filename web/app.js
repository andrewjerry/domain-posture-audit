import {
  auditDomain,
  captureDnsSnapshot,
  createDohResolver,
  diffDnsCutover,
  renderDnsCutoverMarkdown,
  validatePublicDomain,
} from "./lib/index.js";

const BROKEN_CUTOVER_BASELINE = {
  schemaVersion: 1,
  domain: "example.com",
  capturedAt: "2026-12-30T12:00:00.000Z",
  records: {
    ns: ["ns1.example.org", "ns2.example.org"],
    a: ["192.0.2.10"],
    aaaa: [],
    cname: [],
    wwwCname: ["example.com"],
    mx: [
      { priority: 10, exchange: "mail.example.org" },
      { priority: 20, exchange: "mail2.example.org" },
    ],
    txt: [
      "google-site-verification=example-verify-001",
      "v=spf1 include:_spf.example.org -all",
    ],
    dmarcTxt: ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    mtaStsTxt: ["v=STSv1; id=20261201"],
    caa: [{ flags: 0, tag: "issue", value: "letsencrypt.org" }],
    dkimRecords: {
      google: ["v=DKIM1; k=rsa; p=DEMO-PUBLIC-KEY-PLACEHOLDER"],
    },
  },
  emailSummary: {
    provider: "custom",
    spfRecords: ["v=spf1 include:_spf.example.org -all"],
    dmarcRecords: ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    dkimSelectors: ["google"],
  },
};

const BROKEN_CUTOVER_TARGET = {
  schemaVersion: 1,
  domain: "example.com",
  capturedAt: "2026-12-30T12:15:00.000Z",
  records: {
    ns: ["ns1.example.org", "ns2.example.org"],
    a: ["198.51.100.20"],
    aaaa: [],
    cname: [],
    wwwCname: ["example.com"],
    mx: [],
    txt: [
      "google-site-verification=example-verify-001",
      "v=spf1 include:_spf.example.org +all",
    ],
    dmarcTxt: ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    mtaStsTxt: ["v=STSv1; id=20261201"],
    caa: [{ flags: 0, tag: "issue", value: "letsencrypt.org" }],
    dkimRecords: {
      google: ["v=DKIM1; k=rsa; p=DEMO-PUBLIC-KEY-PLACEHOLDER"],
    },
  },
  emailSummary: {
    provider: null,
    spfRecords: ["v=spf1 include:_spf.example.org +all"],
    dmarcRecords: ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    dkimSelectors: ["google"],
  },
};

const SEVERITY_BADGE_CLASS = {
  critical: "badge-critical",
  high: "badge-high",
  medium: "badge-medium",
  low: "badge-low",
  info: "badge-info",
  pass: "badge-pass",
  fail: "badge-fail",
  warn: "badge-warn",
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function setStatus(node, message, tone = "neutral") {
  node.textContent = message;
  node.className = "status";
  if (tone === "error") node.classList.add("status-error");
  if (tone === "ok") node.classList.add("status-ok");
}

function updateCliCommand(domain) {
  const cliEl = document.getElementById("cli-command");
  const safe = validatePublicDomain(domain);
  cliEl.textContent = safe
    ? `npx domain-posture-audit audit ${safe} --fail-on high`
    : "# Enter a valid public domain to build the CLI command";
}

async function copyText(text, statusNode, okMessage) {
  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
    statusNode.textContent = "Clipboard API unavailable in this browser context. Select and copy manually.";
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    statusNode.textContent = okMessage;
  } catch {
    statusNode.textContent = "Copy failed. Select and copy the text manually.";
  }
}

function makeMetricCard(label, value) {
  const card = el("div", "metric-card");
  card.append(el("div", "metric-label", label));
  card.append(el("div", "metric-value", value));
  return card;
}

function makeMetaItem(label, value) {
  const item = el("div", "meta-item");
  item.append(el("span", "meta-key", `${label}:`));
  item.append(el("span", "meta-val", value));
  return item;
}

function formatSpfMetric(spf) {
  if (!spf.record) return "Missing";
  const count = spf.lookupCount === null ? "?" : String(spf.lookupCount);
  const suffix = spf.allQualifier ? ` (${spf.allQualifier}all)` : "";
  return `${count}/10${suffix}`;
}

function formatDmarcMetric(dmarc) {
  if (!dmarc.record) return "Missing";
  if (!dmarc.valid) return "Invalid";
  return `p=${dmarc.policy ?? "none"}`;
}

function formatCaaMetric(caaRecords) {
  if (!caaRecords || caaRecords.length === 0) return "None";
  return `${caaRecords.length} record${caaRecords.length === 1 ? "" : "s"}`;
}

function formatMtaStsMetric(mtaSts) {
  if (!mtaSts.record) return "Missing";
  return mtaSts.valid ? `Valid (${mtaSts.id ?? "no id"})` : "Invalid";
}

function renderAuditResult(result) {
  const resultsEl = document.getElementById("audit-results");
  const metricsEl = document.getElementById("audit-metrics");
  const metaEl = document.getElementById("audit-meta");
  const findingsEl = document.getElementById("audit-findings");

  metricsEl.replaceChildren(
    makeMetricCard("SPF lookups", formatSpfMetric(result.spf)),
    makeMetricCard("DMARC policy", formatDmarcMetric(result.dmarc)),
    makeMetricCard(
      "DKIM selectors",
      result.dkimSelectorsFound.length > 0 ? result.dkimSelectorsFound.join(", ") : "None found",
    ),
    makeMetricCard("CAA", formatCaaMetric(result.caaRecords)),
    makeMetricCard("MTA-STS", formatMtaStsMetric(result.mtaSts)),
  );

  const metaItems = [
    makeMetaItem("Domain", result.domain),
    makeMetaItem("Apex", result.apexDomain),
    makeMetaItem("NS", result.nameservers.length > 0 ? result.nameservers.join(", ") : "None"),
    makeMetaItem(
      "A / AAAA",
      [...result.aRecords, ...result.aaaaRecords].length > 0
        ? [...result.aRecords, ...result.aaaaRecords].join(", ")
        : "None",
    ),
    makeMetaItem(
      "MX",
      result.mxRecords.length > 0
        ? result.mxRecords.map((r) => `${r.priority} ${r.exchange}`).join(", ")
        : "None",
    ),
    makeMetaItem("DNS host", result.dnsHost ?? "Unknown"),
    makeMetaItem("Email provider", result.detectedEmailProvider ?? "Unknown"),
  ];
  if (result.caaRecords.length > 0) {
    metaItems.push(
      makeMetaItem(
        "CAA values",
        result.caaRecords.map((r) => `${r.flags} ${r.tag} ${r.value}`).join("; "),
      ),
    );
  }
  metaEl.replaceChildren(...metaItems);

  findingsEl.replaceChildren();
  if (result.findings.length === 0) {
    const empty = el("li", "finding-item");
    empty.append(el("span", "badge badge-pass", "ok"));
    const body = el("div", "finding-body");
    body.append(el("p", "finding-summary", "No DNS or email findings reported in browser mode."));
    empty.append(body);
    findingsEl.append(empty);
  } else {
    for (const finding of result.findings) {
      const li = el("li", "finding-item");
      const badgeClass = SEVERITY_BADGE_CLASS[finding.severity] ?? "badge-info";
      li.append(el("span", `badge ${badgeClass}`, finding.severity));

      const body = el("div", "finding-body");
      const head = el("div", "finding-head");
      head.append(el("span", "finding-code", finding.code));
      head.append(el("span", "finding-cat", finding.category));
      body.append(head);
      body.append(el("p", "finding-summary", finding.summary));
      li.append(body);
      findingsEl.append(li);
    }
  }

  resultsEl.hidden = false;
}

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseSnapshotJson(text, label) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new Error(`${label} is not valid JSON: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!isPlainObject(parsed) || !isPlainObject(parsed.records) || !isPlainObject(parsed.emailSummary)) {
    throw new Error(
      `${label} must be a DnsSnapshotRecord object with "records" and "emailSummary" objects.`,
    );
  }
  return parsed;
}

function renderCutoverDiff() {
  const baselineText = document.getElementById("baseline-json").value;
  const targetText = document.getElementById("target-json").value;
  const statusEl = document.getElementById("cutover-status");
  const resultsEl = document.getElementById("cutover-results");
  const bannerEl = document.getElementById("cutover-banner");
  const checksEl = document.getElementById("cutover-checks");
  const webWrapEl = document.getElementById("cutover-web-changes-wrap");
  const webChangesEl = document.getElementById("cutover-web-changes");
  const mdEl = document.getElementById("cutover-markdown");

  try {
    const baseline = parseSnapshotJson(baselineText, "Baseline snapshot");
    const target = parseSnapshotJson(targetText, "Target snapshot");
    const domain =
      typeof baseline.domain === "string" && baseline.domain.trim()
        ? baseline.domain.trim()
        : typeof target.domain === "string" && target.domain.trim()
          ? target.domain.trim()
          : "unknown";

    const diff = diffDnsCutover(baseline, target);
    const markdown = renderDnsCutoverMarkdown(diff, domain);

    bannerEl.className = `diff-banner ${diff.ok ? "diff-banner-pass" : "diff-banner-fail"}`;
    bannerEl.textContent = diff.ok
      ? `PASS: email and verification records preserved for ${domain}`
      : `FAIL: email or verification regression detected for ${domain}`;

    checksEl.replaceChildren();
    for (const check of diff.checks) {
      const li = el("li", "finding-item");
      const badgeClass = SEVERITY_BADGE_CLASS[check.severity] ?? "badge-info";
      li.append(el("span", `badge ${badgeClass}`, check.severity));
      const body = el("div", "finding-body");
      const head = el("div", "finding-head");
      head.append(el("span", "finding-code", check.id));
      body.append(head);
      body.append(el("p", "finding-summary", check.summary));
      li.append(body);
      checksEl.append(li);
    }

    if (diff.webChanges.length > 0) {
      webChangesEl.replaceChildren(...diff.webChanges.map((change) => el("li", "", change)));
      webWrapEl.hidden = false;
    } else {
      webChangesEl.replaceChildren();
      webWrapEl.hidden = true;
    }

    mdEl.textContent = markdown;
    resultsEl.hidden = false;
    setStatus(
      statusEl,
      `Diff complete for ${domain}: ok=${String(diff.ok)}, checks=${diff.checks.length}, webChanges=${diff.webChanges.length}.`,
      diff.ok ? "ok" : "error",
    );
  } catch (err) {
    resultsEl.hidden = true;
    setStatus(statusEl, err instanceof Error ? err.message : String(err), "error");
  }
}

function loadDemoSnapshots() {
  document.getElementById("baseline-json").value = JSON.stringify(BROKEN_CUTOVER_BASELINE, null, 2);
  document.getElementById("target-json").value = JSON.stringify(BROKEN_CUTOVER_TARGET, null, 2);
  renderCutoverDiff();
}

async function runLiveAudit(rawDomain) {
  const statusEl = document.getElementById("audit-status");
  const resultsEl = document.getElementById("audit-results");
  const submitBtn = document.getElementById("audit-submit");

  submitBtn.disabled = true;
  updateCliCommand(rawDomain);
  setStatus(statusEl, `Querying Cloudflare DoH for ${rawDomain.trim() || "(empty)"}...`);

  try {
    const resolver = createDohResolver();
    const result = await auditDomain(rawDomain, {
      resolver,
      includeHttp: false,
      includeRdap: false,
    });
    renderAuditResult(result);
    updateCliCommand(result.domain);
    setStatus(
      statusEl,
      `Audited ${result.domain} (${result.findings.length} finding${result.findings.length === 1 ? "" : "s"}). HTTP, RDAP, and TLS checks skipped in browser mode.`,
      "ok",
    );
  } catch (err) {
    resultsEl.hidden = true;
    const message = err instanceof Error ? err.message : String(err);
    setStatus(statusEl, message, "error");
  } finally {
    submitBtn.disabled = false;
  }
}

async function captureLiveBaseline() {
  const domainInput = document.getElementById("domain-input");
  const statusEl = document.getElementById("cutover-status");
  const btn = document.getElementById("capture-baseline-btn");
  const rawDomain = domainInput.value;

  btn.disabled = true;
  setStatus(statusEl, `Capturing live DNS snapshot for ${rawDomain.trim() || "(empty)"}...`);

  try {
    const resolver = createDohResolver();
    const snapshot = await captureDnsSnapshot(rawDomain, { resolver });
    document.getElementById("baseline-json").value = JSON.stringify(snapshot, null, 2);
    renderCutoverDiff();
    setStatus(
      statusEl,
      `Captured live baseline for ${snapshot.domain}. Edit target JSON and compare snapshots.`,
      "ok",
    );
  } catch (err) {
    setStatus(statusEl, err instanceof Error ? err.message : String(err), "error");
  } finally {
    btn.disabled = false;
  }
}

function init() {
  const form = document.getElementById("audit-form");
  const domainInput = document.getElementById("domain-input");
  const copyCliBtn = document.getElementById("copy-cli-btn");
  const copyCliStatus = document.getElementById("copy-cli-status");
  const copyMdBtn = document.getElementById("copy-md-btn");
  const copyMdStatus = document.getElementById("copy-md-status");
  const captureBtn = document.getElementById("capture-baseline-btn");
  const loadDemoBtn = document.getElementById("load-demo-btn");
  const runDiffBtn = document.getElementById("run-diff-btn");

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void runLiveAudit(domainInput.value);
  });

  domainInput.addEventListener("input", () => {
    updateCliCommand(domainInput.value);
  });

  for (const chip of document.querySelectorAll("[data-sample-domain]")) {
    chip.addEventListener("click", () => {
      const sample = chip.getAttribute("data-sample-domain") ?? "";
      domainInput.value = sample;
      void runLiveAudit(sample);
    });
  }

  copyCliBtn.addEventListener("click", () => {
    const cmd = document.getElementById("cli-command").textContent ?? "";
    void copyText(cmd, copyCliStatus, "Copied CLI command.");
  });

  copyMdBtn.addEventListener("click", () => {
    const md = document.getElementById("cutover-markdown").textContent ?? "";
    void copyText(md, copyMdStatus, "Copied Markdown report.");
  });

  captureBtn.addEventListener("click", () => {
    void captureLiveBaseline();
  });

  loadDemoBtn.addEventListener("click", () => {
    loadDemoSnapshots();
  });

  runDiffBtn.addEventListener("click", () => {
    renderCutoverDiff();
  });

  updateCliCommand(domainInput.value);
  loadDemoSnapshots();
}

init();
