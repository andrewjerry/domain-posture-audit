import {
  DEFAULT_DKIM_SELECTORS,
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
    txt: ["google-site-verification=example-verify-001", "v=spf1 include:_spf.example.org -all"],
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
    txt: ["google-site-verification=example-verify-001", "v=spf1 include:_spf.example.org +all"],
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

const byId = (id) => document.getElementById(id);
const domainInput = byId("domain-input");
const baseline = byId("baseline-json");
const target = byId("target-json");
const audit = byId("audit");
const cutover = byId("cutover");
const submit = byId("audit-submit");
const records = byId("record-list");
const expand = byId("expand");
const exampleTarget = JSON.stringify(BROKEN_CUTOVER_TARGET, null, 2);
const exampleBaseline = JSON.stringify(BROKEN_CUTOVER_BASELINE, null, 2);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function status(id, text = "", error = false) {
  const node = byId(id);
  node.classList.toggle("error", error);
  node.textContent = text;
}

function showHeading(heading) {
  heading.focus({ preventScroll: true });
  heading.scrollIntoView({ block: "start" });
}

function updateCommand() {
  const domain = validatePublicDomain(domainInput.value);
  byId("cli-command").textContent = !domain
    ? "Enter a public domain to get the CLI command."
    : cutover.hidden
      ? `npx domain-posture-audit audit ${domain} --fail-on high`
      : `npx domain-posture-audit snapshot ${domain} > before.json`;
  byId("copy-cli-btn").disabled = !domain;
  status("copy-cli-status");
}

function enableCopy(button, source, message) {
  byId(button).addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(byId(source).textContent);
      status(message, "Copied.");
    } catch {
      if (source === "cutover-markdown") byId("report").open = true;
      status(message, "Clipboard unavailable. Select the text and copy it manually.", true);
    }
  });
}

// The core normalizes answers and treats resolver failures as empty sets.
// Observe the same bounded stream to show raw data and detect incomplete runs.
async function lookup(domain, capture) {
  const queries = new Map();
  const resolver = createDohResolver({
    async fetchFn(url, { signal }) {
      const params = new URL(url).searchParams;
      const key = `${params.get("type")} ${params.get("name")}`;
      queries.set(key, null);
      const response = await fetch(url, {
        signal,
        credentials: "omit",
        redirect: "error",
        headers: { Accept: "application/dns-json" },
      });
      if (!response.ok || !response.body) return response;
      const decoder = new TextDecoder();
      let text = "";
      const body = response.body.pipeThrough(
        new TransformStream({
          transform(chunk, controller) {
            controller.enqueue(chunk);
            text += decoder.decode(chunk, { stream: true });
          },
          flush() {
            const data = JSON.parse(text + decoder.decode());
            if (!data.TC && (data.Status === 0 || data.Status === 3)) {
              queries.set(key, data);
            }
          },
        }),
      );
      return new Response(body, { headers: response.headers });
    },
  });

  const result = capture
    ? await captureDnsSnapshot(domain, { resolver })
    : await auditDomain(domain, { resolver, includeHttp: false, includeRdap: false });
  const failures = [...queries.values()].filter((q) => !q).length;
  if (failures) {
    throw new Error(
      `Cloudflare DNS lookup incomplete (${failures} of ${queries.size} queries failed). Try again.`,
    );
  }
  if (queries.get(`A ${result.domain}`)?.Status === 3) {
    throw new Error(`Cloudflare returned NXDOMAIN for ${result.domain}. Check the domain and try again.`);
  }
  return { result, queries };
}

function findingRow({ code, id, severity, summary, category }) {
  const li = el("li");
  li.append(
    el("span", `mono severity ${severity}`, severity),
    el("p", "", summary),
    el("code", "", category ? `${category} / ${code}` : id),
  );
  return li;
}

function renderRecords(result, queries) {
  const { domain, spf, dmarc, mtaSts, dkimSelectorsFound } = result;
  const rows = [];
  function add(label, value, keys, include = () => true) {
    const row = el("details");
    const summary = el("summary");
    summary.append(el("span", "", label), el("code", "", value || "None returned"));
    const answers = el("pre");
    for (const key of keys) {
      const data = (queries.get(key)?.Answer ?? []).filter(include);
      if (!data.length) continue;
      answers.append(el("span", "mono", key));
      for (const answer of data) answers.append(el("code", "", answer.data));
    }
    if (!answers.childElementCount) {
      answers.textContent =
        label === "DKIM"
          ? `No TXT or CNAME answers for these selectors: ${DEFAULT_DKIM_SELECTORS.join(", ")}`
          : `No matching records for ${keys[0]}`;
    }
    row.append(summary, answers);
    rows.push(row);
  }
  const spfValue = spf.record
    ? `${spf.lookupCount ?? "?"}/10 lookups${spf.allQualifier ? " · " + spf.allQualifier + "all" : ""}`
    : "Missing";
  const txtKeys = [...queries.keys()].filter(
    (key) =>
      key.startsWith("TXT ") &&
      !key.includes("._domainkey.") &&
      !key.startsWith("TXT _dmarc.") &&
      !key.startsWith("TXT _mta-sts."),
  );
  add("SPF", spfValue, txtKeys, (answer) => /^"?v=spf1\b/i.test(answer.data));
  add("DMARC", !dmarc.record ? "Missing" : dmarc.valid ? `p=${dmarc.policy}` : "Invalid", [
    `TXT _dmarc.${domain}`,
  ]);
  const selectors =
    dkimSelectorsFound.join(", ") || `None of ${DEFAULT_DKIM_SELECTORS.length} common selectors found`;
  add(
    "DKIM",
    selectors,
    [...queries.keys()].filter((key) => key.includes("._domainkey.")),
  );
  const mxKey = `MX ${domain}`;
  const nullMx = queries.get(mxKey)?.Answer?.some((a) => a.data === "0 .");
  add(
    "MX",
    nullMx ? "0 . (null MX)" : result.mxRecords.map((r) => `${r.priority} ${r.exchange}`).join(", "),
    [mxKey],
  );
  add("MTA-STS", !mtaSts.record ? "Missing" : mtaSts.valid ? `id=${mtaSts.id}` : "Invalid", [
    `TXT _mta-sts.${domain}`,
  ]);
  add("NS", result.nameservers.join(", "), [`NS ${result.apexDomain}`]);
  add("A", result.aRecords.join(", "), [`A ${domain}`]);
  add("AAAA", result.aaaaRecords.join(", "), [`AAAA ${domain}`]);
  add("CNAME", result.wwwCnames.join(", "), [`CNAME www.${domain}`]);
  add("CAA", result.caaRecords.map((r) => `${r.flags} ${r.tag} ${r.value}`).join(", "), [`CAA ${domain}`]);
  const txtKey = `TXT ${domain}`;
  const txtCount = queries.get(txtKey)?.Answer?.filter((a) => a.type === 16).length ?? 0;
  add("TXT", `${txtCount} ${txtCount === 1 ? "record" : "records"}`, [txtKey]);
  records.replaceChildren(...rows);
  expand.textContent = "Expand all";
}

function renderAudit({ result, queries }) {
  byId("audit-heading").textContent = result.domain;
  const time = new Date(result.scannedAt).toLocaleString();
  byId("audit-meta").replaceChildren(
    el("li", "", time),
    el("li", "", `Apex · ${result.apexDomain}`),
    el("li", "", `DNS host · ${result.dnsHost ?? "unknown"}`),
    el("li", "", `Email provider · ${result.detectedEmailProvider ?? "unknown"}`),
  );
  byId("finding-count").textContent = result.findings.length;
  const rows = result.findings.map(findingRow);
  if (!rows.length) rows.push(el("li", "empty", "No DNS or email findings."));
  byId("audit-findings").replaceChildren(...rows);
  renderRecords(result, queries);
  audit.hidden = false;
  showHeading(byId("audit-heading"));
}

function resetDiff() {
  byId("cutover-results").hidden = true;
  byId("report").open = false;
  status("copy-md-status");
  status("snapshot-source");
  status("cutover-status");
  baseline.removeAttribute("aria-invalid");
  target.removeAttribute("aria-invalid");
}

function parseSnapshot(field, name) {
  const invalid = (message) => {
    field.setAttribute("aria-invalid", "true");
    field.focus();
    throw new Error(`${name} snapshot: ${message}`);
  };
  let value;
  try {
    value = JSON.parse(field.value);
  } catch {
    invalid("Paste valid JSON from the snapshot command.");
  }
  const { domain, records, emailSummary } = value ?? {};
  if (
    value?.schemaVersion !== 1 ||
    typeof domain !== "string" ||
    !domain.trim() ||
    !records ||
    !emailSummary
  ) {
    invalid("Use a version 1 snapshot with domain, records and emailSummary.");
  }
  const strings = (items) => Array.isArray(items) && items.every((item) => typeof item === "string");
  for (const key of ["ns", "a", "aaaa", "cname", "wwwCname", "txt"]) {
    if (!strings(records[key])) invalid(`Check records.${key}. Expected an array of strings.`);
  }
  for (const key of ["spfRecords", "dmarcRecords", "dkimSelectors"]) {
    if (!strings(emailSummary[key])) invalid(`Check emailSummary.${key}. Expected an array of strings.`);
  }
  if (
    !Array.isArray(records.mx) ||
    !records.mx.every((mx) => typeof mx?.exchange === "string" && Number.isInteger(mx.priority))
  ) {
    invalid("Check records.mx. Each entry needs a priority and an exchange.");
  }
  if (
    !strings(records.mtaStsTxt ?? []) ||
    !Array.isArray(records.caa ?? []) ||
    records.caa?.some(
      (r) => !Number.isInteger(r?.flags) || typeof r.tag !== "string" || typeof r.value !== "string",
    )
  ) {
    invalid("Check records.caa and records.mtaStsTxt against the CLI output.");
  }
  return value;
}

function compare(example = false) {
  resetDiff();
  try {
    const before = parseSnapshot(baseline, "Baseline");
    const after = parseSnapshot(target, "Target");
    if (before.domain.toLowerCase() !== after.domain.toLowerCase()) {
      target.setAttribute("aria-invalid", "true");
      target.focus();
      throw new Error(`The domains differ. Paste a target snapshot for ${before.domain}.`);
    }
    const diff = diffDnsCutover(before, after);
    const failures = diff.checks.filter((check) => check.severity === "fail").length;
    const banner = byId("cutover-banner");
    banner.textContent = failures ? `${failures} of ${diff.checks.length} checks failed` : "No failed checks";
    byId("cutover-checks").replaceChildren(...diff.checks.map(findingRow));
    byId("changes").hidden = !diff.webChanges.length;
    byId("change-count").textContent = diff.webChanges.length;
    byId("cutover-web-changes").replaceChildren(
      ...diff.webChanges.map((change) => {
        const li = el("li");
        const added = change.split(":")[0].endsWith(" added");
        li.append(
          el("span", `mono severity ${added ? "added" : "fail"}`, added ? "Added" : "Removed"),
          el("code", "", change.replace(/ (added|removed): /, " ")),
        );
        return li;
      }),
    );
    byId("cutover-markdown").textContent = renderDnsCutoverMarkdown(diff, before.domain);
    byId("cutover-results").hidden = false;
    if (baseline.value === exampleBaseline && target.value === exampleTarget) {
      status(
        "snapshot-source",
        "Example data. The cutover drops both MX records and allows all senders in SPF.",
      );
    }
    status("cutover-status", `Compared snapshots for ${before.domain}.`);
    if (!example) showHeading(banner);
  } catch (error) {
    status("cutover-status", error.message, true);
  }
}

function loadExample() {
  baseline.value = exampleBaseline;
  target.value = exampleTarget;
  compare(true);
}

function clearAudit() {
  audit.hidden = true;
  byId("audit-heading").textContent = "";
  domainInput.removeAttribute("aria-invalid");
  status("audit-status");
  updateCommand();
}

function setMode(diff) {
  cutover.hidden = !diff;
  byId("samples").hidden = diff;
  byId("to-snapshots").hidden = !diff;
  byId("audit-mode").setAttribute("aria-pressed", String(!diff));
  byId("diff-mode").setAttribute("aria-pressed", String(diff));
  submit.querySelector("span").textContent = diff ? "Capture baseline" : "Run audit";
  audit.hidden = diff || !byId("audit-heading").textContent;
  domainInput.removeAttribute("aria-invalid");
  status("audit-status");
  updateCommand();
}

async function run(event) {
  event.preventDefault();
  if (submit.disabled) return;
  const capture = !cutover.hidden;
  const domain = validatePublicDomain(domainInput.value);
  if (!capture) clearAudit();
  if (!domain) {
    status(
      "audit-status",
      "Enter a public domain such as example.com. Local names and IP addresses aren’t supported.",
      true,
    );
    domainInput.setAttribute("aria-invalid", "true");
    domainInput.focus();
    return;
  }
  if (
    capture &&
    baseline.value.trim() &&
    baseline.value !== exampleBaseline &&
    !window.confirm("Replace the current baseline with a live snapshot?")
  )
    return;
  const controls = document.querySelectorAll(".hero button, #cutover button");
  controls.forEach((control) => {
    control.disabled = true;
  });
  domainInput.readOnly = baseline.readOnly = target.readOnly = true;
  status("audit-status", `Querying Cloudflare for ${domain}…`);
  try {
    const data = await lookup(domainInput.value, capture);
    status("audit-status");
    if (capture) {
      resetDiff();
      baseline.value = JSON.stringify(data.result, null, 2);
      const useBaseline = !target.value.trim() || target.value === exampleTarget;
      if (useBaseline) target.value = baseline.value;
      status(
        "snapshot-source",
        `Captured ${domain}. ${useBaseline ? "Edit the copy in Target or paste the new snapshot." : "Review the target before comparing."}`,
      );
      showHeading(byId("snapshots"));
    } else {
      renderAudit(data);
    }
  } catch (error) {
    status("audit-status", error.message, true);
  } finally {
    controls.forEach((control) => {
      control.disabled = false;
    });
    domainInput.readOnly = baseline.readOnly = target.readOnly = false;
  }
}

byId("audit-form").addEventListener("submit", run);
domainInput.addEventListener("input", clearAudit);
for (const sample of document.querySelectorAll("[data-sample-domain]")) {
  sample.addEventListener("click", () => {
    domainInput.value = sample.dataset.sampleDomain;
    byId("audit-form").requestSubmit();
  });
}
for (const diff of [false, true]) {
  byId(diff ? "diff-mode" : "audit-mode").addEventListener("click", () => {
    if (cutover.hidden !== diff) return;
    history.replaceState(null, "", diff ? "#cutover" : "#audit");
    setMode(diff);
  });
}
expand.addEventListener("click", () => {
  const open = !!records.querySelector("details:not([open])");
  for (const row of records.children) row.open = open;
});
records.addEventListener(
  "toggle",
  () => {
    expand.textContent = records.querySelector("details:not([open])") ? "Expand all" : "Collapse all";
  },
  true,
);
baseline.addEventListener("input", resetDiff);
target.addEventListener("input", resetDiff);
byId("load-demo-btn").addEventListener("click", () => {
  if (
    (baseline.value === exampleBaseline && target.value === exampleTarget) ||
    window.confirm("Replace both snapshots with the example data?")
  )
    loadExample();
});
byId("run-diff-btn").addEventListener("click", () => compare());
enableCopy("copy-cli-btn", "cli-command", "copy-cli-status");
enableCopy("copy-md-btn", "cutover-markdown", "copy-md-status");
loadExample();
setMode(["#cutover", "#snapshots"].includes(location.hash));
