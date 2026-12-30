import type { DnsAuditResult, TlsAuditResult } from "./audit.js";

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";
export type FindingCategory = "dns" | "email" | "tls" | "http" | "platform";

export interface AuditFinding {
  code: string;
  severity: FindingSeverity;
  category: FindingCategory;
  summary: string;
}

export const SEVERITY_RANK: Record<FindingSeverity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function isFindingSeverity(value: string): value is FindingSeverity {
  return value in SEVERITY_RANK;
}

export function meetsFailThreshold(
  findings: AuditFinding[],
  threshold: FindingSeverity,
): boolean {
  const minRank = SEVERITY_RANK[threshold];
  return findings.some((f) => SEVERITY_RANK[f.severity] >= minRank);
}

function addTlsFindings(findings: AuditFinding[], tls: TlsAuditResult): void {
  if (!tls.valid) {
    findings.push({
      code: "tls_invalid",
      severity: "critical",
      category: "tls",
      summary: tls.error
        ? `TLS certificate validation failed: ${tls.error}.`
        : "TLS certificate is invalid or expired.",
    });
  } else if (tls.expiringSoon) {
    findings.push({
      code: "tls_expiring_soon",
      severity: tls.daysRemaining !== null && tls.daysRemaining <= 7 ? "high" : "medium",
      category: "tls",
      summary: `TLS certificate expires in ${tls.daysRemaining} day(s).`,
    });
  }

  if (tls.protocol && (tls.protocol === "TLSv1" || tls.protocol === "TLSv1.1" || tls.protocol === "SSLv3")) {
    findings.push({
      code: "tls_legacy_protocol",
      severity: "high",
      category: "tls",
      summary: `Server negotiated deprecated protocol ${tls.protocol}.`,
    });
  }
}

export function buildAuditFindings(audit: Omit<DnsAuditResult, "findings">): AuditFinding[] {
  const findings: AuditFinding[] = [];

  // Email authentication posture
  if (audit.mxRecords.length > 0) {
    if (!audit.spf.record) {
      findings.push({
        code: "spf_missing",
        severity: "high",
        category: "email",
        summary: "Domain accepts mail (MX present) but publishes no SPF record.",
      });
    }
    if (!audit.dmarc.record) {
      findings.push({
        code: "dmarc_missing",
        severity: "high",
        category: "email",
        summary: "Domain accepts mail (MX present) but publishes no _dmarc record.",
      });
    }
    if (audit.dkimSelectorsFound.length === 0) {
      findings.push({
        code: "dkim_not_found",
        severity: "low",
        category: "email",
        summary: "No common DKIM selector was found on the domain.",
      });
    }
    if (!audit.mtaSts.record) {
      findings.push({
        code: "mta_sts_missing",
        severity: "info",
        category: "email",
        summary: "No _mta-sts policy record found for inbound mail TLS enforcement.",
      });
    }
  }

  if (audit.spf.record) {
    if (audit.spf.allQualifier === "+") {
      findings.push({
        code: "spf_plus_all",
        severity: "critical",
        category: "email",
        summary: "SPF record ends with +all (or unqualified all), permitting any IP to spoof mail.",
      });
    }
    if (audit.spf.recordCount > 1) {
      findings.push({
        code: "spf_multiple_records",
        severity: "high",
        category: "email",
        summary: `Found ${audit.spf.recordCount} SPF records; RFC 7208 allows only one.`,
      });
    }
    if (audit.spf.permerrorRisk && audit.spf.lookupCount !== null && audit.spf.lookupCount > 10) {
      findings.push({
        code: "spf_lookup_limit_exceeded",
        severity: "high",
        category: "email",
        summary: `SPF requires ${audit.spf.lookupCount} DNS lookups, exceeding the RFC 7208 limit of 10.`,
      });
    }
    if (audit.spf.cycleDetected) {
      findings.push({
        code: "spf_include_cycle",
        severity: "high",
        category: "email",
        summary: "SPF include/redirect chain contains a loop.",
      });
    }
    if (audit.spf.hasPtrMechanism) {
      findings.push({
        code: "spf_ptr_deprecated",
        severity: "low",
        category: "email",
        summary: "SPF uses the deprecated ptr mechanism.",
      });
    }
  }

  if (audit.dmarc.record) {
    if (!audit.dmarc.valid) {
      findings.push({
        code: "dmarc_malformed",
        severity: "high",
        category: "email",
        summary: `DMARC record has syntax/validation errors: ${audit.dmarc.errors.join(" ") || audit.dmarc.malformedTags.join(", ")}.`,
      });
    }
    if (audit.dmarc.policy === "none") {
      findings.push({
        code: "dmarc_policy_none",
        severity: "medium",
        category: "email",
        summary: "DMARC is set to p=none (monitor-only) and does not block spoofed mail.",
      });
    }
    if (audit.dmarc.rua.length === 0) {
      findings.push({
        code: "dmarc_missing_rua",
        severity: "low",
        category: "email",
        summary: "DMARC record is missing an aggregate reporting address (rua=).",
      });
    }
  }

  // DNS / RDAP posture
  if (audit.caaRecords.length === 0) {
    findings.push({
      code: "caa_missing",
      severity: "low",
      category: "dns",
      summary: "No CAA records restrict which certificate authorities may issue for this domain.",
    });
  }
  if (audit.rdap.nsMismatch) {
    findings.push({
      code: "rdap_ns_mismatch",
      severity: "medium",
      category: "dns",
      summary: "Registrar RDAP nameservers do not match the live DNS delegation.",
    });
  }
  if (audit.rdap.expiringSoon) {
    findings.push({
      code: "domain_expiring_soon",
      severity:
        audit.rdap.daysUntilExpiration !== null && audit.rdap.daysUntilExpiration <= 14
          ? "high"
          : "medium",
      category: "dns",
      summary: `Domain registration expires in ${audit.rdap.daysUntilExpiration} day(s).`,
    });
  }

  // HTTP / redirect / header posture
  if (audit.http) {
    if (!audit.http.httpsSupported) {
      findings.push({
        code: "https_not_supported",
        severity: "critical",
        category: "tls",
        summary: "Site did not serve a valid HTTPS response.",
      });
    }
    if (audit.http.httpRedirect.redirectLoop || audit.http.httpsRedirect?.redirectLoop) {
      findings.push({
        code: "redirect_loop",
        severity: "high",
        category: "http",
        summary: "Redirect chain entered a loop or exceeded the maximum hop count.",
      });
    }
    if (audit.http.httpRedirect.httpsDowngrade || audit.http.httpsRedirect?.httpsDowngrade) {
      findings.push({
        code: "https_downgrade",
        severity: "critical",
        category: "http",
        summary: "Redirect chain downgraded an HTTPS request to plain HTTP.",
      });
    }
    if (
      audit.http.httpsSupported &&
      !audit.http.httpRedirect.redirectsToHttps &&
      !audit.http.httpRedirect.redirectLoop
    ) {
      findings.push({
        code: "http_no_https_redirect",
        severity: "medium",
        category: "http",
        summary: "Plain http:// requests do not redirect to https://.",
      });
    }
    if (audit.http.httpRedirect.blockedUnsafeRedirect || audit.http.httpsRedirect?.blockedUnsafeRedirect) {
      findings.push({
        code: "unsafe_redirect_blocked",
        severity: "high",
        category: "http",
        summary: "Redirect targeted a non-public host or disallowed URL scheme.",
      });
    }

    const sec = audit.http.securityHeaders;
    if (audit.http.httpsSupported) {
      if (!sec.hsts.present) {
        findings.push({
          code: "hsts_missing",
          severity: "medium",
          category: "http",
          summary: "Strict-Transport-Security header is missing.",
        });
      } else if (!sec.hsts.enabled) {
        findings.push({
          code: "hsts_disabled",
          severity: "medium",
          category: "http",
          summary: "Strict-Transport-Security max-age is set to 0.",
        });
      } else if (sec.hsts.weak) {
        findings.push({
          code: "hsts_weak",
          severity: "low",
          category: "http",
          summary: `Strict-Transport-Security max-age (${sec.hsts.maxAge}s) is below 180 days.`,
        });
      }
    }

    if (!sec.csp.present) {
      findings.push({
        code: "csp_missing",
        severity: "medium",
        category: "http",
        summary: "Content-Security-Policy header is missing.",
      });
    } else if (sec.csp.weak) {
      findings.push({
        code: "csp_weak",
        severity: "low",
        category: "http",
        summary: `Content-Security-Policy has weak directives: ${sec.csp.issues.join(", ")}.`,
      });
    }

    if (!sec.xContentTypeOptions) {
      findings.push({
        code: "x_content_type_options_missing",
        severity: "low",
        category: "http",
        summary: "X-Content-Type-Options header is missing.",
      });
    }
    if (!sec.xFrameOptions && (!sec.csp.present || sec.csp.issues.includes("missing_frame_ancestors"))) {
      findings.push({
        code: "clickjacking_protection_missing",
        severity: "low",
        category: "http",
        summary: "Neither X-Frame-Options nor CSP frame-ancestors is configured.",
      });
    }
    if (!sec.referrerPolicy) {
      findings.push({
        code: "referrer_policy_missing",
        severity: "info",
        category: "http",
        summary: "Referrer-Policy header is missing.",
      });
    }
    if (!sec.permissionsPolicy) {
      findings.push({
        code: "permissions_policy_missing",
        severity: "info",
        category: "http",
        summary: "Permissions-Policy header is missing.",
      });
    }

    for (const warning of sec.eolSoftwareWarnings) {
      findings.push({
        code: "eol_software",
        severity: "high",
        category: "platform",
        summary: `Response header advertises outdated software: ${warning}.`,
      });
    }

    if (audit.http.mixedContentUrls.length > 0) {
      findings.push({
        code: "mixed_content",
        severity: "medium",
        category: "tls",
        summary: `HTTPS page references ${audit.http.mixedContentUrls.length} insecure http:// asset URL(s).`,
      });
    }
  }

  // Optional TLS socket inspection (from ./node adapter)
  if (audit.tls) {
    addTlsFindings(findings, audit.tls);
  }

  // Sort highest severity first, then deterministically by code.
  findings.sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.code.localeCompare(b.code),
  );
  return findings;
}
