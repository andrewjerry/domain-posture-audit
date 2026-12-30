import tls from "node:tls";
import type { TlsAuditResult } from "../audit.js";

export interface InspectTlsOptions {
  port?: number;
  servername?: string;
  timeoutMs?: number;
  expiringSoonDays?: number;
  ca?: string | Buffer | Array<string | Buffer>;
  /** Connect to an explicit address/host while validating TLS identity against `host`. */
  connectHost?: string;
  now?: Date;
}

function parseSanNames(subjectAltName: string | undefined): string[] {
  if (!subjectAltName) return [];
  const names: string[] = [];
  for (const part of subjectAltName.split(",")) {
    const trimmed = part.trim();
    if (trimmed.startsWith("DNS:")) {
      names.push(trimmed.slice(4).trim());
    } else if (trimmed.startsWith("IP Address:")) {
      names.push(trimmed.slice(11).trim());
    }
  }
  return names;
}

function formatCommonName(dn: tls.PeerCertificate["issuer"] | undefined): string | null {
  if (!dn) return null;
  if (typeof dn.O === "string" && dn.O.trim()) return dn.O.trim();
  if (typeof dn.CN === "string" && dn.CN.trim()) return dn.CN.trim();
  return null;
}

export function inspectTls(host: string, options: InspectTlsOptions = {}): Promise<TlsAuditResult> {
  const port = options.port ?? 443;
  const servername = options.servername ?? host;
  const connectHost = options.connectHost ?? host;
  const timeoutMs = options.timeoutMs ?? 5000;
  const expiringSoonDays = options.expiringSoonDays ?? 30;
  const nowMs = (options.now ?? new Date()).getTime();

  return new Promise((resolve) => {
    let settled = false;
    const done = (result: TlsAuditResult) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };

    const socket = tls.connect({
      host: connectHost,
      port,
      servername,
      rejectUnauthorized: false,
      ...(options.ca ? { ca: options.ca } : {}),
    });

    socket.setTimeout(timeoutMs);

    socket.once("secureConnect", () => {
      const cert = socket.getPeerCertificate();
      const protocol = socket.getProtocol() ?? null;
      const cipherInfo = socket.getCipher();
      const cipher = cipherInfo?.name ?? null;

      const validFromMs = cert?.valid_from ? Date.parse(cert.valid_from) : Number.NaN;
      const validToMs = cert?.valid_to ? Date.parse(cert.valid_to) : Number.NaN;
      const validFrom = Number.isFinite(validFromMs) ? new Date(validFromMs).toISOString() : null;
      const validTo = Number.isFinite(validToMs) ? new Date(validToMs).toISOString() : null;
      const daysRemaining = Number.isFinite(validToMs)
        ? Math.floor((validToMs - nowMs) / 86_400_000)
        : null;

      const sanNames = parseSanNames(cert?.subjectaltname);
      const identityError = cert?.raw ? tls.checkServerIdentity(servername, cert) : new Error("missing_certificate");
      const sanValid = identityError === undefined;

      const authError = socket.authorized
        ? null
        : typeof socket.authorizationError === "string"
          ? socket.authorizationError
          : socket.authorizationError
            ? String(socket.authorizationError)
            : null;

      const valid =
        socket.authorized === true &&
        sanValid &&
        daysRemaining !== null &&
        daysRemaining > 0 &&
        (!Number.isFinite(validFromMs) || validFromMs <= nowMs);

      const error = authError ?? (identityError ? identityError.message : null);

      done({
        valid,
        issuer: formatCommonName(cert?.issuer),
        subject: formatCommonName(cert?.subject),
        sanNames,
        sanValid,
        validFrom,
        validTo,
        daysRemaining,
        expiringSoon: daysRemaining !== null && daysRemaining <= expiringSoonDays,
        protocol,
        cipher,
        error,
      });
    });

    socket.once("timeout", () => {
      done({
        valid: false,
        issuer: null,
        subject: null,
        sanNames: [],
        sanValid: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        expiringSoon: false,
        protocol: null,
        cipher: null,
        error: "timeout",
      });
    });

    socket.once("error", (err) => {
      done({
        valid: false,
        issuer: null,
        subject: null,
        sanNames: [],
        sanValid: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        expiringSoon: false,
        protocol: null,
        cipher: null,
        error: err.message || "tls_error",
      });
    });
  });
}
