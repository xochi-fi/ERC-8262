/** An issuer HTTP exchange as the soak drill records it (status 0: no HTTP answer at all). */
export interface HttpResult {
  status: number;
  body: string;
  json: Record<string, unknown> | undefined;
  retryAfter: string | null;
  /** `server` response header, lower-cased; null when absent or no answer. Evidence only. */
  server?: string | null;
  /** `cf-ray` response header; null when absent or no answer. Evidence only. */
  cfRay?: string | null;
}

/** Builds an HttpResult from a raw response (headers looked up case-insensitively). */
export function toHttpResult(status: number, text: string, headers: Headers): HttpResult {
  let json: Record<string, unknown> | undefined;
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = undefined;
  }
  return {
    status,
    body: text,
    json,
    retryAfter: headers.get("retry-after"),
    server: headers.get("server")?.toLowerCase() ?? null,
    cfRay: headers.get("cf-ray"),
  };
}

/**
 * Statuses only Cloudflare emits, for an origin it could not reach: 520-527 (origin down,
 * refused, timed out, TLS failures) and 530 (tunnel or origin DNS error). 504 is left out:
 * a gateway timeout is not Cloudflare-specific.
 */
const CLOUDFLARE_ORIGIN_ERRORS = new Set([520, 521, 522, 523, 524, 525, 526, 527, 530]);

/** Cloudflare's own 502 bodies: the plain-text `error code: 502` and its HTML error page. */
const CLOUDFLARE_502_BODY = /^\s*error code: 502\s*$|Cloudflare Ray ID/i;

/**
 * True when the edge, not the issuer, produced the response. The rule rests on the body, never
 * on headers: behind the tunnel every response, the issuer's own included, carries
 * `server: cloudflare` and `cf-ray`. The pinned issuer (xochi-sdk e9602cab,
 * packages/issuer/src/server.ts `send`) answers every route in JSON (only `/metrics` is a
 * plain-text 200), so a JSON body is always the issuer's. Without one, a Cloudflare-only
 * status, or a 502 carrying Cloudflare's own error body, came from the edge.
 */
export function cloudflareNoOrigin(r: HttpResult): boolean {
  if (r.json !== undefined) return false;
  if (CLOUDFLARE_ORIGIN_ERRORS.has(r.status)) return true;
  return r.status === 502 && CLOUDFLARE_502_BODY.test(r.body);
}

/** No answer from the issuer itself: no HTTP response, or the edge answering for a dead origin. */
export const noAnswer = (r: HttpResult): boolean => r.status === 0 || cloudflareNoOrigin(r);

export const httpSummary = (r: HttpResult): string =>
  r.status === 0
    ? `no answer (${r.body.slice(0, 120)})`
    : cloudflareNoOrigin(r)
      ? `no answer (Cloudflare ${String(r.status)}, no issuer body)`
      : `${String(r.status)} ${String(r.json?.code ?? "")}`.trim();

/** Response headers that show which hop answered, for the record. */
export const edgeEvidence = (r: HttpResult): string =>
  r.status === 0 ? "" : ` server=${String(r.server ?? "-")} cf-ray=${String(r.cfRay ?? "-")}`;

/**
 * Fail closed means no answer or a server-side refusal, never a 2xx-4xx a bad request earns
 * (O16, O21). Unchanged by the no-answer rule: every status it adds is already a 5xx.
 */
export const failedClosed = (r: HttpResult): boolean =>
  (noAnswer(r) || r.status >= 500) && r.json?.credentialRoot === undefined;

/** The issuer itself refused (5xx, no witness): R16, where an edge answer must not pass. */
export const issuerRefused = (r: HttpResult): boolean => failedClosed(r) && !noAnswer(r);

/** O15: issuer /healthz with the credential-root daemon down answers 503, or nothing answers. */
export const healthFailedClosed = (r: HttpResult): boolean => noAnswer(r) || r.status === 503;

/** The O20 setup request must have reached the issuer, which then spent its nonce. */
export const reachedIssuer = (r: HttpResult): boolean => !noAnswer(r) && r.status !== 404;
