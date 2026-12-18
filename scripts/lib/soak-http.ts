/** An issuer HTTP exchange as the soak drill records it (status 0: no HTTP answer at all). */
export interface HttpResult {
  status: number;
  body: string;
  json: Record<string, unknown> | undefined;
  retryAfter: string | null;
  /** `server` response header, lower-cased; null when absent or no answer. */
  server?: string | null;
  /** `cf-ray` response header; null when absent or no answer. */
  cfRay?: string | null;
}

/** Cloudflare's own origin-failure statuses (web server down, connection refused, timeouts, ...). */
const CLOUDFLARE_ORIGIN_ERRORS = new Set([520, 521, 522, 523, 524, 525, 526, 527]);

/**
 * True when the edge, not the issuer, produced the response: a Cloudflare 52x, or a 502 that
 * Cloudflare marks as its own (its `error code: 502` page, or `server: cloudflare` / `cf-ray`
 * headers), and in every case no JSON body. The issuer answers every route in JSON, so a JSON
 * body means the origin answered and the response is classified as the issuer's.
 */
export function cloudflareNoOrigin(r: HttpResult): boolean {
  if (r.json !== undefined) return false;
  if (CLOUDFLARE_ORIGIN_ERRORS.has(r.status)) return true;
  if (r.status !== 502) return false;
  const marked = r.server === "cloudflare" || (r.cfRay ?? "") !== "";
  return marked || /error code: 502|cloudflare/i.test(r.body);
}

/** No answer from the issuer itself: no HTTP response, or the edge answering for a dead origin. */
export const noAnswer = (r: HttpResult): boolean => r.status === 0 || cloudflareNoOrigin(r);

export const httpSummary = (r: HttpResult): string =>
  r.status === 0
    ? `no answer (${r.body.slice(0, 120)})`
    : cloudflareNoOrigin(r)
      ? `no answer (Cloudflare ${String(r.status)}, no issuer body)`
      : `${String(r.status)} ${String(r.json?.code ?? "")}`.trim();

/** Fail closed means no answer or a server-side refusal, never a 2xx-4xx a bad request earns. */
export const failedClosed = (r: HttpResult): boolean =>
  (noAnswer(r) || r.status >= 500) && r.json?.credentialRoot === undefined;

/** O15: issuer /healthz with the credential-root daemon down answers 503, or nothing answers. */
export const healthFailedClosed = (r: HttpResult): boolean => noAnswer(r) || r.status === 503;
