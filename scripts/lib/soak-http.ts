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

/** A cf-ray without its colo suffix (`<id>-<colo>`): the colo shows where the runner is. */
export const rayId = (cfRay: string | null | undefined): string =>
  cfRay ? (cfRay.split("-")[0] ?? "") || "-" : "-";

/** What the body is, without its text: a Cloudflare page can name the origin host. */
export function bodyKind(r: HttpResult): string {
  if (r.json !== undefined) return "json";
  if (r.body.trim() === "") return "empty";
  if (/^\s*error code: \d+\s*$/i.test(r.body)) return "cloudflare-text";
  if (/Cloudflare Ray ID/i.test(r.body)) return "cloudflare-page";
  return "other";
}

/** Which hop answered, for the record: server header, cf-ray without colo, body kind. */
export const edgeEvidence = (r: HttpResult): string =>
  r.status === 0
    ? ""
    : ` server=${String(r.server ?? "-")} cf-ray=${rayId(r.cfRay)} body=${bodyKind(r)}`;

/**
 * Fail closed means no answer or a server-side refusal, never a 2xx-4xx a bad request earns
 * (O16, O21). Unchanged by the no-answer rule: every status it adds is already a 5xx.
 */
export const failedClosed = (r: HttpResult): boolean =>
  (noAnswer(r) || r.status >= 500) && r.json?.credentialRoot === undefined;

/**
 * The issuer itself refused (R16): a 5xx with the issuer's JSON body and no witness. The issuer
 * answers in JSON only, so a non-JSON 5xx (the edge, or any proxy in between) does not pass.
 */
export const issuerRefused = (r: HttpResult): boolean =>
  r.status >= 500 && isPlainObject(r.json) && r.json.credentialRoot === undefined;

/** A JSON object body (not null, not an array): the shape of every issuer refusal. */
export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** O15: issuer /healthz with the credential-root daemon down answers 503, or nothing answers. */
export const healthFailedClosed = (r: HttpResult): boolean => noAnswer(r) || r.status === 503;

/**
 * The O20 setup request must have been served by the issuer (200 with its JSON body), so its
 * nonce is spent. A 429, 4xx or 5xx may come before the nonce is spent, so O25's replay would
 * prove nothing; those stop the section instead.
 */
export const reachedIssuer = (r: HttpResult): boolean => r.status === 200 && r.json !== undefined;

/**
 * The recorded text of a request that got no HTTP answer: Node's error code (e.g.
 * `ECONNREFUSED`, `UND_ERR_CONNECT_TIMEOUT`) or a fixed phrase, never the raw message, which
 * can name a host.
 */
export function fetchErrorText(err: unknown): string {
  const code = (err as { cause?: { code?: unknown } } | undefined)?.cause?.code;
  if (typeof code === "string" && /^[A-Z][A-Z0-9_]{1,40}$/.test(code)) return code;
  if (err instanceof Error && err.name === "TimeoutError") return "timeout";
  return "fetch failed";
}

/**
 * Sends a freshly signed request until the issuer answers anything but 429, at most `attempts`
 * times, backing off `baseMs`, 2x, 4x ... (or the issuer's Retry-After, capped at `maxMs`).
 * Returns the last request and its answer, so a caller replays the request that was answered.
 */
export async function retryOn429<T>(
  send: () => Promise<{ request: T; answer: HttpResult }>,
  opts: {
    attempts?: number;
    baseMs?: number;
    maxMs?: number;
    sleep?: (ms: number) => Promise<void>;
  } = {},
): Promise<{ request: T; answer: HttpResult; tries: number }> {
  const attempts = opts.attempts ?? 4;
  const baseMs = opts.baseMs ?? 5_000;
  const maxMs = opts.maxMs ?? 60_000;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  for (let tries = 1; ; tries++) {
    const out = await send();
    if (out.answer.status !== 429 || tries >= attempts) return { ...out, tries };
    const after = Number(out.answer.retryAfter);
    const wait = Number.isFinite(after) && after > 0 ? after * 1000 : baseMs * 2 ** (tries - 1);
    await sleep(Math.min(wait, maxMs));
  }
}
