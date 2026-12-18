/**
 * Redaction of endpoint detail from text written to a results file. An RPC URL can carry an API
 * key in its userinfo, path or query; a host name or ssh target shows the infrastructure.
 *
 * Two passes:
 * 1. Exact match on every endpoint the config names (RPC URLs, the issuer, signer `http` URLs and
 *    `user@host` targets in signer and infra commands): the whole URL, its scheme-less form,
 *    origin, host, host:port, userinfo parts, path, path segments, query string and query values.
 * 2. A pattern fallback for anything else that looks like an endpoint: `scheme://...` up to the
 *    next whitespace, scheme-less `//host/...` and `host.tld/path`, and the host after DNS and
 *    connect error codes.
 */

/** The parts of a soak config that can name endpoints (a loose shape of SoakConfig). */
export interface EndpointConfig {
  rpc?: Record<string, string>;
  issuer?: string;
  signers?: Record<string, { http?: string; command?: string[] }>;
  infra?: Record<string, { stop?: string[]; start?: string[] }>;
}

/** Exact-match tokens shorter than this are not redacted on their own (too likely to collide). */
const MIN_TOKEN = 4;

/** Every exact-match token for one URL, from the full URL down to its key-like parts. */
export function urlTokens(raw: string): string[] {
  const out = new Set<string>([raw]);
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return [raw];
  }
  out.add(raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, ""));
  out.add(u.origin);
  out.add(u.host);
  out.add(u.hostname);
  if (u.username) out.add(decodeURIComponent(u.username));
  if (u.password) out.add(decodeURIComponent(u.password));
  if (u.username || u.password) out.add(`${u.username}:${u.password}`);
  if (u.pathname.length > 1) {
    out.add(u.pathname);
    out.add(`${u.host}${u.pathname}`);
    for (const seg of u.pathname.split("/")) if (seg) out.add(decodeURIComponent(seg));
  }
  if (u.search) {
    out.add(u.search);
    out.add(u.search.slice(1));
    for (const [k, v] of u.searchParams) {
      out.add(`${k}=${v}`);
      if (v) out.add(v);
    }
  }
  if (u.hash.length > 1) out.add(u.hash.slice(1));
  return [...out];
}

/** `user@host` (optionally `:port`) arguments of operator commands: the target and its host. */
function commandTokens(argv: string[] | undefined): string[] {
  const out: string[] = [];
  for (const arg of argv ?? []) {
    const m = /^(?:([\w.-]+)@)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d+)?$/i.exec(arg);
    if (m?.[2]) out.push(arg, m[2]);
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(arg)) out.push(...urlTokens(arg));
  }
  return out;
}

/** Every endpoint token a config names. */
export function endpointTokens(cfg: EndpointConfig): string[] {
  const tokens: string[] = [];
  for (const url of Object.values(cfg.rpc ?? {})) tokens.push(...urlTokens(url));
  if (cfg.issuer) tokens.push(...urlTokens(cfg.issuer));
  for (const s of Object.values(cfg.signers ?? {})) {
    if (s.http) tokens.push(...urlTokens(s.http));
    tokens.push(...commandTokens(s.command));
  }
  for (const svc of Object.values(cfg.infra ?? {}))
    tokens.push(...commandTokens(svc.stop), ...commandTokens(svc.start));
  return tokens;
}

const escape = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Pass 2: anything shaped like an endpoint, configured or not. */
export function redactPatterns(text: string): string {
  return (
    text
      // scheme://... up to whitespace (a ")" or quote can be part of userinfo or a path)
      .replace(/\b([a-z][a-z0-9+.-]{1,15}):\/\/[^\s<>]+/gi, (_m, scheme: string) => {
        return `<${scheme.toLowerCase()} URL>`;
      })
      // scheme-less //host/...
      .replace(/(^|[^\w:/])\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)+[^\s<>]*/gi, "$1<URL>")
      // host.tld/path and host.tld:port/path
      .replace(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z][a-z0-9-]*(?::\d+)?\/[^\s<>]*/gi, "<URL>")
      // the host or address after DNS and connect error codes
      .replace(
        /\b(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH)\s+(?!<)[^\s,;]+/g,
        "$1 <host>",
      )
  );
}

/** A redactor for one config: exact endpoint matches first, then the pattern fallback. */
export function makeRedactor(cfg: EndpointConfig = {}): (text: string) => string {
  const tokens = [...new Set(endpointTokens(cfg))]
    .filter((t) => t.length >= MIN_TOKEN)
    .sort((a, b) => b.length - a.length);
  const exact = tokens.length ? new RegExp(tokens.map(escape).join("|"), "gi") : undefined;
  return (text: string) =>
    redactPatterns(exact ? text.replace(exact, "<configured endpoint>") : text);
}

let active = makeRedactor();

/** Installs the redactor for the loaded config; every later `redactText` uses it. */
export function configureRedaction(cfg: EndpointConfig): void {
  active = makeRedactor(cfg);
}

/** Redacts endpoint detail from text bound for a results file. */
export const redactText = (text: string): string => active(text);

/** A result's free-text fields redacted; ids, outcomes and hashes untouched. */
export function redactResult<T extends { title: string; expected: string; observed: string }>(
  r: T,
): T {
  return {
    ...r,
    title: redactText(r.title),
    expected: redactText(r.expected),
    observed: redactText(r.observed),
  };
}
