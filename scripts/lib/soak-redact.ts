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

/** Query parameters whose values are credentials. */
const SECRET_PARAM = /^(?:api[_-]?key|key|token|access[_-]?token|secret|auth|apikey)$/i;

/** Shannon entropy in bits per character. */
function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

/**
 * A path segment that looks like a key: 16+ characters, letters and digits mixed, high entropy,
 * and not a decimal number, a 0x hex value or a plain word.
 */
export function secretLooking(seg: string): boolean {
  if (seg.length < 16) return false;
  if (/^\d+$/.test(seg) || /^0x[0-9a-f]+$/i.test(seg) || /^[a-z_-]+$/i.test(seg)) return false;
  return /[a-z]/i.test(seg) && /\d/.test(seg) && entropy(seg) >= 3;
}

/**
 * Exact-match tokens for one URL: the whole URL, its scheme-less form, origin, host, hostname and
 * userinfo, plus only the secret-looking parts of its path and query (credential parameter values,
 * key-like segments). Other path and query parts are left to the pattern pass: as bare tokens
 * they would rewrite evidence such as chain ids, hashes and words.
 */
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
  if (u.pathname.length > 1) out.add(`${u.host}${u.pathname}`);
  for (const seg of u.pathname.split("/")) {
    const d = decodeURIComponent(seg);
    if (secretLooking(d)) out.add(d);
  }
  for (const [k, v] of u.searchParams) {
    if (v && (SECRET_PARAM.test(k) || secretLooking(v))) out.add(v);
  }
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

/** File extensions that follow a dot like a TLD but never end a host name here. */
const NOT_TLD = new Set(["js", "ts", "mjs", "cjs", "json", "md", "sol", "nr", "toml", "lock", "x"]);

/**
 * A host name, given that the caller saw it followed by "/" or ":<port>" (or after a DNS or
 * connect error code): two or more dotted labels whose last label is letters and not a file
 * extension, or a dotted-quad IPv4 address. A leading 0x-hex label is a value, not a host.
 */
export function hostShaped(host: string): boolean {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return true;
  const labels = host.toLowerCase().split(".");
  if (labels.length < 2 || labels.some((l) => l === "")) return false;
  const tld = labels[labels.length - 1] as string;
  if (!/^[a-z]+$/.test(tld) || NOT_TLD.has(tld)) return false;
  return !/^0x[0-9a-f]*$/.test(labels[0] as string);
}

/** Pass 2: anything shaped like an endpoint, configured or not. */
export function redactPatterns(text: string): string {
  return (
    text
      // scheme://... up to whitespace (a ")" or quote can be part of userinfo or a path)
      .replace(/\b([a-z][a-z0-9+.-]{1,15}):\/\/[^\s<>]+/gi, (_m, scheme: string) => {
        return `<${scheme.toLowerCase()} URL>`;
      })
      // scheme-less //host/...
      .replace(/(^|[^\w:/])\/\/([a-z0-9.-]+)[^\s<>]*/gi, (m, pre: string, host: string) =>
        hostShaped(host) ? `${pre}<URL>` : m,
      )
      // host.tld/path and host.tld:port/path
      .replace(
        /(?<![\w.@/-])([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::\d+)?\/[^\s<>]*/gi,
        (m, host: string) => (hostShaped(host) ? "<URL>" : m),
      )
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
  // Each token also in its percent-encoded form; a %XX escape counts as a boundary.
  const forms = [...new Set(tokens.flatMap((t) => [t, encodeURIComponent(t)]))].sort(
    (a, b) => b.length - a.length,
  );
  const exact = forms.length
    ? new RegExp(
        `(?:(?<![A-Za-z0-9])|(?<=%[0-9A-Fa-f]{2}))(?:${forms.map(escape).join("|")})(?![A-Za-z0-9])`,
        "gi",
      )
    : undefined;
  const plain = (text: string): string =>
    redactPatterns(exact ? text.replace(exact, "<configured endpoint>") : text);
  // A percent-encoded span is also checked decoded; if that view needs redaction, the whole
  // encoded span is replaced by the redacted decoded view.
  return (text: string) =>
    plain(text).replace(/[^\s<>]*%[0-9A-Fa-f]{2}[^\s<>]*/g, (span) => {
      const decoded = percentDecode(span);
      const redacted = plain(decoded);
      return redacted === decoded ? span : redacted;
    });
}

/** %XX-decodes text, leaving malformed escapes as they are. */
export function percentDecode(text: string): string {
  let out = text;
  for (let i = 0; i < 3 && /%[0-9A-Fa-f]{2}/.test(out); i++) {
    const next = out.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        return run;
      }
    });
    if (next === out) break;
    out = next;
  }
  return out;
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
