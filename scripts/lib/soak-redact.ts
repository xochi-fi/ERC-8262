/**
 * URLs in error text (an RPC URL can carry an API key in its credentials, path or query) are
 * replaced by `<scheme URL>` before anything reaches a results file. The whole URL goes: host,
 * userinfo, port, path, query and fragment.
 */
const URL_PATTERN = /\b([a-z][a-z0-9+.-]{1,15}):\/\/[^\s"'<>`)\]}]+/gi;

export const redactUrls = (text: string): string =>
  text.replace(URL_PATTERN, (_m, scheme: string) => `<${scheme.toLowerCase()} URL>`);

/** A result's free-text fields with URLs redacted; ids, outcomes and hashes untouched. */
export function redactResult<T extends { title: string; expected: string; observed: string }>(
  r: T,
): T {
  return {
    ...r,
    title: redactUrls(r.title),
    expected: redactUrls(r.expected),
    observed: redactUrls(r.observed),
  };
}
