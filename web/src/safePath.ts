// safePath checks a return address (where "back" leads) before the app
// links to it: only a path on this site, starting with one "/" — not "//"
// (another host), no scheme, no backslash (browsers read "/\host" as
// "//host"), no control characters. Anything else is the overview ("/").
//
// The router keeps the return address in the history entry, not in the
// URL; it is checked all the same, as history state can be set by any
// script on the page and survives reloads.
export function safePath(from: unknown): string {
  if (typeof from !== "string" || from.length > 2048) return "/";
  if (!from.startsWith("/") || from.startsWith("//") || from.includes("\\")) return "/";
  for (const ch of from) {
    const c = ch.codePointAt(0) ?? 0;
    if (c < 0x20 || c === 0x7f) return "/";
  }
  // Resolved against any origin, it must stay on that origin.
  const base = "https://provenum.invalid";
  let u: URL;
  try {
    u = new URL(from, base);
  } catch {
    return "/";
  }
  if (u.origin !== base) return "/";
  return u.pathname + u.search + u.hash;
}
