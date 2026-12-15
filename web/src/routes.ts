// The app's addresses: parse and path are each other's inverse (tested in
// web/test/routes.test.mjs). No React here, so Node's test runner can load
// it.

export type Route =
  | { page: "overview" }
  | { page: "where"; q: string }
  | { page: "action"; id: string }
  | { page: "assets" }
  | { page: "host"; name: string; show?: Show }
  | { page: "not-found"; path: string };

// Show filters a host's open actions: alerts are P0 and P1, planned P2
// and P3 (/assets/hosts/{name}?show=alerts). Another value shows all.
export type Show = "alerts" | "planned";

function show(v: string | null): Show | undefined {
  return v === "alerts" || v === "planned" ? v : undefined;
}

export function parse(pathname: string, search: string): Route {
  const q = new URLSearchParams(search);
  const [first, second, ...rest] = pathname.split("/").filter((p) => p !== "");
  if (first === undefined) return { page: "overview" };
  if (first === "where" && second === undefined) return { page: "where", q: (q.get("q") ?? "").trim() };
  if (first === "actions" && second !== undefined && rest.length === 0) {
    const id = decode(second);
    if (id !== undefined) return { page: "action", id };
  }
  if (first === "assets" && second === undefined) return { page: "assets" };
  if (first === "assets" && second === "hosts" && rest.length === 1 && rest[0] !== undefined) {
    const name = decode(rest[0]);
    const s = show(q.get("show"));
    if (name !== undefined) return s ? { page: "host", name, show: s } : { page: "host", name };
  }
  return { page: "not-found", path: pathname };
}

// decode undoes a path segment's escapes; undefined for a malformed one.
function decode(segment: string): string | undefined {
  try {
    return decodeURIComponent(segment);
  } catch {
    return undefined;
  }
}

export function path(r: Route): string {
  switch (r.page) {
    case "overview":
      return "/";
    case "where":
      return r.q.trim() === "" ? "/" : `/where?${new URLSearchParams({ q: r.q.trim() })}`;
    case "action":
      return `/actions/${encodeURIComponent(r.id)}`;
    case "assets":
      return "/assets";
    case "host":
      return `/assets/hosts/${encodeURIComponent(r.name)}${r.show ? `?show=${r.show}` : ""}`;
    case "not-found":
      return r.path;
  }
}

