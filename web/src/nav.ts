import { useEffect, useState } from "react";

// Navigation in the URL's query (?where=…, ?action=…) until the router
// comes (ROADMAP M4 step 2.3): a page can be shared and the browser's back
// button works.

export type Params = Partial<Record<"where" | "action", string>>;

function read(): Params {
  const q = new URLSearchParams(window.location.search);
  const out: Params = {};
  for (const k of ["where", "action"] as const) {
    const v = q.get(k)?.trim();
    if (v) out[k] = v;
  }
  return out;
}

// href is the address of a page.
export function href(p: Params): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) {
    if (v && v.trim() !== "") q.set(k, v.trim());
  }
  const s = q.toString();
  return s ? `/?${s}` : "/";
}

// navigate opens a page; usePage re-renders with it.
export function navigate(p: Params) {
  window.history.pushState(null, "", href(p));
  window.dispatchEvent(new PopStateEvent("popstate"));
  window.scrollTo(0, 0);
}

export function usePage(): Params {
  const [p, setP] = useState(read);
  useEffect(() => {
    const onPop = () => setP(read());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  return p;
}

// onLink makes a plain left click on a link navigate in the page; other
// clicks (new tab, new window) keep the browser's behaviour.
export function onLink(p: Params) {
  return (ev: React.MouseEvent<HTMLAnchorElement>) => {
    if (ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    ev.preventDefault();
    navigate(p);
  };
}
