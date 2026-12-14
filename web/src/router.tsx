import { useEffect, useState } from "react";

// The app's pages and their addresses (ROADMAP M4, ADR 0003 as amended
// 2026-12-14): a few pages need no router library. The server answers every
// path that is not a file with index.html (internal/server/api/ui.go).
//
//   /                  overview
//   /where?q=…         "where does it run?"
//   /actions/{id}      one action
//
// Links are plain <a href> elements, so they can be opened in a new tab and
// shared; a plain left click navigates within the page.

export type Route = { page: "overview" } | { page: "where"; q: string } | { page: "action"; id: string } | { page: "not-found"; path: string };

export function parse(pathname: string, search: string): Route {
  const q = new URLSearchParams(search);
  const [first, second, ...rest] = pathname.split("/").filter((p) => p !== "");
  if (first === undefined) return { page: "overview" };
  if (first === "where" && second === undefined) return { page: "where", q: (q.get("q") ?? "").trim() };
  if (first === "actions" && second !== undefined && rest.length === 0) {
    try {
      return { page: "action", id: decodeURIComponent(second) };
    } catch {
      // a malformed escape: not an action's address
    }
  }
  return { page: "not-found", path: pathname };
}

export function path(r: Route): string {
  switch (r.page) {
    case "overview":
      return "/";
    case "where":
      return r.q.trim() === "" ? "/" : `/where?${new URLSearchParams({ q: r.q.trim() })}`;
    case "action":
      return `/actions/${encodeURIComponent(r.id)}`;
    case "not-found":
      return r.path;
  }
}

// legacy maps the addresses of the query-only navigation (before the
// router: /?where=…, /?action=…) to the pages, so shared links keep
// working.
function legacy(): string | undefined {
  if (window.location.pathname !== "/") return undefined;
  const q = new URLSearchParams(window.location.search);
  const action = q.get("action")?.trim();
  if (action) return path({ page: "action", id: action });
  const where = q.get("where")?.trim();
  if (where) return path({ page: "where", q: where });
  return undefined;
}

// The history entry's state: the address the page was opened from, so a
// page can offer the way back.
type State = { from?: string } | null;

function current(): { route: Route; from?: string } {
  const st = window.history.state as State;
  return { route: parse(window.location.pathname, window.location.search), from: st?.from };
}

// navigate opens an address; useRoute re-renders with it.
export function navigate(to: string, opts: { replace?: boolean } = {}) {
  const from = window.location.pathname + window.location.search;
  if (to === from && !opts.replace) return;
  const state: State = opts.replace ? (window.history.state as State) : { from };
  if (opts.replace) {
    window.history.replaceState(state, "", to);
  } else {
    window.history.pushState(state, "", to);
  }
  window.dispatchEvent(new PopStateEvent("popstate"));
  if (!opts.replace) window.scrollTo(0, 0);
}

export function useRoute(): { route: Route; from?: string } {
  const [r, setR] = useState(() => {
    const old = legacy();
    if (old) window.history.replaceState(null, "", old);
    return current();
  });
  useEffect(() => {
    const onPop = () => setR(current());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  return r;
}

type LinkProps = Omit<React.AnchorHTMLAttributes<HTMLAnchorElement>, "href"> & { to: string };

// Link is an <a href> that navigates within the page on a plain left
// click; other clicks (new tab, new window) keep the browser's behaviour.
export function Link({ to, onClick, ...rest }: LinkProps) {
  return (
    <a
      {...rest}
      href={to}
      onClick={(ev) => {
        onClick?.(ev);
        if (ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
        ev.preventDefault();
        navigate(to);
      }}
    />
  );
}
