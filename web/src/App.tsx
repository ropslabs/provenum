import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ActionDetailPanel } from "./ActionDetail";
import { AddHostPage } from "./AddHost";
import { AssetsPage, HostPage } from "./Assets";
import { ContainerPage, ContainersPage } from "./Containers";
import { api, isUnauthenticated } from "./api";
import { Login } from "./Login";
import { Overview } from "./Overview";
import { Link, navigate, parse, path, type Route, useRoute } from "./router";
import { safePath } from "./safePath";
import type { HostInfo, WhoAmI } from "./types";
import { DataCredits } from "./Sidebar";
import { SearchBox, WhereResults } from "./Where";

export function App() {
  const who = useQuery({ queryKey: ["whoami"], queryFn: () => api<WhoAmI>("/api/v1/whoami"), refetchInterval: false });
  const { route, from } = useRoute();

  if (who.isPending) {
    return <Shell />;
  }
  if (who.isError) {
    if (isUnauthenticated(who.error)) {
      return <Login />;
    }
    return (
      <Shell>
        <Problem message={`The server did not answer: ${who.error.message}`} />
      </Shell>
    );
  }
  const where = route.page === "where" ? route.q : "";
  const back = <BackLink from={from} />;
  let page: React.ReactNode;
  switch (route.page) {
    case "overview":
      page = <Overview />;
      break;
    case "where":
      page = where ? <WhereResults q={where} back={back} /> : <Overview />;
      break;
    case "action":
      page = <ActionPage id={route.id} back={back} />;
      break;
    case "assets":
      page = <AssetsPage />;
      break;
    case "host":
      page = <HostPage name={route.name} show={route.show} back={back} />;
      break;
    case "add-host":
      page = <AddHostPage host={route.host} back={back} />;
      break;
    case "containers":
      page = <ContainersPage back={back} />;
      break;
    case "container":
      page = <ContainerPage host={route.host} name={route.name} back={back} />;
      break;
    case "not-found":
      page = (
        <div className="space-y-5">
          {back}
          <Problem message={`There is no page at ${route.path}.`} />
        </div>
      );
  }
  return (
    <Shell user={who.data.user?.name} route={route} search={<SearchBox value={where} onSearch={(q) => navigate(path({ page: "where", q }))} />}>
      <div className="space-y-6">
        {page}
        <DataCredits />
      </div>
    </Shell>
  );
}

// BackLink leads to the page this one was opened from, or to the overview
// when it was opened directly (a shared link).
function BackLink({ from }: { from?: string }) {
  const to = safePath(from);
  const [pathname, search = ""] = to.split("?");
  const r = parse(pathname ?? "/", search ? `?${search}` : "");
  const label =
    r.page === "overview"
      ? "Overview"
      : r.page === "where"
        ? `Where: ${r.q}`
        : r.page === "assets"
          ? "Assets"
          : r.page === "containers"
            ? "Containers and images"
            : r.page === "add-host"
              ? "Add host"
            : r.page === "host"
              ? r.name
              : r.page === "container"
                ? `${r.host}/${r.name}`
                : "Back";
  return (
    <Link to={to} className="inline-block text-sm text-muted hover:text-ink">
      ← {label}
    </Link>
  );
}

// ActionPage is one action on its own page (/actions/{id}).
function ActionPage({ id, back }: { id: string; back: React.ReactNode }) {
  const hosts = useQuery({ queryKey: ["hosts"], queryFn: () => api<{ hosts: HostInfo[] }>("/api/v1/hosts"), refetchInterval: 60_000 });
  return (
    <div className="space-y-5">
      {back}
      <ActionDetailPanel id={id} hosts={hosts.data?.hosts} />
    </div>
  );
}

// The pages of the navigation. Only the overview exists so far; the others
// are shown so the layout is the final one, and say when they come
// (docs/ROADMAP.md, M4).
const pages: { name: string; to?: string; current?: Route["page"][] }[] = [
  { name: "Overview", to: "/", current: ["overview"] },
  { name: "Actions" },
  { name: "Assets", to: "/assets", current: ["assets", "host", "containers", "container", "add-host"] },
  { name: "Journal" },
  { name: "Feeds" },
];

function Shell({ user, route, search, children }: { user?: string; route?: Route; search?: React.ReactNode; children?: React.ReactNode }) {
  const queries = useQueryClient();
  const logout = useMutation({
    mutationFn: () => api<void>("/api/v1/session", { method: "DELETE" }),
    onSettled: () => queries.clear(),
  });
  return (
    <div className="min-h-screen">
      <header className="bg-bar text-white">
        <div className="mx-auto flex h-16 max-w-7xl items-center gap-8 px-6">
          <span className="flex items-center gap-2 font-display text-lg font-bold tracking-tight">
            <Logo />
            Provenum
          </span>
          {user && (
            <nav aria-label="Main" className="flex items-center gap-1 text-sm">
              {pages.map((p) =>
                p.to ? (
                  <Link
                    key={p.name}
                    to={p.to}
                    aria-current={route && p.current?.includes(route.page) ? "page" : undefined}
                    className={`rounded-md px-3 py-2 font-medium ${route && p.current?.includes(route.page) ? "bg-white/10" : "text-white/80 hover:bg-white/10 hover:text-white"}`}
                  >
                    {p.name}
                  </Link>
                ) : (
                  <span
                    key={p.name}
                    aria-disabled="true"
                    title={`The ${p.name} page is not built yet (ROADMAP, M4).`}
                    className="cursor-not-allowed rounded-md px-3 py-2 text-white/45"
                  >
                    {p.name}
                  </span>
                ),
              )}
            </nav>
          )}
          {search}
          {user && (
            <div className="ml-auto flex shrink-0 items-center gap-4 text-sm">
              <span className="text-white/90">{user}</span>
              <button
                type="button"
                onClick={() => logout.mutate()}
                className="rounded-md px-2 py-1 text-white/60 hover:bg-white/10 hover:text-white focus-visible:outline-2 focus-visible:outline-brand-mark"
              >
                Log out
              </button>
            </div>
          )}
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-6 py-8">{children}</main>
    </div>
  );
}

export function Logo() {
  return (
    <svg viewBox="0 0 24 24" className="h-6 w-6 text-brand-mark" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
      <path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6L12 3Z" strokeLinejoin="round" />
      <path d="m8.8 12.2 2.2 2.2 4.4-4.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function Problem({ message }: { message: string }) {
  return (
    <p role="alert" className="rounded-lg border border-p0/30 bg-p0-soft px-4 py-3 text-sm text-p0-ink">
      {message}
    </p>
  );
}

// A white card with a heading, as in the design's right column.
export function Card({ title, aside, children, className = "" }: { title: string; aside?: React.ReactNode; children: React.ReactNode; className?: string }) {
  return (
    <section className={`rounded-xl border border-line bg-white ${className}`} aria-label={title}>
      <div className="flex items-baseline justify-between gap-4 px-5 pt-5 pb-3">
        <h2 className="text-base font-semibold">{title}</h2>
        {aside && <span className="text-xs text-muted">{aside}</span>}
      </div>
      {children}
    </section>
  );
}
