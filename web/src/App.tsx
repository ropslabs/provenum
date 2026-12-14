import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ActionDetailPanel } from "./ActionDetail";
import { api, isUnauthenticated } from "./api";
import { Login } from "./Login";
import { href, navigate, onLink, usePage } from "./nav";
import { Overview } from "./Overview";
import type { HostInfo, WhoAmI } from "./types";
import { SearchBox, WhereResults } from "./Where";

export function App() {
  const who = useQuery({ queryKey: ["whoami"], queryFn: () => api<WhoAmI>("/api/v1/whoami"), refetchInterval: false });
  const page = usePage();
  const where = page.where ?? "";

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
  return (
    <Shell user={who.data.user?.name} search={<SearchBox value={where} onSearch={(q) => navigate({ where: q })} />}>
      {page.action ? (
        <ActionPage id={page.action} from={page.where} />
      ) : where ? (
        <WhereResults q={where} onBack={() => navigate({})} />
      ) : (
        <Overview />
      )}
    </Shell>
  );
}

// ActionPage is one action on its own page, opened from a search result
// (?action=…); back leads to that search.
function ActionPage({ id, from }: { id: string; from?: string }) {
  const hosts = useQuery({ queryKey: ["hosts"], queryFn: () => api<{ hosts: HostInfo[] }>("/api/v1/hosts"), refetchInterval: 60_000 });
  const back = { where: from };
  return (
    <div className="space-y-5">
      <a href={href(back)} onClick={onLink(back)} className="inline-block text-sm text-muted hover:text-ink">
        {from ? `← Where: ${from}` : "← Overview"}
      </a>
      <ActionDetailPanel id={id} hosts={hosts.data?.hosts} />
    </div>
  );
}

// The pages of the navigation. Only the overview exists so far; the others
// are shown so the layout is the final one, and say when they come
// (docs/ROADMAP.md, M4).
const pages = [
  { name: "Overview", ready: true },
  { name: "Actions", ready: false },
  { name: "Assets", ready: false },
  { name: "Journal", ready: false },
  { name: "Feeds", ready: false },
];

function Shell({ user, search, children }: { user?: string; search?: React.ReactNode; children?: React.ReactNode }) {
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
                p.ready ? (
                  <a key={p.name} href="/" aria-current="page" className="rounded-md bg-white/10 px-3 py-2 font-medium">
                    {p.name}
                  </a>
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
