import { useQuery } from "@tanstack/react-query";
import { api, ApiError } from "./api";
import { Card } from "./App";
import { ago, names, plural } from "./format";
import type { Feeds, FeedInfo, Summary } from "./types";

// At most this many hosts with coverage gaps; the CLI lists all.
const maxGapHosts = 5;

// The row below the counts: what needs attention besides the actions, what
// Provenum does not know, the watchlist as counts and how fresh the data
// is. Side by side on wide screens, as many columns as fit otherwise.
export function Sidebar({ s }: { s: Summary }) {
  return (
    <aside aria-label="Status" className="grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(16rem,1fr))]">
      <Attention s={s} />
      <CoverageGaps s={s} />
      <Watchlist s={s} />
      <FeedFreshness />
    </aside>
  );
}

function Attention({ s }: { s: Summary }) {
  const items: { key: string; head: string; text: string }[] = [];
  if (s.not_installable.findings > 0) {
    items.push({
      key: "ni",
      head: `${plural(s.not_installable.findings, "published fix", "published fixes")} not installable`,
      text: `on ${plural(s.not_installable.hosts, "host")}: ${s.not_installable.causes.map((c) => `${c.cause} (${c.findings})`).join("; ")}`,
    });
  }
  for (const o of s.os_support_ending) {
    items.push({ key: `os-${o.os}`, head: `${o.os}: support ends ${o.ends}`, text: `${names(o.hosts)}. ${o.reason}` });
  }
  if (s.security_support_ended.length > 0) {
    items.push({
      key: "sse",
      head: `${plural(s.security_support_ended.length, "package")} without security support`,
      text: names(s.security_support_ended.map((p) => p.source), 5),
    });
  }
  if (s.security_support_ending.length > 0) {
    items.push({
      key: "ssi",
      head: `${plural(s.security_support_ending.length, "package")}: security support ends soon`,
      text: s.security_support_ending
        .slice(0, 5)
        .map((p) => `${p.source}${p.ends ? ` (${p.ends})` : ""}`)
        .join(", "),
    });
  }
  if (items.length === 0) return null;
  return (
    <Card title="Also needs attention">
      <Rows>
        {items.map((it) => (
          <li key={it.key} className="py-2.5">
            <p className="text-sm font-medium">{it.head}</p>
            <p className="text-sm text-muted">{it.text}</p>
          </li>
        ))}
      </Rows>
    </Card>
  );
}

// What Provenum does not know is not counted as fine (CLAUDE.md,
// principle 8): every gap is shown.
function CoverageGaps({ s }: { s: Summary }) {
  const gaps = s.coverage_gaps;
  return (
    <Card title="Coverage gaps">
      {gaps.length === 0 ? (
        <p className="px-5 pb-5 text-sm text-muted">None: every host and collector reported recently.</p>
      ) : (
        <Rows>
          {gaps.slice(0, maxGapHosts).map((g) => (
            <li key={g.host} className="py-2.5">
              <p className="text-sm font-medium">{g.host}</p>
              {g.gaps.map((x) => (
                <p key={x} className="text-sm text-muted">
                  {x}
                </p>
              ))}
            </li>
          ))}
          {gaps.length > maxGapHosts && (
            <li className="py-2.5 text-xs text-muted">
              and {plural(gaps.length - maxGapHosts, "more host")}: <code className="font-mono">provenum hosts list</code> shows all
            </li>
          )}
        </Rows>
      )}
    </Card>
  );
}

function Watchlist({ s }: { s: Summary }) {
  const w = s.watchlist;
  const rows: [string, number][] = [
    ["Vulnerabilities without a fix", w.advisories],
    ["Hosts concerned", w.hosts],
  ];
  if (w.kev > 0) rows.push(["Of them in CISA KEV", w.kev]);
  rows.push(["Unconfirmed findings, please review", s.unconfirmed.findings]);
  return (
    <Card title="Watchlist">
      <p className="px-5 pb-3 text-sm text-muted">Known issues without a fix yet. Tracked: an action opens when a fix arrives.</p>
      <Rows>
        {rows.map(([label, n]) => (
          <li key={label} className="flex justify-between gap-4 py-2 text-sm">
            <span>{label}</span>
            <span className="font-semibold tabular-nums">{n.toLocaleString("en")}</span>
          </li>
        ))}
      </Rows>
      <p className="px-5 pb-4 text-xs text-muted">
        Details: <code className="font-mono">provenum actions --watchlist</code>
      </p>
    </Card>
  );
}

function FeedFreshness() {
  const q = useQuery({ queryKey: ["feeds"], queryFn: () => api<Feeds>("/api/v1/feeds"), refetchInterval: 60_000 });
  if (q.isError) {
    const none = q.error instanceof ApiError && q.error.status === 503;
    return (
      <Card title="Feed freshness">
        <p className="px-5 pb-5 text-sm text-muted">{none ? "This server does not sync feeds." : `Not available: ${q.error.message}`}</p>
      </Card>
    );
  }
  if (q.isPending) {
    return (
      <Card title="Feed freshness">
        <p className="px-5 pb-5 text-sm text-muted">Loading…</p>
      </Card>
    );
  }
  const feeds = q.data.feeds;
  return (
    <Card title="Feed freshness" aside={q.data.offline ? "offline bundles" : undefined}>
      <Rows>
        {feeds.map((f) => (
          <li key={f.name} className="flex justify-between gap-4 py-2 text-sm" title={f.title}>
            <span>{f.name}</span>
            <FeedState f={f} />
          </li>
        ))}
      </Rows>
      <p className="px-5 pb-4 text-xs text-muted">Sources and licences: at the bottom of the page</p>
    </Card>
  );
}

// The data sources with their licences, below everything: credited on the
// page that shows their data, without stretching the status row.
export function DataCredits() {
  const q = useQuery({ queryKey: ["feeds"], queryFn: () => api<Feeds>("/api/v1/feeds"), refetchInterval: 60_000 });
  if (!q.isSuccess || q.data.feeds.length === 0) return null;
  return (
    <footer className="border-t border-line pt-4 text-xs leading-relaxed text-muted">
      Data: {q.data.feeds.map((f) => f.attribution).join(" · ")}
    </footer>
  );
}

function FeedState({ f }: { f: FeedInfo }) {
  if (f.last_error) {
    return (
      <span className="text-right text-bad" title={f.last_error}>
        failing{f.last_success ? ` · ok ${ago(f.last_success)}` : ""}
      </span>
    );
  }
  if (f.state === "ok") return <span className="text-right text-ok">ok · {ago(f.last_success)}</span>;
  if (f.state === "stale") return <span className="text-right text-warn">stale · {ago(f.last_success)}</span>;
  return (
    <span className="text-right text-bad" title={f.note}>
      {f.state}
    </span>
  );
}

function Rows({ children }: { children: React.ReactNode }) {
  return <ul className="mx-5 mb-3 divide-y divide-line border-t border-line">{children}</ul>;
}
