import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { ActionDetailPanel } from "./ActionDetail";
import { ActionQueue } from "./ActionQueue";
import { api } from "./api";
import { Problem } from "./App";
import { Sidebar } from "./Sidebar";
import { ago, names, plural, today } from "./format";
import type { Action, HostInfo, Summary } from "./types";

// The overview answers "what do I do today and why?" without a click:
// level 0 (headline, counts, what needs attention) and level 1 (the
// action queue), with level 2 of the selected action below the queue.
// Counts only at levels 0 and 1; single advisories come at level 3
// (ADR 0014).
export function Overview() {
  const summary = useQuery({ queryKey: ["summary"], queryFn: () => api<Summary>("/api/v1/summary") });
  const actions = useQuery({ queryKey: ["actions"], queryFn: () => api<{ actions: Action[] }>("/api/v1/actions") });
  const hosts = useQuery({ queryKey: ["hosts"], queryFn: () => api<{ hosts: HostInfo[] }>("/api/v1/hosts"), refetchInterval: 60_000 });
  const [picked, setPicked] = useState<string>();

  if (summary.isPending) return <p className="text-sm text-muted">Loading the summary…</p>;
  if (summary.isError) return <Problem message={`The summary could not be loaded: ${summary.error.message}`} />;
  const s = summary.data;
  const list = actions.data?.actions;
  // The first action is shown until another is picked, and again when the
  // picked one is closed.
  const selected = list?.find((a) => a.id === picked) ?? list?.[0];

  return (
    <div className="space-y-8">
      <Headline s={s} actions={list} hosts={hosts.data?.hosts} />
      <KEVWithoutFix s={s} />
      <Counts s={s} />
      <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,1fr)_18.75rem]">
        <div className="min-w-0 space-y-6">
          <ActionQueue query={actions} selected={selected?.id} onSelect={setPicked} />
          {selected && <ActionDetailPanel id={selected.id} hosts={hosts.data?.hosts} />}
        </div>
        <Sidebar s={s} />
      </div>
    </div>
  );
}

function Headline({ s, actions, hosts }: { s: Summary; actions?: Action[]; hosts?: HostInfo[] }) {
  const meta = [today(), plural(s.hosts, "host")];
  const scans = (hosts ?? []).map((h) => h.last_scan?.finished_at).filter((t): t is string => !!t);
  if (scans.length > 0) {
    meta.push(`last scan ${ago(scans.reduce((a, b) => (a > b ? a : b)))}`);
  }
  if (s.overview_at) {
    meta.push(`actions updated ${ago(s.overview_at)}`);
  }
  return (
    <div className="space-y-2">
      <p className="text-sm text-muted">{meta.join(" · ")}</p>
      <h1 className="text-4xl font-bold tracking-tight">{headline(s, actions)}</h1>
      <p className="max-w-3xl text-[15px] leading-relaxed text-ink/80">{s.sentence}</p>
    </div>
  );
}

// "2 urgent actions today, 4 hosts affected": the P0 actions and their
// hosts. Without P0, what comes next.
function headline(s: Summary, actions?: Action[]): string {
  const a = s.actions;
  if (a.p0 > 0) {
    const head = `${plural(a.p0, "urgent action")} today`;
    if (!actions) return head;
    const hosts = new Set(actions.filter((x) => x.priority === 0).flatMap((x) => x.hosts));
    return `${head}, ${plural(hosts.size, "host")} affected`;
  }
  if (a.p1 > 0) return `No urgent actions today, ${plural(a.p1, "action")} for this week`;
  if (a.open > 0) return `No urgent actions today, ${plural(a.open, "planned action")}`;
  return "No open actions";
}

// Known exploited vulnerabilities no action fixes: no fix is not no
// urgency (ARCHITECTURE §5.3), so this stays above the counts. Counted per
// source package; the CVEs are in `provenum actions --watchlist --raw`.
function KEVWithoutFix({ s }: { s: Summary }) {
  const k = s.kev_without_fix;
  if (k.advisories === 0) return null;
  return (
    <section aria-label="Known exploited, no fix" className="rounded-xl border border-l-4 border-line border-l-p0 bg-white px-5 py-4">
      <p className="font-semibold">
        {plural(k.advisories, "known exploited vulnerability", "known exploited vulnerabilities")} (CISA KEV) without a fix to install, on{" "}
        {plural(k.hosts, "host")}
        {k.ransomware ? `, ${k.ransomware} used in ransomware campaigns` : ""}
      </p>
      <ul className="mt-1 text-sm text-muted">
        {k.packages.slice(0, 5).map((p) => (
          <li key={p.package}>
            <span className="font-medium text-ink">{p.package}</span>: {plural(p.advisories, "vulnerability", "vulnerabilities")} on {names(p.hosts)}
            {p.why.length > 0 && ` (${p.why.join("; ")})`}
          </li>
        ))}
        {k.packages.length > 5 && <li>and {plural(k.packages.length - 5, "more package")}</li>}
      </ul>
      <p className="mt-2 text-xs text-muted">
        What CISA says to do: <code className="font-mono">provenum actions --watchlist --raw</code>
      </p>
    </section>
  );
}

function Counts({ s }: { s: Summary }) {
  const cards = [
    { label: "P0 · act today", n: s.actions.p0, tone: s.actions.p0 > 0 ? "text-p0-ink" : "" },
    { label: "P1 · this week", n: s.actions.p1, tone: s.actions.p1 > 0 ? "text-p1-ink" : "" },
    { label: "P2–P3 · planned", n: s.actions.p2 + s.actions.p3, tone: "" },
    { label: "Watchlist · no fix yet", n: s.watchlist.advisories, tone: "" },
    { label: "Unconfirmed · review", n: s.unconfirmed.findings, tone: "" },
  ];
  return (
    <ul className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5" aria-label="Counts">
      {cards.map((c) => (
        <li key={c.label} className="rounded-xl border border-line bg-white px-4 py-4">
          <p className="text-xs text-muted">{c.label}</p>
          <p className={`mt-1 font-display text-3xl font-bold tabular-nums ${c.tone}`}>{c.n.toLocaleString("en")}</p>
        </li>
      ))}
    </ul>
  );
}
