import { useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { ActionDetailPanel } from "./ActionDetail";
import { ActionQueue, isUrgent } from "./ActionQueue";
import { api } from "./api";
import { Problem } from "./App";
import { DataCredits, Sidebar } from "./Sidebar";
import { ago, names, plural, today } from "./format";
import { RoutineCard, RoutineLine } from "./Routine";
import type { Action, HostInfo, RoutineHost, Summary } from "./types";

// The overview answers "what do I do today and why?" without a click:
// level 0 (headline, counts, the routine line, then what needs attention,
// coverage gaps and feeds in one row) and level 1 (the alerts, then the
// routine updates per host), with level 2 of the selected alert next to
// the queue on wide screens, where it stays in view while the queue
// scrolls, and below it on narrow ones. Alerts are P0 and P1; everything
// else is routine updates (ADR 0015). Counts only at levels 0 and 1;
// single advisories come at level 3 (ADR 0014).
export function Overview() {
  const summary = useQuery({ queryKey: ["summary"], queryFn: () => api<Summary>("/api/v1/summary") });
  const actions = useQuery({ queryKey: ["actions"], queryFn: () => api<{ actions: Action[] }>("/api/v1/actions") });
  const routine = useQuery({ queryKey: ["routine"], queryFn: () => api<{ hosts: RoutineHost[] }>("/api/v1/routine") });
  const hosts = useQuery({ queryKey: ["hosts"], queryFn: () => api<{ hosts: HostInfo[] }>("/api/v1/hosts"), refetchInterval: 60_000 });
  const [picked, setPicked] = useState<string>();
  const detail = useRef<HTMLDivElement>(null);

  if (summary.isPending) return <p className="text-sm text-muted">Loading the summary…</p>;
  if (summary.isError) return <Problem message={`The summary could not be loaded: ${summary.error.message}`} />;
  const s = summary.data;
  const list = actions.data?.actions;
  // The first action is shown until another is picked, and again when the
  // picked one is closed: the first urgent one, as the planned ones start
  // folded.
  const selected = list?.find((a) => a.id === picked) ?? list?.find((a) => isUrgent(a.priority)) ?? list?.[0];
  const pick = (id: string) => {
    setPicked(id);
    // Below the queue the panel may be out of view; next to it, it is not.
    if (!window.matchMedia(sideBySide).matches) {
      detail.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  };

  return (
    <div className="space-y-8">
      <Headline s={s} actions={list} hosts={hosts.data?.hosts} />
      <KEVWithoutFix s={s} />
      <Counts s={s} />
      <RoutineLine r={s.routine} />
      <Sidebar s={s} />
      <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <div className="min-w-0 space-y-6">
          <ActionQueue query={actions} containers={s.container_alerts} selected={selected?.id} onSelect={pick} />
          <RoutineCard query={routine} />
        </div>
        {selected && (
          <div ref={detail} className="min-w-0 scroll-mt-4 xl:sticky xl:top-4 xl:max-h-[calc(100vh-2rem)] xl:overflow-y-auto xl:rounded-xl">
            <ActionDetailPanel id={selected.id} hosts={hosts.data?.hosts} />
          </div>
        )}
      </div>
      <DataCredits />
    </div>
  );
}

// Queue and level 2 panel side by side from Tailwind's xl breakpoint on.
const sideBySide = "(min-width: 80rem)";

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

// "2 urgent alerts today, 4 hosts affected": the P0 alerts (actions and
// container alerts, which are not actions until the image actions of
// ROADMAP M3b) and their hosts. Without P0, the P1 alerts; without alerts,
// the routine updates.
function headline(s: Summary, actions?: Action[]): string {
  const a = s.alerts;
  if (a.p0 > 0) {
    const head = `${plural(a.p0, "urgent alert")} today`;
    if (!actions) return head;
    const hosts = new Set(actions.filter((x) => x.priority === 0).flatMap((x) => x.hosts));
    for (const c of s.container_alerts ?? []) {
      if (c.priority === 0) hosts.add(c.host);
    }
    return `${head}, ${plural(hosts.size, "host")} affected`;
  }
  if (a.p1 > 0) return `Nothing urgent today, ${plural(a.p1, "alert")} for this week`;
  if (s.routine.hosts > 0) return "No alerts, only routine updates";
  return "No alerts";
}

// Known exploited vulnerabilities no action fixes: no fix is not no
// urgency (ARCHITECTURE §5.3), so this stays above the counts. Counted per
// source package; the CVEs are in `provenum actions --no-fix --raw`.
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
        What CISA says to do: <code className="font-mono">provenum actions --no-fix --raw</code>
      </p>
    </section>
  );
}

function Counts({ s }: { s: Summary }) {
  const cards = [
    { label: "P0 · act today", n: s.alerts.p0, tone: s.alerts.p0 > 0 ? "text-p0-ink" : "" },
    { label: "P1 · this week", n: s.alerts.p1, tone: s.alerts.p1 > 0 ? "text-p1-ink" : "" },
    { label: "Routine · hosts with updates", n: s.routine.hosts, tone: "" },
    { label: "Unconfirmed · review", n: s.unconfirmed.findings, tone: "" },
  ];
  return (
    <ul className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="Counts">
      {cards.map((c) => (
        <li key={c.label} className="rounded-xl border border-line bg-white px-4 py-4">
          <p className="text-xs text-muted">{c.label}</p>
          <p className={`mt-1 font-display text-3xl font-bold tabular-nums ${c.tone}`}>{c.n.toLocaleString("en")}</p>
        </li>
      ))}
    </ul>
  );
}
