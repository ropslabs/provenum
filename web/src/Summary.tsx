import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import { Problem } from "./App";
import { ago, names, plural, priorityClass, priorityLabel } from "./format";
import type { Summary } from "./types";

// Level 0: one sentence, the open actions by priority, and what needs
// attention besides them. Counts only; single advisories come at level 3
// (ADR 0014).
export function SummaryPanel() {
  const q = useQuery({ queryKey: ["summary"], queryFn: () => api<Summary>("/api/v1/summary") });
  if (q.isPending) return <p className="text-sm text-slate-500">Loading the summary…</p>;
  if (q.isError) return <Problem message={`The summary could not be loaded: ${q.error.message}`} />;
  const s = q.data;
  const counts = [s.actions.p0, s.actions.p1, s.actions.p2, s.actions.p3];
  return (
    <section aria-labelledby="summary" className="space-y-4">
      <h1 id="summary" className="text-2xl font-semibold leading-snug">
        {s.sentence}
      </h1>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {counts.map((n, p) => (
          <div key={p} className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <span className={`rounded px-2 py-0.5 text-xs font-semibold ${priorityClass(p)}`}>{priorityLabel(p)}</span>
            <p className="mt-2 text-3xl font-semibold tabular-nums">{n}</p>
            <p className="text-sm text-slate-500">{n === 1 ? "open action" : "open actions"}</p>
          </div>
        ))}
      </div>
      <Attention s={s} />
      <Freshness s={s} />
    </section>
  );
}

function Attention({ s }: { s: Summary }) {
  const items: { key: string; text: string; detail?: string; tone: "alert" | "warn" | "info" }[] = [];
  if (s.kev_without_fix.length > 0) {
    const sources = [...new Set(s.kev_without_fix.flatMap((k) => k.sources))];
    const hosts = new Set(s.kev_without_fix.flatMap((k) => k.hosts));
    items.push({
      key: "kev",
      tone: "alert",
      text: `${plural(s.kev_without_fix.length, "known exploited vulnerability", "known exploited vulnerabilities")} without a fix to install, on ${plural(hosts.size, "host")}`,
      detail: `in ${names(sources)}`,
    });
  }
  if (s.coverage_gaps.length > 0) {
    items.push({
      key: "gaps",
      tone: "warn",
      text: `${plural(s.coverage_gaps.length, "host")} with coverage gaps: what Provenum does not know there is not counted as fine`,
      detail: names(s.coverage_gaps.map((g) => g.host)),
    });
  }
  if (s.not_installable.findings > 0) {
    items.push({
      key: "ni",
      tone: "warn",
      text: `${plural(s.not_installable.findings, "published fix", "published fixes")} not installable on ${plural(s.not_installable.hosts, "host")}`,
      detail: s.not_installable.causes.map((c) => `${c.cause} (${c.findings})`).join("; "),
    });
  }
  for (const o of s.os_support_ending) {
    items.push({ key: `os-${o.os}`, tone: "warn", text: `${o.os}: security support ends ${o.ends} on ${plural(o.hosts.length, "host")}`, detail: o.reason });
  }
  if (s.security_support_ended.length > 0) {
    items.push({
      key: "sse",
      tone: "warn",
      text: `${plural(s.security_support_ended.length, "package")} without Debian security support any more`,
      detail: names(s.security_support_ended.map((p) => p.source)),
    });
  }
  if (s.security_support_ending.length > 0) {
    items.push({
      key: "ssi",
      tone: "info",
      text: `${plural(s.security_support_ending.length, "package")} whose Debian security support ends within 90 days`,
      detail: names(s.security_support_ending.map((p) => p.source)),
    });
  }
  if (s.unconfirmed.findings > 0) {
    items.push({
      key: "unc",
      tone: "info",
      text: `${plural(s.unconfirmed.findings, "finding")} unconfirmed on ${plural(s.unconfirmed.hosts, "host")}, to review`,
      detail: s.unconfirmed.kev > 0 ? `${plural(s.unconfirmed.kev, "of them", "of them")} in CISA KEV` : undefined,
    });
  }
  if (s.watchlist.lines > 0) {
    items.push({
      key: "watch",
      tone: "info",
      text: `Watchlist: ${plural(s.watchlist.advisories, "advisory", "advisories")} without a fix yet, on ${plural(s.watchlist.hosts, "host")}`,
    });
  }
  if (items.length === 0) return null;
  const tone = { alert: "border-l-red-600", warn: "border-l-amber-500", info: "border-l-slate-400" };
  return (
    <ul className="space-y-2" aria-label="Needs attention besides the actions">
      {items.map((it) => (
        <li key={it.key} className={`rounded-md border border-l-4 border-slate-200 bg-white px-4 py-2 dark:border-slate-800 dark:bg-slate-900 ${tone[it.tone]}`}>
          <p className="text-sm font-medium">{it.text}</p>
          {it.detail && <p className="text-sm text-slate-500">{it.detail}</p>}
        </li>
      ))}
    </ul>
  );
}

function Freshness({ s }: { s: Summary }) {
  return (
    <p className="text-xs text-slate-500">
      {plural(s.hosts, "host")}. Actions computed {ago(s.overview_at)}.{" "}
      {s.feeds === null
        ? "This server does not sync feeds."
        : s.feeds.map((f) => (
            <span key={f.name} className={f.state === "ok" ? "" : "font-medium text-amber-700 dark:text-amber-400"}>
              {f.title}: {f.state === "ok" ? `updated ${ago(f.last_success)}` : f.state}
              {f.last_error ? ` (${f.last_error})` : ""}.{" "}
            </span>
          ))}
    </p>
  );
}
