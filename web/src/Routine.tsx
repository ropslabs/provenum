import type { UseQueryResult } from "@tanstack/react-query";
import { Card, Problem } from "./App";
import type { RoutineHost, RoutineSummary } from "./types";

// Routine updates (ADR 0015): everything outside the alert classes, as
// apt upgrade and what follows it. No CVE counts at levels 0 and 1.

// Level 0: one line for the fleet, how many then need a restart or reboot,
// and what keeps updates back.
export function RoutineLine({ r }: { r: RoutineSummary }) {
  const notes: string[] = [];
  if (r.after > 0) notes.push(`${r.after} then ${r.after === 1 ? "needs" : "need"} a restart or reboot`);
  for (const s of r.sources) notes.push(`${s.hosts} of them: ${s.cause}`);
  return (
    <section aria-label="Routine updates" className="rounded-xl border border-line bg-white px-5 py-4">
      <p className="font-semibold">{r.line}</p>
      {notes.length > 0 && <p className="mt-1 text-sm text-muted">{notes.join(" · ")}</p>}
    </section>
  );
}

// Level 1: one line per host, the package sources first when they keep
// the updates back.
export function RoutineCard({ query }: { query: UseQueryResult<{ hosts: RoutineHost[] }> }) {
  return (
    <Card title="Routine updates" aside="apt upgrade, then what follows" className="overflow-hidden">
      {query.isPending && <p className="px-5 pb-5 text-sm text-muted">Loading the routine updates…</p>}
      {query.isError && (
        <div className="px-5 pb-5">
          <Problem message={`The routine updates could not be loaded: ${query.error.message}`} />
        </div>
      )}
      {query.isSuccess && query.data.hosts.length === 0 && <p className="px-5 pb-5 text-sm text-muted">No pending updates.</p>}
      {query.isSuccess && query.data.hosts.length > 0 && (
        <>
          <ul className="divide-y divide-line border-t border-line">
            {query.data.hosts.map((h) => (
              <RoutineRow key={h.host} h={h} />
            ))}
          </ul>
          <p className="border-t border-line px-5 py-3 text-xs text-muted">
            The actions behind them, per package: <code className="font-mono">provenum actions --priority P2,P3 --host HOST</code>
          </p>
        </>
      )}
    </Card>
  );
}

function RoutineRow({ h }: { h: RoutineHost }) {
  // The line without the host, which the row shows in bold.
  const rest = h.line.startsWith(`${h.host} · `) ? h.line.slice(h.host.length + 3) : h.line;
  const tone = h.unknown ? "text-bad" : h.first?.length ? "text-warn" : "text-ink/80";
  return (
    <li className="flex items-baseline gap-4 px-5 py-3">
      <span className="w-36 shrink-0 truncate font-medium" title={h.host}>
        {h.host}
      </span>
      <span className={`min-w-0 flex-1 text-sm ${tone}`}>
        {rest}
        {h.sources && h.sources.length > 0 && <span className="block text-xs text-muted">{h.sources.join("; ")}</span>}
        {h.incomplete && <span className="block text-xs text-muted">{h.incomplete}</span>}
      </span>
    </li>
  );
}
