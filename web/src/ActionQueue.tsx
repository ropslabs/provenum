import type { UseQueryResult } from "@tanstack/react-query";
import { Card, Problem } from "./App";
import { plural, priorityLabel, priorityStyle } from "./format";
import type { Action } from "./types";

// Level 1: the open actions, most urgent first (the server's order). A row
// says what to do and where, what it achieves and how many hosts; the
// reasons are level 2, below the queue when the row is picked.
export function ActionQueue({
  query,
  selected,
  onSelect,
}: {
  query: UseQueryResult<{ actions: Action[] }>;
  selected?: string;
  onSelect: (id: string) => void;
}) {
  return (
    <Card title="Action queue" aside="sorted by priority" className="overflow-hidden">
      {query.isPending && <p className="px-5 pb-5 text-sm text-muted">Loading the actions…</p>}
      {query.isError && (
        <div className="px-5 pb-5">
          <Problem message={`The actions could not be loaded: ${query.error.message}`} />
        </div>
      )}
      {query.isSuccess && query.data.actions.length === 0 && <p className="px-5 pb-5 text-sm text-muted">No open actions.</p>}
      {query.isSuccess && query.data.actions.length > 0 && (
        <ol className="divide-y divide-line border-t border-line">
          {query.data.actions.map((a) => (
            <ActionRow key={a.id} a={a} selected={a.id === selected} onSelect={() => onSelect(a.id)} />
          ))}
        </ol>
      )}
    </Card>
  );
}

function ActionRow({ a, selected, onSelect }: { a: Action; selected: boolean; onSelect: () => void }) {
  const p = priorityStyle(a.priority);
  const kind = a.variant ? `${a.kind} (${a.variant})` : a.kind;
  return (
    <li>
      <button
        type="button"
        onClick={onSelect}
        aria-pressed={selected}
        className={`flex w-full items-start gap-4 border-l-4 px-5 py-4 text-left focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-brand ${
          selected ? "border-l-brand bg-brand-soft" : `${p.edge} hover:bg-page`
        }`}
      >
        <Pill priority={a.priority} />
        <span className="min-w-0 flex-1 space-y-1">
          <span className="block font-medium">{a.title}</span>
          {a.effect && <span className="block text-sm text-ink/80">{a.effect}</span>}
          <span className="block font-mono text-xs text-muted">
            {kind} · {plural(a.hosts.length, "host")}
            {a.in_use > 0 && ` · in use on ${a.in_use}`}
          </span>
        </span>
        <svg viewBox="0 0 20 20" className="mt-1 h-4 w-4 shrink-0 text-muted" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
          <path d="m7.5 4.5 5.5 5.5-5.5 5.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </button>
    </li>
  );
}

export function Pill({ priority }: { priority: number }) {
  return (
    <span className={`shrink-0 rounded px-2 py-0.5 font-mono text-xs font-semibold ${priorityStyle(priority).pill}`}>{priorityLabel(priority)}</span>
  );
}
