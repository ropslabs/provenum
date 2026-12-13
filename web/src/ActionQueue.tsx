import type { UseQueryResult } from "@tanstack/react-query";
import { useState } from "react";
import { Card, Problem } from "./App";
import { plural, priorityLabel, priorityStyle } from "./format";
import type { Action } from "./types";

// Level 1: the open alerts (P0 and P1, ADR 0015), most urgent first (the
// server's order). A row says what to do and where, what it achieves and
// how many hosts; the reasons are level 2, in the panel next to the queue
// (below it on narrow screens). The server lists P2 and P3 only on
// request (they are routine updates); should a list hold them, they are
// folded behind one row while there is anything more urgent.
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
    <Card title="Alerts" aside="P0 act today · P1 this week" className="overflow-hidden">
      {query.isPending && <p className="px-5 pb-5 text-sm text-muted">Loading the actions…</p>}
      {query.isError && (
        <div className="px-5 pb-5">
          <Problem message={`The actions could not be loaded: ${query.error.message}`} />
        </div>
      )}
      {query.isSuccess && query.data.actions.length === 0 && (
        <p className="px-5 pb-5 text-sm text-muted">No alerts: nothing known exploited or likely exploited in use. Routine updates below.</p>
      )}
      {query.isSuccess && query.data.actions.length > 0 && <Rows actions={query.data.actions} selected={selected} onSelect={onSelect} />}
    </Card>
  );
}

function Rows({ actions, selected, onSelect }: { actions: Action[]; selected?: string; onSelect: (id: string) => void }) {
  const urgent = actions.filter((a) => isUrgent(a.priority));
  const planned = actions.filter((a) => !isUrgent(a.priority));
  const [open, setOpen] = useState(false);
  // Without P0 or P1 there is nothing to fold the planned actions behind.
  const showPlanned = open || urgent.length === 0;
  const row = (a: Action) => <ActionRow key={a.id} a={a} selected={a.id === selected} onSelect={() => onSelect(a.id)} />;
  return (
    <ol className="divide-y divide-line border-t border-line">
      {urgent.map(row)}
      {planned.length > 0 && urgent.length > 0 && (
        <li>
          <button
            type="button"
            onClick={() => setOpen(!open)}
            aria-expanded={open}
            className="flex w-full items-center gap-2 border-l-4 border-l-transparent px-5 py-3 text-left text-sm text-muted hover:bg-page focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-brand"
          >
            <span className="font-medium text-ink">{plural(planned.length, "planned action")}</span>
            <span>· {open ? "hide" : "show"}</span>
            <svg
              viewBox="0 0 20 20"
              className={`ml-auto h-4 w-4 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              aria-hidden="true"
            >
              <path d="m5 8 5 5 5-5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        </li>
      )}
      {showPlanned && planned.map(row)}
    </ol>
  );
}

// P0 (act today) and P1 (this week) are always in view.
export function isUrgent(priority: number): boolean {
  return priority <= 1;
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
