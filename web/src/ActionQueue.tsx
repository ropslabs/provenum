import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import { Problem } from "./App";
import { names, plural, priorityClass, priorityLabel } from "./format";
import type { Action } from "./types";

// Level 1: the open actions, most urgent first (the server's order), each
// with why it has its priority and what it causes.
export function ActionQueue() {
  const q = useQuery({ queryKey: ["actions"], queryFn: () => api<{ actions: Action[] }>("/api/v1/actions") });
  return (
    <section aria-labelledby="queue" className="space-y-3">
      <h2 id="queue" className="text-lg font-semibold">
        What to do
      </h2>
      {q.isPending && <p className="text-sm text-slate-500">Loading the actions…</p>}
      {q.isError && <Problem message={`The actions could not be loaded: ${q.error.message}`} />}
      {q.isSuccess && q.data.actions.length === 0 && <p className="text-sm text-slate-500">No open actions.</p>}
      {q.isSuccess && q.data.actions.length > 0 && (
        <ol className="divide-y divide-slate-200 overflow-hidden rounded-lg border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900">
          {q.data.actions.map((a) => (
            <ActionRow key={a.id} a={a} />
          ))}
        </ol>
      )}
    </section>
  );
}

function ActionRow({ a }: { a: Action }) {
  const why = a.reasons.slice(0, 2);
  const more = a.reasons.length - why.length;
  return (
    <li className="flex gap-3 px-4 py-3">
      <span className={`mt-0.5 h-fit shrink-0 rounded px-2 py-0.5 text-xs font-semibold ${priorityClass(a.priority)}`}>{priorityLabel(a.priority)}</span>
      <div className="min-w-0 space-y-1">
        <p className="font-medium">{a.title}</p>
        <ul className="text-sm text-slate-600 dark:text-slate-400">
          {why.map((r) => (
            <li key={r}>{r}</li>
          ))}
          {more > 0 && <li className="text-slate-500">and {plural(more, "more reason")}</li>}
        </ul>
        <p className="text-xs text-slate-500">
          {plural(a.hosts.length, "host")}: {names(a.hosts)}
          {a.in_use > 0 && ` · in use on ${plural(a.in_use, "host")}`}
          {a.impact && a.impact.length > 0 && ` · ${a.impact.join("; ")}`}
        </p>
      </div>
    </li>
  );
}
