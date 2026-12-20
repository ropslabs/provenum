import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "./api";
import { Card } from "./App";
import { plural } from "./format";
import type { Watchlist, WatchEntry } from "./types";

// The operator's watchlist (ADR 0015): what an operator watches. A watched
// item with an open finding is an alert (P1, P0 when in CISA KEV), whether
// the package is in use or not. Changing it needs the plan scope; the
// server writes every change to the audit log.

// The action service recomputes at most every 5 s (DefaultInterval):
// what the list changes shows after that.
const recomputeDelay = 6_000;

export function useWatchlist() {
  return useQuery({
    queryKey: ["watchlist"],
    queryFn: () => api<Watchlist>("/api/v1/watchlist/entries"),
    // An entry just added is computed within seconds.
    refetchInterval: (q) => (q.state.data?.entries.some((e) => !e.computed) ? 2_000 : 60_000),
  });
}

function useWatchChange() {
  const qc = useQueryClient();
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["watchlist"] });
    // Priorities change with the list: the summary, the queue and the
    // selected action, once recomputed.
    window.setTimeout(() => void qc.invalidateQueries(), recomputeDelay);
  };
  const add = useMutation({
    mutationFn: (e: { kind: string; value: string }) => api<WatchEntry>("/api/v1/watchlist/entries", { method: "POST", body: e }),
    onSuccess: refresh,
  });
  const remove = useMutation({
    mutationFn: (id: number) => api<WatchEntry>(`/api/v1/watchlist/entries/${id}`, { method: "DELETE" }),
    onSuccess: refresh,
  });
  return { add, remove };
}

export function WatchlistCard() {
  const q = useWatchlist();
  const { add, remove } = useWatchChange();
  const [kind, setKind] = useState("cve");
  const [value, setValue] = useState("");
  const [note, setNote] = useState("");
  const entries = q.data?.entries ?? [];
  const open = entries.filter((e) => e.without_action).length;
  return (
    <Card title="Watchlist" aside={entries.length > 0 ? plural(entries.length, "item") : undefined}>
      {q.isError && <p className="px-5 pb-3 text-sm text-bad">Not available: {q.error.message}</p>}
      {entries.length === 0 && q.isSuccess && (
        <p className="px-5 pb-3 text-sm text-muted">Watch a CVE you just read about, a package or an image: its open findings become alerts.</p>
      )}
      {entries.length > 0 && (
        <ul className="mx-5 mb-3 divide-y divide-line border-t border-line">
          {entries.map((e) => (
            <li key={e.id} className="flex items-start justify-between gap-3 py-2.5">
              <div className="min-w-0">
                <p className="font-mono text-sm font-medium break-all">{e.label}</p>
                {e.also && <p className="text-xs text-muted">{e.also}</p>}
                <p className={`text-sm ${e.without_action ? "text-warn" : "text-muted"}`}>{e.status}</p>
              </div>
              <button
                type="button"
                onClick={() => remove.mutate(e.id)}
                disabled={remove.isPending}
                aria-label={`Stop watching ${e.label}`}
                className="shrink-0 rounded-md border border-line px-2 py-1 text-xs text-muted hover:text-ink disabled:opacity-50"
              >
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
      {open > 0 && (
        <p className="px-5 pb-3 text-xs text-muted">
          {plural(open, "item")} with findings no action fixes: no fix yet (<code className="font-mono">provenum actions --no-fix</code>), not
          installable, or unconfirmed (<code className="font-mono">provenum actions --unconfirmed</code>).
        </p>
      )}
      <form
        className="flex flex-wrap gap-2 px-5 pb-5"
        onSubmit={(ev) => {
          ev.preventDefault();
          if (value.trim() === "") return;
          setNote("");
          add.mutate(
            { kind, value },
            {
              onSuccess: (e) => {
                setValue("");
                setNote(e.note ?? "");
              },
            },
          );
        }}
      >
        <label className="sr-only" htmlFor="watch-kind">
          What to watch
        </label>
        <select id="watch-kind" value={kind} onChange={(ev) => setKind(ev.target.value)} className="rounded-lg border border-line bg-white px-2 py-1.5 text-sm">
          <option value="cve">CVE</option>
          <option value="package">Package</option>
          <option value="binary">Binary package only</option>
          <option value="image">Image</option>
        </select>
        <label className="sr-only" htmlFor="watch-value">
          {kind === "cve" ? "CVE ID" : kind === "package" ? "Package name or pattern, watched as its source package" : kind === "binary" ? "Binary package name or pattern" : "Image name, reference pattern or digest"}
        </label>
        <input
          id="watch-value"
          value={value}
          onChange={(ev) => setValue(ev.target.value)}
          placeholder={kind === "cve" ? "CVE-2024-4577" : kind === "package" ? "openssl or php*" : kind === "binary" ? "libssl3" : "nginx or php:*"}
          className="min-w-0 flex-1 rounded-lg border border-line px-2.5 py-1.5 font-mono text-sm"
        />
        <button type="submit" disabled={add.isPending} className="rounded-lg bg-brand px-3 py-1.5 text-sm font-semibold text-white disabled:opacity-50">
          Watch
        </button>
        {add.isError && (
          <p role="alert" className="w-full text-sm text-bad">
            {add.error.message}
          </p>
        )}
        {note !== "" && !add.isError && (
          <p role="status" className="w-full text-sm text-muted">
            {note}
          </p>
        )}
        {kind === "package" && (
          <p className="w-full text-xs text-muted">
            A package is watched as its source package with all its binary packages (libssl3 → openssl), so the entry holds across
            releases.
          </p>
        )}
      </form>
    </Card>
  );
}

// WatchButton puts an action's source package on the watchlist: all its
// binary packages, on every release.
export function WatchButton({ source }: { source: string }) {
  const q = useWatchlist();
  const { add } = useWatchChange();
  const watched = q.data?.entries.some((e) => e.kind === "package" && e.value === source);
  if (watched) {
    return (
      <span className="rounded-lg border border-line px-4 py-2.5 text-sm text-muted" title="Remove it from the watchlist on the overview">
        Watching {source}
      </span>
    );
  }
  return (
    <span className="flex flex-col">
      <button
        type="button"
        onClick={() => add.mutate({ kind: "package", value: source })}
        disabled={add.isPending || !q.isSuccess}
        title={`Watches the source package ${source} with all its binary packages: its open findings become alerts on every host, in use or not`}
        className="rounded-lg border border-line bg-white px-4 py-2.5 text-sm font-medium hover:border-ink/40 disabled:opacity-60"
      >
        Watch {source}
      </button>
      {add.isError && (
        <span role="alert" className="text-xs text-bad">
          {add.error.message}
        </span>
      )}
    </span>
  );
}
