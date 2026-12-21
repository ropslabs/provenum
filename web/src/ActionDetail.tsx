import { useQuery } from "@tanstack/react-query";
import { Pill } from "./ActionQueue";
import { api } from "./api";
import { Problem } from "./App";
import { names, plural } from "./format";
import type { ActionDetail, ActionTarget, HostInfo } from "./types";
import { Link, path } from "./router";
import { WatchButton } from "./Watchlist";

// At most this many hosts in the table; `provenum actions show` lists all.
const maxTargets = 25;

// Level 2 of one action: why it has its priority, what it causes, and per
// host what it changes and what runs there.
export function ActionDetailPanel({ id, hosts }: { id: string; hosts?: HostInfo[] }) {
  const q = useQuery({ queryKey: ["action", id], queryFn: () => api<ActionDetail>(`/api/v1/actions/${encodeURIComponent(id)}`) });
  return (
    <section aria-label="Selected action" className="rounded-xl border border-line bg-white p-5">
      {q.isPending && <p className="text-sm text-muted">Loading the action…</p>}
      {q.isError && <Problem message={`The action could not be loaded: ${q.error.message}`} />}
      {q.isSuccess && <Detail a={q.data} hosts={hosts} />}
    </section>
  );
}

function Detail({ a, hosts }: { a: ActionDetail; hosts?: HostInfo[] }) {
  const os = new Map((hosts ?? []).map((h) => [h.name, osName(h)]));
  const shown = a.targets.slice(0, maxTargets);
  const withPackages = a.targets.some((t) => t.packages && t.packages.length > 0);
  const containers = a.targets.some((t) => t.container);
  const unit = containers ? "container" : "host";
  return (
    <div className="space-y-5">
      <div className="space-y-1">
        <div className="flex items-start gap-3">
          <span className="mt-1">
            <Pill priority={a.priority} />
          </span>
          <h2 className="text-xl font-semibold">{a.title}</h2>
        </div>
        {a.effect && <p className="text-[15px]">{a.effect}</p>}
        <p className="font-mono text-xs text-muted">
          {a.variant ? `${a.kind} (${a.variant})` : a.kind} · {containers && `${plural(a.targets.length, "container")} on `}
          {plural(a.hosts.length, "host")}
          {a.in_use > 0 && ` · in use on ${a.in_use}`} · id {a.id}
        </p>
      </div>

      <Bullets title="Why this priority" items={a.reasons} />
      {a.impact && a.impact.length > 0 && <Bullets title="What it causes" items={a.impact} />}
      {a.not_closed && a.not_closed.length > 0 && <Bullets title="Not closed by this action" items={a.not_closed} />}

      <div className="space-y-2">
        <h3 className="text-xs font-semibold tracking-wider text-muted uppercase">Targets and what runs there</h3>
        <div className="overflow-x-auto rounded-lg border border-line">
          <table className="w-full text-left text-sm">
            <thead className="bg-page text-xs font-semibold">
              <tr>
                <th scope="col" className="px-3 py-2">
                  {containers ? "Container" : "Host"}
                </th>
                {withPackages ? (
                  <>
                    <th scope="col" className="px-3 py-2">
                      Installed
                    </th>
                    <th scope="col" className="px-3 py-2">
                      Fix
                    </th>
                  </>
                ) : (
                  <th scope="col" colSpan={2} className="px-3 py-2">
                    What it does there
                  </th>
                )}
                {!containers && (
                  <th scope="col" className="px-3 py-2">
                    Affected services
                  </th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {shown.map((t) => (
                <TargetRow key={`${t.host_id}/${t.container ?? ""}`} t={t} os={os.get(t.host)} />
              ))}
            </tbody>
          </table>
        </div>
        {a.targets.length > shown.length && (
          <p className="text-xs text-muted">
            and {plural(a.targets.length - shown.length, `more ${unit}`)}: <code className="font-mono">provenum actions show {a.id}</code> lists all
          </p>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        {a.source && <WatchButton source={a.source} />}
        <button
          type="button"
          disabled
          title="Plans come with M6 (ROADMAP); approval only by a human."
          className="rounded-lg bg-brand px-4 py-2.5 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
        >
          Plan this action
        </button>
        <button
          type="button"
          disabled
          title="The evidence view (level 3) comes after this step (ROADMAP, M4)."
          className="rounded-lg border border-line bg-white px-4 py-2.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-60"
        >
          Show evidence
        </button>
        <p className="text-xs text-muted">
          Not available in the UI yet. Evidence: <code className="font-mono">provenum actions show {a.id} --raw</code>
        </p>
      </div>
    </div>
  );
}

function Bullets({ title, items }: { title: string; items: string[] }) {
  return (
    <div className="space-y-1.5">
      <h3 className="text-xs font-semibold tracking-wider text-muted uppercase">{title}</h3>
      <ul className="list-disc space-y-1 pl-5 text-sm">
        {items.map((r) => (
          <li key={r}>{r}</li>
        ))}
      </ul>
    </div>
  );
}

function TargetRow({ t, os }: { t: ActionTarget; os?: string }) {
  const pkgs = t.packages ?? [];
  return (
    <tr className="align-top">
      <td className="px-3 py-2.5">
        {t.container ? (
          <Link to={path({ page: "container", host: t.host, name: t.container })} className="block text-brand hover:underline">
            {t.host}/{t.container}
          </Link>
        ) : (
          <Link to={path({ page: "host", name: t.host })} className="block text-brand hover:underline">
            {t.host}
          </Link>
        )}
        {os && !t.container && <span className="block text-xs text-muted">{os}</span>}
        {t.archived && <span className="block text-xs text-muted">archived</span>}
      </td>
      {pkgs.length > 0 ? (
        <>
          <td className="px-3 py-2.5">
            <Versions values={pkgs.map((p) => p.from)} />
            <span className="block text-xs text-muted">{names(unique(pkgs.map((p) => p.name)))}</span>
          </td>
          <td className="px-3 py-2.5">
            <Versions values={pkgs.map((p) => p.to)} />
          </td>
        </>
      ) : (
        <td colSpan={2} className="px-3 py-2.5">
          {(t.detail ?? []).map((d) => (
            <span key={d} className="block">
              {d}
            </span>
          ))}
        </td>
      )}
      {!t.container && (
        <td className="px-3 py-2.5">
          <Use t={t} />
        </td>
      )}
    </tr>
  );
}

function Versions({ values }: { values: string[] }) {
  return (
    <>
      {unique(values).map((v) => (
        <span key={v} className="block font-mono text-xs">
          {v}
        </span>
      ))}
    </>
  );
}

// What uses the packages there: services, privileged programs, or why
// that is not known (unknown is not "not used": CLAUDE.md, principle 8).
function Use({ t }: { t: ActionTarget }) {
  const parts: React.ReactNode[] = [];
  if (t.used_by && t.used_by.length > 0) {
    parts.push(<span key="by" className="block">{names(t.used_by, 4)}</span>);
  }
  if (t.privileged && t.privileged.length > 0) {
    parts.push(
      <span key="priv" className="block text-xs text-muted" title={t.privileged.join("\n")}>
        {plural(t.privileged.length, "privileged program")}
      </span>,
    );
  }
  for (const u of t.use_unknown ?? []) {
    parts.push(
      <span key={u} className="block text-xs text-warn">
        {u}
      </span>,
    );
  }
  if (parts.length === 0) {
    return <span className="text-muted">{t.use === "no" ? "not in use" : "–"}</span>;
  }
  return <>{parts}</>;
}

function osName(h: HostInfo): string | undefined {
  const a = h.asset;
  if (!a) return undefined;
  if (a.os_id && a.os_version_id) {
    return `${a.os_id.charAt(0).toUpperCase()}${a.os_id.slice(1)} ${a.os_version_id}`;
  }
  return a.os;
}

const unique = (xs: string[]) => [...new Set(xs)];
