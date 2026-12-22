import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Pill } from "./ActionQueue";
import { RemoveHost, useCanSetupHosts } from "./AddHost";
import { setupUnfinished } from "./addHost";
import { api } from "./api";
import { Card, Problem } from "./App";
import { ago, names, plural } from "./format";
import { Link, path } from "./router";
import type { Show } from "./routes";
import type { Action, HostInfo, OSSupport, PackageInfo, UpdateList, WorkloadInfo } from "./types";

// The Assets view (ROADMAP M4 step 2.3, ADR 0015 section 4): what runs
// where. /assets lists the hosts; /assets/hosts/{name} is one host with its
// routine updates at level 2, its open actions, containers, services and
// packages. Unknown is never shown as none (principle 8): a value that was
// not collected is "—" or says why.

const hostsQuery = { queryKey: ["hosts"], queryFn: () => api<{ hosts: HostInfo[] }>("/api/v1/hosts"), refetchInterval: 60_000 };

export function AssetsPage() {
  const hosts = useQuery(hostsQuery);
  const canAdd = useCanSetupHosts();
  const [filter, setFilter] = useState("");
  if (hosts.isPending) return <p className="text-sm text-muted">Loading the hosts…</p>;
  if (hosts.isError) return <Problem message={`The hosts could not be loaded: ${hosts.error.message}`} />;
  const f = filter.trim().toLowerCase();
  const list = hosts.data.hosts.filter((h) => !f || h.name.toLowerCase().includes(f) || (h.asset?.os ?? "").toLowerCase().includes(f));
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight">Assets</h1>
          <p className="mt-1 text-sm text-muted">
            {plural(hosts.data.hosts.length, "host")} ·{" "}
            <Link to={path({ page: "containers" })} className="text-brand hover:underline">
              containers and images
            </Link>{" "}
            · packages across hosts: use the search above
          </p>
        </div>
        {canAdd && (
          <Link to={path({ page: "add-host" })} className="rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-strong">
            Add host
          </Link>
        )}
        <label className="text-sm">
          <span className="sr-only">Filter hosts</span>
          <input
            type="search"
            value={filter}
            onChange={(ev) => setFilter(ev.target.value)}
            placeholder="Filter by name or OS"
            className="w-64 rounded-lg border border-line bg-white px-3 py-1.5 text-sm focus:outline-2 focus:outline-brand"
          />
        </label>
      </div>
      <div className="overflow-x-auto rounded-xl border border-line bg-white">
        <table className="w-full text-left text-sm">
          <thead className="bg-page text-xs font-semibold">
            <tr>
              {["Host", "OS support", "Kernel", "Last scan", "Coverage", "Pending updates", "Open actions", "What runs"].map((c) => (
                <th key={c} scope="col" className="px-4 py-2.5 whitespace-nowrap">
                  {c}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {list.map((h) => (
              <HostRow key={h.name} h={h} />
            ))}
          </tbody>
        </table>
        {list.length === 0 && <p className="px-4 py-6 text-sm text-muted">No host matches “{filter}”.</p>}
      </div>
    </div>
  );
}

// SetupLink leads back to a setup that was not finished (a host added, but
// its key not confirmed or its first scan not through).
export function SetupLink({ h }: { h: HostInfo }) {
  const can = useCanSetupHosts();
  if (!can) return <p className="text-xs text-warn">Setup not finished</p>;
  return (
    <Link to={path({ page: "add-host", host: h.name })} className="text-xs font-medium text-warn hover:underline">
      Setup not finished · continue
    </Link>
  );
}

function HostRow({ h }: { h: HostInfo }) {
  return (
    <tr className="align-top">
      <td className="px-4 py-3">
        <Link to={path({ page: "host", name: h.name })} className="font-medium text-brand hover:underline">
          {h.name}
        </Link>
        <p className="text-xs text-muted">{h.asset?.os ?? "never scanned"}</p>
        {setupUnfinished(h) && <SetupLink h={h} />}
      </td>
      <td className="px-4 py-3">
        <Support s={h.support} />
      </td>
      <td className="px-4 py-3">
        <Kernel h={h} short />
      </td>
      <td className="px-4 py-3 whitespace-nowrap">
        <LastScan h={h} />
      </td>
      <td className="px-4 py-3 whitespace-nowrap">
        <Coverage h={h} />
      </td>
      <td className="px-4 py-3">
        <Updates h={h} />
      </td>
      <td className="px-4 py-3 whitespace-nowrap">
        <Actions h={h} />
      </td>
      <td className="px-4 py-3">
        <Runs h={h} />
      </td>
    </tr>
  );
}

export function Support({ s }: { s?: OSSupport }) {
  if (!s) return <span className="text-muted">—</span>;
  const tone =
    s.status === "ended"
      ? "bg-p0-soft text-p0-ink"
      : s.status === "ending" || s.status === "unknown"
        ? "bg-p1-soft text-warn"
        : s.status === "extended"
          ? "bg-p2-soft text-p2-ink"
          : "bg-brand-soft text-ok";
  return (
    <span title={s.reason} className="whitespace-nowrap">
      <span className={`rounded-md px-2 py-0.5 text-xs font-medium ${tone}`}>{s.status}</span>
      {s.ends && <span className="ml-1.5 text-xs text-muted">{s.status === "ended" ? "since" : "until"} {s.ends}</span>}
    </span>
  );
}

function rebootNeeded(h: HostInfo): boolean {
  return !!h.asset && (h.asset.reboot_required === true || h.asset.running_is_newest === false);
}

function Kernel({ h, short }: { h: HostInfo; short?: boolean }) {
  const a = h.asset;
  if (!a?.kernel_running) return <span className="text-muted">—</span>;
  return (
    <span>
      <span className="font-mono text-xs break-all">{a.kernel_running}</span>
      {!short && h.livepatches && h.livepatches.length > 0 && (
        <span className="block text-xs text-muted" title={h.livepatches.join(", ")}>
          Livepatch active, coverage not checked
        </span>
      )}
      {rebootNeeded(h) && (
        <span className="block text-xs text-warn">
          reboot needed{!short && a.running_is_newest === false && a.kernel_newest ? ` (${a.kernel_newest} installed)` : ""}
        </span>
      )}
    </span>
  );
}

function LastScan({ h }: { h: HostInfo }) {
  const s = h.last_scan;
  if (!s) return <span className="text-muted">never</span>;
  return (
    <span title={s.error}>
      <span className={s.status === "ok" ? "" : "text-warn"}>{s.status === "ok" ? ago(s.finished_at) : `${s.status} ${ago(s.finished_at)}`}</span>
      {h.asset?.stale && <span className="block text-xs text-warn">inventory stale</span>}
    </span>
  );
}

function Coverage({ h }: { h: HostInfo }) {
  const c = h.coverage_summary;
  if (!c) return <span className="text-muted">—</span>;
  const bad = c.failed + c.stale;
  if (bad === 0) return <span className="text-ok">{plural(c.ok, "collector")} ok</span>;
  return (
    <span className="text-warn">
      {[c.failed && `${c.failed} failed`, c.stale && `${c.stale} stale`].filter(Boolean).join(", ")} of {c.ok + bad + c.other}
    </span>
  );
}

function Updates({ h }: { h: HostInfo }) {
  const u = h.updates;
  if (!u) return <span className="text-muted">—</span>;
  if (u.unknown) return <span className="text-warn">unknown</span>;
  // Old package lists offer nothing newer: unknown, never up to date.
  if (u.packages === 0 && u.lists_outdated)
    return (
      <span className="text-warn">
        unknown<span className="block text-xs">{u.lists_outdated}</span>
      </span>
    );
  if (u.packages === 0) return <span className="text-ok">up to date</span>;
  return (
    <span>
      {plural(u.packages, "package")}
      {u.phased ? <span className="block text-xs text-muted">{u.phased} phased: apt upgrade may hold back</span> : null}
      {u.lists_outdated && <span className="block text-xs text-warn">or more: {u.lists_outdated}</span>}
      {u.reboot && <span className="block text-xs text-warn">then reboot</span>}
    </span>
  );
}

// Runs says what runs on a host: containers, service units, and processes
// outside units that Provenum knows (procmaps; hosts without systemd run
// nginx and sshd this way). "—" only when nothing was recorded.
function Runs({ h }: { h: HostInfo }) {
  const c = h.counts;
  const parts: string[] = [];
  if (c && c.containers > 0) parts.push(`${c.running}/${plural(c.containers, "container")} running`);
  if (c && c.services > 0) parts.push(plural(c.services, "service"));
  if (c?.processes && c.processes.length > 0) parts.push(names(c.processes, 3));
  if (parts.length === 0) return <span className="text-muted">—</span>;
  return <span>{parts.join(" · ")}</span>;
}

// Actions counts a host's open actions; each count filters the host's
// action list (/assets/hosts/{name}?show=alerts).
function Actions({ h }: { h: HostInfo }) {
  const a = h.actions;
  if (!a) return <span className="text-muted">—</span>;
  if (a.alerts + a.planned === 0) return <span className="text-ok">none</span>;
  const to = (show: Show) => path({ page: "host", name: h.name, show });
  return (
    <span className="flex items-center gap-2 whitespace-nowrap">
      <Pill priority={a.top} />
      {a.alerts > 0 && (
        <Link to={to("alerts")} className="font-medium text-p0-ink hover:underline">
          {plural(a.alerts, "alert")}
        </Link>
      )}
      {a.planned > 0 && (
        <Link to={to("planned")} className="text-muted hover:text-ink hover:underline">
          {a.planned} planned
        </Link>
      )}
    </span>
  );
}

// HostPage is one host (level 2 and 3).
export function HostPage({ name, show, back }: { name: string; show?: Show; back: React.ReactNode }) {
  const enc = encodeURIComponent(name);
  const host = useQuery({ queryKey: ["host", name], queryFn: () => api<HostInfo>(`/api/v1/hosts/${enc}`) });
  return (
    <div className="space-y-5">
      {back}
      {host.isPending && <p className="text-sm text-muted">Loading {name}…</p>}
      {host.isError && <Problem message={`The host could not be loaded: ${host.error.message}`} />}
      {host.data && <Host h={host.data} show={show} />}
    </div>
  );
}

function Host({ h, show }: { h: HostInfo; show?: Show }) {
  const a = h.asset;
  const gaps = (h.gaps ?? []).filter((g) => !g.note);
  const notes = (h.gaps ?? []).filter((g) => g.note);
  return (
    <>
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight">{h.name}</h1>
        <p className="mt-1 text-sm text-muted">
          {a?.os ?? "never scanned"}
          {a?.arch && ` · ${a.arch}`}
          {h.address && ` · ${h.address}`}
          {h.mode && ` · ${h.mode}`}
          {h.archived_at && " · archived"}
        </p>
      </div>
      {setupUnfinished(h) && (
        <p className="rounded-lg border border-p1/40 bg-p1-soft px-4 py-3 text-sm text-warn">
          The setup of this host is not finished, so nothing about it is known yet. <SetupLink h={h} />
        </p>
      )}
      <dl className="grid gap-x-8 gap-y-3 rounded-xl border border-line bg-white p-5 text-sm sm:grid-cols-2 lg:grid-cols-4">
        <Fact label="OS support">
          <Support s={h.support} />
          {h.support?.reason && <p className="mt-1 text-xs text-muted">{h.support.reason}</p>}
        </Fact>
        <Fact label="Kernel">
          <Kernel h={h} />
        </Fact>
        <Fact label="Last scan">
          <LastScan h={h} />
          {h.last_scan?.error && <p className="mt-1 text-xs text-warn">{h.last_scan.error}</p>}
        </Fact>
        <Fact label="Open actions">
          <Actions h={h} />
        </Fact>
      </dl>
      {gaps.length > 0 && (
        <Card title="Not known about this host" aside="never counted as fine">
          <ul className="space-y-1.5 px-5 pb-4 text-sm">
            {gaps.map((g) => (
              <li key={g.detail}>
                <span className="text-warn">{g.short}</span>
                <span className="block text-xs text-muted">{g.detail}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}
      {notes.length > 0 && (
        <Card title="Notes" aside="no alert would come from them">
          <ul className="space-y-1.5 px-5 pb-4 text-sm text-muted">
            {notes.map((g) => (
              <li key={g.detail}>
                {g.short}
                <span className="block text-xs">{g.detail}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}
      <HostActions name={h.name} show={show} />
      <RoutineUpdates name={h.name} />
      <Workloads name={h.name} processes={h.counts?.processes ?? []} />
      <Packages name={h.name} assessed={h.actions !== undefined} />
      {h.security_support && h.security_support.length > 0 && (
        <Card title="Limited security support" aside="debian-security-support">
          <ul className="space-y-1 px-5 pb-4 text-sm">
            {h.security_support.map((s) => (
              <li key={s.source}>
                <span className="font-mono">{s.source}</span>: {s.status}
                {s.ends && ` (${s.ends})`}
                {s.details && <span className="text-muted"> · {s.details}</span>}
              </li>
            ))}
          </ul>
        </Card>
      )}
      {h.coverage && h.coverage.length > 0 && (
        <Card title="Collectors" aside={a?.collector_version ? `provenum-collect ${a.collector_version}` : undefined}>
          <Table head={["Collector", "Status", "Last run", "Last success"]}>
            {h.coverage.map((c) => (
              <tr key={c.collector}>
                <td className="px-5 py-2 font-mono text-xs">{c.collector}</td>
                <td className={`px-5 py-2 ${c.status === "ok" ? "text-ok" : "text-warn"}`} title={c.error}>
                  {c.status}
                  {c.failures ? ` (${plural(c.failures, "failure")})` : ""}
                  {c.error && <span className="block text-xs text-muted">{c.error}</span>}
                </td>
                <td className="px-5 py-2 whitespace-nowrap">{ago(c.last_run)}</td>
                <td className="px-5 py-2 whitespace-nowrap">{c.last_success ? ago(c.last_success) : "never"}</td>
              </tr>
            ))}
          </Table>
        </Card>
      )}
      <RemoveHost h={h} />
    </>
  );
}

export function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs font-semibold tracking-wider text-muted uppercase">{label}</dt>
      <dd className="mt-1">{children}</dd>
    </div>
  );
}

export function Table({ head, children }: { head: string[]; children: React.ReactNode }) {
  return (
    <div className="overflow-x-auto border-t border-line">
      <table className="w-full text-left text-sm">
        <thead className="bg-page text-xs font-semibold">
          <tr>
            {head.map((c) => (
              <th key={c} scope="col" className="px-5 py-2 whitespace-nowrap">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line">{children}</tbody>
      </table>
    </div>
  );
}

// HostActions: the open actions with this host as a target, alerts first;
// show narrows them to the alerts (P0, P1) or the planned ones (P2, P3).
// The host's name is left out of the titles: the page is the host's.
function HostActions({ name, show }: { name: string; show?: Show }) {
  const q = useQuery({ queryKey: ["actions", "all"], queryFn: () => api<{ actions: Action[] }>("/api/v1/actions?priority=all") });
  const card = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (show) card.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [show, q.isSuccess]);
  if (!q.data) return null;
  const mine = q.data.actions.filter((a) => a.hosts.includes(name));
  const shown = mine.filter((a) => (show === "alerts" ? a.priority <= 1 : show === "planned" ? a.priority >= 2 : true));
  const suffix = ` · ${name}`;
  const title = show === "alerts" ? "Alerts on this host (P0, P1)" : show === "planned" ? "Planned actions on this host (P2, P3)" : "Open actions on this host";
  const aside = show ? (
    <Link to={path({ page: "host", name })} className="text-brand hover:underline">
      show all {mine.length}
    </Link>
  ) : mine.length > 0 ? (
    plural(mine.length, "action")
  ) : undefined;
  return (
    <div ref={card} className="scroll-mt-4">
      <Card title={title} aside={aside}>
        {shown.length === 0 ? (
          <p className="px-5 pb-4 text-sm text-muted">None.</p>
        ) : (
          <ul className="divide-y divide-line border-t border-line">
            {shown.map((a) => (
              <li key={a.id} className="flex items-start gap-3 px-5 py-2.5 text-sm">
                <Pill priority={a.priority} />
                <span>
                  <Link to={path({ page: "action", id: a.id })} className="font-medium text-brand hover:underline">
                    {a.title.endsWith(suffix) ? a.title.slice(0, -suffix.length) : a.title}
                  </Link>
                  {a.effect && <span className="block text-xs text-muted">{a.effect}</span>}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

// RoutineUpdates: level 2 of the host's routine updates (ADR 0015,
// section 4): each pending package, whether it brings a security fix, and
// what follows.
function RoutineUpdates({ name }: { name: string }) {
  const q = useQuery({ queryKey: ["updates", name], queryFn: () => api<UpdateList>(`/api/v1/hosts/${encodeURIComponent(name)}/updates`) });
  const [securityOnly, setSecurityOnly] = useState(false);
  if (q.isPending) return null;
  if (q.isError) return <Problem message={`The pending updates could not be loaded: ${q.error.message}`} />;
  const l = q.data;
  if (l.unknown || (l.updates.length === 0 && l.lists_outdated)) {
    return (
      <Card title="Pending updates" aside="unknown">
        <p className="px-5 pb-4 text-sm text-warn">
          {l.unknown
            ? `Unknown: ${l.unknown}.`
            : `Unknown: ${l.lists_outdated}. Refresh package lists, then scan again.`}
        </p>
      </Card>
    );
  }
  const shown = securityOnly ? l.updates.filter((u) => (u.advisories?.length ?? 0) > 0) : l.updates;
  const outdated = l.lists_outdated ? `${l.lists_outdated}: more updates may be pending. Refresh package lists, then scan again.` : undefined;
  const after = [l.restart && l.restart.length > 0 && `restart ${names(l.restart, 6)}`, l.reboot && "reboot (a new kernel)"].filter(Boolean);
  const phased = l.updates.filter((u) => u.phased !== undefined).length;
  const aside =
    l.updates.length === 0
      ? "up to date"
      : l.security_unknown
        ? `${plural(l.updates.length, "package")} · security fixes unknown`
        : `${plural(l.updates.length, "package")} · ${l.security} with security fixes`;
  return (
    <Card title="Pending updates" aside={aside}>
      <div className="space-y-1 px-5 pb-3 text-sm">
        {l.security_unknown && <p className="text-warn">Which bring security fixes is unknown: {l.security_unknown}.</p>}
        {after.length > 0 && <p>Afterwards: {after.join("; ")}.</p>}
        {phased > 0 && (
          <p className="text-muted">
            {phased} phased: Ubuntu rolls {phased === 1 ? "it" : "them"} out in stages, so apt upgrade may hold {phased === 1 ? "it" : "them"} back on
            this host for now; apt list --upgradable lists {phased === 1 ? "it" : "them"}.
          </p>
        )}
        {[outdated, l.restart_unknown, l.incomplete].filter(Boolean).map((n) => (
          <p key={n} className="text-warn">
            {n}
          </p>
        ))}
        {l.updates.length > 0 && !l.security_unknown && (
          <label className="flex items-center gap-2 text-muted">
            <input type="checkbox" checked={securityOnly} onChange={(ev) => setSecurityOnly(ev.target.checked)} />
            Only packages with security fixes
          </label>
        )}
      </div>
      {shown.length > 0 && (
        <Table head={["Package", "Installed", "Candidate", "Security fixes", "Restart"]}>
          {shown.map((u) => (
            <tr key={`${u.name}:${u.arch}`}>
              <td className="px-5 py-2 font-mono text-xs">{u.name}</td>
              <td className="px-5 py-2 font-mono text-xs break-all text-muted">{u.installed}</td>
              <td className="px-5 py-2 font-mono text-xs break-all">
                {u.candidate}
                {u.phased !== undefined && <span className="block font-sans text-muted">phased, {u.phased} %</span>}
              </td>
              <td className="px-5 py-2 whitespace-nowrap" title={u.advisories?.join(", ")}>
                {u.advisories && u.advisories.length > 0 ? (
                  <>
                    {plural(u.advisories.length, "advisory", "advisories")}
                    {u.kev ? <span className="ml-1 font-medium text-p0-ink">{u.kev} KEV</span> : null}
                  </>
                ) : (
                  <span className="text-muted">{l.security_unknown ? "unknown" : "—"}</span>
                )}
              </td>
              <td className="px-5 py-2">{u.reboot ? <span className="text-warn">reboot</span> : names(u.used_by ?? [], 3)}</td>
            </tr>
          ))}
        </Table>
      )}
    </Card>
  );
}

function Workloads({ name, processes }: { name: string; processes: string[] }) {
  const q = useQuery({
    queryKey: ["workloads", name],
    queryFn: () => api<{ workloads: WorkloadInfo[] }>(`/api/v1/hosts/${encodeURIComponent(name)}/workloads`),
  });
  if (!q.data) return null;
  const containers = q.data.workloads.filter((w) => w.kind === "container");
  const services = q.data.workloads.filter((w) => w.kind === "unit" && w.unit_type === "service");
  return (
    <>
      <Card title="Containers" aside={containers.length > 0 ? plural(containers.length, "container") : undefined}>
        {containers.length === 0 ? (
          <p className="px-5 pb-4 text-sm text-muted">None recorded (see the containers collector below).</p>
        ) : (
          <Table head={["Container", "Image", "State", "Base OS", "Packages"]}>
            {containers.map((c) => (
              <tr key={c.id ?? c.name}>
                <td className="px-5 py-2">
                  <Link to={path({ page: "container", host: name, name: c.name })} className="text-brand hover:underline">
                    {c.name}
                  </Link>
                  {c.compose_project && <span className="block text-xs text-muted">compose {c.compose_project}/{c.compose_service}</span>}
                </td>
                <td className="px-5 py-2 font-mono text-xs break-all">{c.image}</td>
                <td className="px-5 py-2">{c.state}</td>
                <td className="px-5 py-2">{c.os || <span className="text-muted">—</span>}</td>
                <td className={`px-5 py-2 ${c.inventory_status === "ok" ? "" : "text-warn"}`} title={c.inventory_error}>
                  {c.inventory_status === "ok" ? "collected" : c.inventory_status ? `not collected: ${c.inventory_error || c.inventory_status}` : "—"}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
      <Card title="Services" aside={services.length > 0 ? plural(services.length, "service unit") : undefined}>
        {processes.length > 0 && (
          <p className="px-5 pb-3 text-sm">
            Running outside units: <span className="font-mono text-xs">{processes.join(", ")}</span>
            <span className="block text-xs text-muted">processes that use the host's packages (procmaps)</span>
          </p>
        )}
        {services.length === 0 ? (
          processes.length === 0 && <p className="px-5 pb-4 text-sm text-muted">None recorded (see the systemd collector below).</p>
        ) : (
          <Table head={["Unit", "State", "Package"]}>
            {services.map((u) => (
              <tr key={u.name}>
                <td className="px-5 py-2 font-mono text-xs">{u.name}</td>
                <td className={`px-5 py-2 ${u.state === "failed" ? "text-warn" : ""}`}>
                  {u.state}
                  {u.sub_state && ` (${u.sub_state})`}
                </td>
                <td className="px-5 py-2 font-mono text-xs">{u.package || <span className="text-muted">—</span>}</td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
    </>
  );
}

// Packages: loaded when opened, filtered by name or source.
// Packages lists a host's packages on request. The origin is known where
// the host was assessed: its distribution's (the API names it), or the
// repository of a package that is not (ADR 0015, section 2).
// With container, the packages of one of the host's containers.
export function Packages({ name, assessed, container }: { name: string; assessed: boolean; container?: string }) {
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState("");
  const q = useQuery({
    queryKey: ["packages", name, container ?? ""],
    queryFn: () =>
      api<{ packages: PackageInfo[]; distribution?: string }>(
        `/api/v1/hosts/${encodeURIComponent(name)}/packages${container ? `?${new URLSearchParams({ container })}` : ""}`,
      ),
    enabled: open,
  });
  const f = filter.trim().toLowerCase();
  const list = (q.data?.packages ?? []).filter((p) => !f || p.name.includes(f) || p.source_name.includes(f));
  const other = (q.data?.packages ?? []).filter((p) => p.origin && p.origin_kind !== "backports").length;
  const backports = (q.data?.packages ?? []).filter((p) => p.origin_kind === "backports").length;
  return (
    <Card
      title="Packages"
      aside={
        q.data
          ? plural(q.data.packages.length, "package") +
            (other > 0 ? ` · ${other} not from ${q.data.distribution ?? "the distribution"}` : "") +
            (backports > 0 ? ` · ${backports} from backports` : "")
          : undefined
      }
    >
      {!open ? (
        <div className="px-5 pb-4">
          <button type="button" onClick={() => setOpen(true)} className="rounded-md border border-line px-3 py-1.5 text-sm hover:bg-page">
            Show the installed packages
          </button>
        </div>
      ) : (
        <>
          <div className="px-5 pb-3">
            <input
              type="search"
              value={filter}
              onChange={(ev) => setFilter(ev.target.value)}
              placeholder="Filter by package or source"
              aria-label="Filter packages"
              className="w-64 rounded-lg border border-line px-3 py-1.5 text-sm focus:outline-2 focus:outline-brand"
            />
          </div>
          {q.isPending && <p className="px-5 pb-4 text-sm text-muted">Loading…</p>}
          {q.isError && <Problem message={q.error.message} />}
          {q.data && (
            <Table head={["Package", "Version", "Source", "Origin", "Status"]}>
              {list.slice(0, 500).map((p) => (
                <tr key={`${p.name}:${p.arch}`}>
                  <td className="px-5 py-1.5 font-mono text-xs">
                    {p.name}
                    <span className="text-muted">:{p.arch}</span>
                  </td>
                  <td className="px-5 py-1.5 font-mono text-xs break-all">{p.version}</td>
                  <td className="px-5 py-1.5 font-mono text-xs">
                    {p.source_name}
                    {p.source_version !== p.version && <span className="text-muted"> {p.source_version}</span>}
                  </td>
                  <td className="px-5 py-1.5 text-xs">
                    {p.origin ? (
                      <span
                        className="text-warn"
                        title={`${p.origin_basis ?? ""}: ${p.origin_kind === "backports" ? "no security support, not assessed" : `not assessed with ${q.data.distribution ?? "the distribution"}'s data`}`}
                      >
                        {p.origin}
                      </span>
                    ) : assessed ? (
                      <span className="text-muted">{q.data.distribution ?? "—"}</span>
                    ) : (
                      <span className="text-muted" title={`origin not assessed in this ${container ? "container" : "host"}`}>—</span>
                    )}
                  </td>
                  <td className="px-5 py-1.5 text-xs">{p.status}</td>
                </tr>
              ))}
            </Table>
          )}
          {list.length > 500 && <p className="px-5 py-3 text-xs text-muted">First 500 of {list.length}: filter to narrow down.</p>}
        </>
      )}
    </Card>
  );
}
