import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Pill } from "./ActionQueue";
import { api } from "./api";
import { Card, Problem } from "./App";
import { Fact, Packages, Support, Table } from "./Assets";
import { plural } from "./format";
import { Link, path } from "./router";
import type { ContainerDetail, ContainerItem } from "./types";

// Containers and images in the Assets view (ROADMAP M4 step 2.3, ADR 0015
// section 1): /assets/containers lists the containers of every active
// host by image, /assets/hosts/{host}/containers/{name} is one container
// with its open findings per source package and its packages. Counts, no
// advisory IDs (ADR 0014); a container that is not assessed says why
// (unknown is not absent).

// ContainersPage lists the containers by image.
export function ContainersPage({ back }: { back: React.ReactNode }) {
  const q = useQuery({
    queryKey: ["containers"],
    queryFn: () => api<{ containers: ContainerItem[] }>("/api/v1/containers"),
    refetchInterval: 60_000,
  });
  const [filter, setFilter] = useState("");
  if (q.isPending) return <p className="text-sm text-muted">Loading the containers…</p>;
  if (q.isError) return <Problem message={`The containers could not be loaded: ${q.error.message}`} />;
  const f = filter.trim().toLowerCase();
  const list = q.data.containers.filter(
    (c) => !f || [c.image, c.name, c.host, c.os, c.compose_project ?? ""].some((v) => v.toLowerCase().includes(f)),
  );
  const images = groupByImage(list);
  const running = q.data.containers.filter((c) => c.running).length;
  return (
    <div className="space-y-5">
      {back}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight">Containers and images</h1>
          <p className="mt-1 text-sm text-muted">
            {plural(q.data.containers.length, "container")} ({running} running) · {plural(groupByImage(q.data.containers).length, "image")}
          </p>
        </div>
        <label className="text-sm">
          <span className="sr-only">Filter containers</span>
          <input
            type="search"
            value={filter}
            onChange={(ev) => setFilter(ev.target.value)}
            placeholder="Filter by image, name, host or OS"
            className="w-72 rounded-lg border border-line bg-white px-3 py-1.5 text-sm focus:outline-2 focus:outline-brand"
          />
        </label>
      </div>
      {q.data.containers.length === 0 && (
        <p className="text-sm text-muted">No containers recorded. Hosts whose containers collector failed are named on their host page.</p>
      )}
      {q.data.containers.length > 0 && images.length === 0 && <p className="text-sm text-muted">No container matches “{filter}”.</p>}
      {images.map((g) => (
        <Card
          key={g.key}
          title={g.image || "(no image reference)"}
          aside={
            <span className="font-mono" title={g.imageID}>
              {short(g.imageID)} · {plural(g.containers.length, "container")}
            </span>
          }
        >
          <Table head={["Container", "State", "Base OS", "Holds", "Open findings", "Action or alert"]}>
            {g.containers.map((c) => (
              <tr key={`${c.host}/${c.id}`}>
                <td className="px-5 py-2">
                  <Link to={path({ page: "container", host: c.host, name: c.name })} className="whitespace-nowrap text-brand hover:underline">
                    {c.host}/{c.name}
                  </Link>
                  {c.compose_project && <span className="block text-xs text-muted">compose {c.compose_project}/{c.compose_service}</span>}
                </td>
                <td className="px-5 py-2">{c.state}</td>
                <td className="px-5 py-2">
                  {c.os ? (
                    <>
                      <span className="block">{c.os}</span>
                      <Support s={c.support} />
                    </>
                  ) : (
                    <span className="text-muted">—</span>
                  )}
                </td>
                <td className="px-5 py-2">
                  <Holds c={c} />
                </td>
                <td className="px-5 py-2">
                  <Findings c={c} />
                </td>
                <td className="space-y-1 px-5 py-2">
                  {c.actions?.map((a) => (
                    <Link key={a.id} to={path({ page: "action", id: a.id })} className="flex items-start gap-2 hover:underline">
                      <Pill priority={a.priority} />
                      <span className="text-xs text-brand">{a.title}</span>
                    </Link>
                  ))}
                  {c.alert && (
                    <span className="flex items-start gap-2">
                      <Pill priority={c.alert.priority} />
                      <span className="text-xs">{c.alert.title}</span>
                    </span>
                  )}
                  {!c.actions?.length && !c.alert && <span className="text-muted">—</span>}
                </td>
              </tr>
            ))}
          </Table>
        </Card>
      ))}
    </div>
  );
}

type ImageGroup = { key: string; image: string; imageID: string; containers: ContainerItem[] };

// groupByImage keeps the server's order: by image, then host and name.
function groupByImage(list: ContainerItem[]): ImageGroup[] {
  const out: ImageGroup[] = [];
  for (const c of list) {
    const key = `${c.image}\u0000${c.image_id}`;
    const last = out[out.length - 1];
    if (last?.key === key) last.containers.push(c);
    else out.push({ key, image: c.image, imageID: c.image_id, containers: [c] });
  }
  return out;
}

function short(id: string): string {
  return id.length > 19 ? `${id.slice(0, 19)}…` : id;
}

// Holds: its packages, those not from the distribution by origin, and the
// versions its image declares.
function Holds({ c }: { c: ContainerItem }) {
  const other = c.origins.reduce((n, o) => n + o.packages, 0);
  return (
    <>
      {c.collected ? <span className="block">{plural(c.packages, "package")}</span> : <span className="block text-warn">packages not collected</span>}
      {other > 0 && (
        <span className="block text-xs text-warn" title="not assessed with the distribution's data">
          {other} not from the distribution: {c.origins.map((o) => `${o.origin} (${o.packages})`).join(", ")}
        </span>
      )}
      {c.declared.length > 0 && (
        <span
          className="block text-xs text-muted"
          title={`Declared by the image (${c.declared.map((d) => d.source).join(", ")}), not confirmed by the distributor: no advisory is matched against it`}
        >
          declares {c.declared.map((d) => `${d.product} ${d.version}`).join(", ")}
        </span>
      )}
    </>
  );
}

// Findings: where its open findings stand, or why they are unknown.
function Findings({ c }: { c: ContainerItem }) {
  if (c.not_assessed) return <span className="text-warn">not assessed: {c.not_assessed}</span>;
  if (c.advisories === 0 && c.unconfirmed === 0) return <span className="text-muted">none open</span>;
  return (
    <>
      <span className="block">{plural(c.advisories, "advisory", "advisories")}</span>
      <span className="block text-xs text-muted">
        {c.fixed} fixed in {c.distribution ?? "the distribution"} (pull or rebuild the image)
        {c.unconfirmed > 0 && ` · ${c.unconfirmed} unconfirmed`}
      </span>
    </>
  );
}

// ContainerPage is one container (level 2 and 3).
export function ContainerPage({ host, name, back }: { host: string; name: string; back: React.ReactNode }) {
  const q = useQuery({
    queryKey: ["container", host, name],
    queryFn: () => api<ContainerDetail>(`/api/v1/hosts/${encodeURIComponent(host)}/containers/${encodeURIComponent(name)}`),
  });
  return (
    <div className="space-y-5">
      {back}
      {q.isPending && <p className="text-sm text-muted">Loading {name}…</p>}
      {q.isError && <Problem message={`The container could not be loaded: ${q.error.message}`} />}
      {q.data && <Container c={q.data} />}
    </div>
  );
}

function Container({ c }: { c: ContainerDetail }) {
  return (
    <>
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight">{c.name}</h1>
        <p className="mt-1 text-sm text-muted">
          container on{" "}
          <Link to={path({ page: "host", name: c.host })} className="text-brand hover:underline">
            {c.host}
          </Link>{" "}
          · {c.state} · {c.runtime} <span className="font-mono">{c.id}</span>
          {c.compose_project && ` · compose ${c.compose_project}/${c.compose_service}`}
        </p>
      </div>
      <dl className="grid gap-x-8 gap-y-3 rounded-xl border border-line bg-white p-5 text-sm sm:grid-cols-2 lg:grid-cols-4">
        <Fact label="Image">
          <span className="block font-mono text-xs break-all">{c.image}</span>
          <span className="block font-mono text-xs text-muted" title={c.image_id}>
            {short(c.image_id)}
          </span>
          {c.repo_digests.map((d) => (
            <span key={d} className="block font-mono text-xs break-all text-muted">
              {d}
            </span>
          ))}
        </Fact>
        <Fact label="Base OS">
          {c.os ? (
            <>
              <span className="block">{c.os}</span>
              <Support s={c.support} />
              {c.support?.reason && <p className="mt-1 text-xs text-muted">{c.support.reason}</p>}
            </>
          ) : (
            <span className="text-muted">— (packages not collected)</span>
          )}
        </Fact>
        <Fact label="Holds">
          <Holds c={c} />
        </Fact>
        <Fact label="Open findings">
          <Findings c={c} />
        </Fact>
      </dl>
      {c.actions?.map((a) => (
        <section key={a.id} aria-label="Action" className="flex items-start gap-4 rounded-xl border border-line bg-white px-5 py-4">
          <Pill priority={a.priority} />
          <span className="space-y-1">
            <Link to={path({ page: "action", id: a.id })} className="block font-medium text-brand hover:underline">
              {a.title}
            </Link>
            {a.effect && <span className="block text-sm text-ink/80">{a.effect}</span>}
            <span className="block text-xs text-muted">
              {a.variant ? `${a.kind} (${a.variant})` : a.kind}: an image action for this container
            </span>
          </span>
        </section>
      ))}
      {c.alert && (
        <section aria-label="Alert" className="flex items-start gap-4 rounded-xl border border-line bg-white px-5 py-4">
          <Pill priority={c.alert.priority} />
          <span className="space-y-1">
            <span className="block font-medium">{c.alert.title}</span>
            <span className="block text-sm text-ink/80">{c.alert.why.join(" · ")}</span>
            <span className="block text-xs text-muted">a container alert: no image action fixes this, there is no fix in the distribution</span>
          </span>
        </section>
      )}
      {!c.not_assessed && c.sources.length > 0 && (
        <Card title="Open findings by source package" aside="the advisories are in the search">
          <Table head={["Source package", "Release", "Open advisories", `Fixed in ${c.distribution ?? "the distribution"}`, "Unconfirmed"]}>
            {c.sources.map((s) => (
              <tr key={`${s.ecosystem}/${s.source}`}>
                <td className="px-5 py-1.5 font-mono text-xs">
                  <Link to={path({ page: "where", q: s.source })} className="text-brand hover:underline">
                    {s.source}
                  </Link>
                </td>
                <td className="px-5 py-1.5 text-xs">{s.ecosystem}</td>
                <td className="px-5 py-1.5">{s.advisories}</td>
                <td className={`px-5 py-1.5 ${s.fixed > 0 ? "" : "text-muted"}`}>{s.fixed}</td>
                <td className={`px-5 py-1.5 ${s.unconfirmed > 0 ? "text-warn" : "text-muted"}`}>{s.unconfirmed}</td>
              </tr>
            ))}
          </Table>
        </Card>
      )}
      {c.collected && <Packages name={c.host} container={c.id} assessed={!c.not_assessed} />}
    </>
  );
}
