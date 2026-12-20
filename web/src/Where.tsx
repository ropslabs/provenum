import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api } from "./api";
import { Card, Problem } from "./App";
import { plural } from "./format";
import { Link, path } from "./router";
import type { WhereActionLink, WhereMatch, WhereResult } from "./types";
import { running, urgency, type Urgency } from "./urgency";

// "Where does it run, am I affected?" (ADR 0015, section 2): one search
// over hosts and containers by package, image, unit or process name, image
// reference or CVE, at /where?q=… (router.tsx).

export function SearchBox({ value, onSearch }: { value: string; onSearch: (q: string) => void }) {
  const [text, setText] = useState(value);
  useEffect(() => setText(value), [value]);
  return (
    <form
      role="search"
      className="min-w-0 flex-1"
      onSubmit={(ev) => {
        ev.preventDefault();
        onSearch(text);
      }}
    >
      <label htmlFor="where" className="sr-only">
        Where does it run? Search a package, image, unit, process or CVE
      </label>
      <input
        id="where"
        type="search"
        value={text}
        onChange={(ev) => setText(ev.target.value)}
        placeholder="Where does it run?  php · php <8.3.11 · openssl 3.0.15 · nginx:1.27* · CVE-2024-4577"
        className="w-full max-w-xl rounded-lg border border-white/15 bg-white/10 px-3 py-1.5 text-sm text-white placeholder:text-white/50 focus:bg-white/15 focus:outline-2 focus:outline-brand-mark"
      />
    </form>
  );
}

export function WhereResults({ q, back }: { q: string; back: React.ReactNode }) {
  const r = useQuery({
    queryKey: ["where", q],
    queryFn: () => api<WhereResult>(`/api/v1/where?q=${encodeURIComponent(q)}`),
    refetchInterval: false,
  });
  return (
    <div className="space-y-5">
      {back}
      {r.isPending && <p className="text-sm text-muted">Searching for {q} …</p>}
      {r.isError && <Problem message={r.error.message} />}
      {r.data && <Answer r={r.data} />}
    </div>
  );
}

function Answer({ r }: { r: WhereResult }) {
  const hosts = new Set(r.matches.map((m) => m.host)).size;
  const unknown = r.unknown.reduce((n, u) => n + u.where.length, 0);
  // For a CVE, what needs action comes first: running in red, not running
  // in orange (urgency.ts); the rest by host, then container.
  const hot = r.cve ? r.matches.filter((m) => urgency(m) === "running") : [];
  const idle = r.cve ? r.matches.filter((m) => urgency(m) === "idle") : [];
  const rest = r.cve ? r.matches.filter((m) => urgency(m) === null) : r.matches;
  const groups: { where: string; image?: string; matches: WhereMatch[] }[] = [];
  for (const m of rest) {
    const where = m.container ? `${m.host} / ${m.container}` : m.host;
    const last = groups[groups.length - 1];
    if (last && last.where === where) {
      last.matches.push(m);
    } else {
      groups.push({ where, image: m.container ? m.image : undefined, matches: [m] });
    }
  }
  return (
    <>
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight">{r.cve ? r.cve.id : r.query}</h1>
        {r.answer && <AnswerLine a={r.answer} />}
        {r.range && <RangeLine a={r.range} />}
        {r.cve && <CVEHead r={r} />}
        <p className="mt-2 text-sm text-muted">
          {plural(r.matches.length, "match", "matches")} on {plural(hosts, "host")} · not installed on {plural(r.not_installed, "host")}
          {unknown > 0 && <span className="text-warn"> · unknown on {unknown}</span>}
          {" · "}
          {plural(r.hosts, "host")} searched
        </p>
      </div>
      {hot.length > 0 && <UrgentCard tone="running" matches={hot} />}
      {idle.length > 0 && <UrgentCard tone="idle" matches={idle} />}
      {groups.length > 0 && (
        <div className="space-y-3">
          {groups.map((g) => (
            <Card key={g.where} title={g.where} aside={g.image}>
              <ul className="divide-y divide-line border-t border-line">
                {g.matches.map((m, i) => (
                  <MatchRow key={i} m={m} ranged={!!r.range} />
                ))}
              </ul>
            </Card>
          ))}
        </div>
      )}
      {(r.declared ?? []).map((g) => (
        <Card key={g.product} title={`${g.name} declared in images`} aside={`not assessed · ${declaredFrom(g.from)}${g.sources.join(", ")}`}>
          <p className="px-5 pb-3 text-sm text-muted">
            Containers whose image declares a version of {g.name} it builds or installs itself. No advisory is matched against it, and the
            distribution's fixed versions are for its own packages: compare with upstream's.
          </p>
          <ul className="divide-y divide-line border-t border-line">
            {g.matches.map((m, i) => (
              <MatchRow key={i} m={m} ranged={false} where />
            ))}
          </ul>
        </Card>
      ))}
      {r.unknown.length > 0 && (
        <Card title="Unknown" aside="never counted as not installed or not affected">
          <ul className="space-y-1 px-5 pb-4 text-sm">
            {r.unknown.map((u) => (
              <li key={u.reason}>
                <span className="text-warn">{u.reason}:</span> {u.where.join(", ")}
              </li>
            ))}
          </ul>
        </Card>
      )}
      <div className="text-xs text-muted">
        <p className="font-medium">What the search cannot see</p>
        <ul className="mt-1 list-disc space-y-0.5 pl-5">
          {r.limits.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      </div>
    </>
  );
}

// AnswerLine says whether a CVE needs action, before any card: red when it
// does, green when nothing does and nothing is unknown, amber otherwise (no
// fix yet, unknown, unconfirmed).
function AnswerLine({ a }: { a: NonNullable<WhereResult["answer"]> }) {
  const tone = a.level === "action" ? "border-p0/30 bg-p0-soft text-p0-ink" : a.level === "none" ? "border-ok/20 bg-brand-soft text-ok" : "border-p1/30 bg-p1-soft text-warn";
  return <p className={`mt-2 inline-block rounded-lg border px-3 py-1.5 text-[15px] font-medium ${tone}`}>{a.text}</p>;
}

// RangeLine says where a searched version range applies: blue when it does
// somewhere (red is for action needed only, and a range says nothing about
// a fix), green when nowhere and nothing is unknown, amber otherwise (a
// version not known, a host that cannot be searched).
function RangeLine({ a }: { a: NonNullable<WhereResult["range"]> }) {
  const tone = a.level === "in" ? "border-p2/30 bg-p2-soft text-p2-ink" : a.level === "none" ? "border-ok/20 bg-brand-soft text-ok" : "border-p1/30 bg-p1-soft text-warn";
  return <p className={`mt-2 inline-block rounded-lg border px-3 py-1.5 text-[15px] font-medium ${tone}`}>{a.text}</p>;
}

// RangeBadge marks a match of a range search: in it, outside, or without a
// version that can be compared.
function RangeBadge({ m }: { m: WhereMatch }) {
  if (m.in_range === undefined) return <span className="ml-1 rounded-md bg-p1-soft px-1.5 py-0.5 text-xs text-warn">version not known</span>;
  return m.in_range ? (
    <span className="ml-1 rounded-md bg-p2-soft px-1.5 py-0.5 text-xs font-medium text-p2-ink">in range</span>
  ) : (
    <span className="ml-1 rounded-md bg-p3-soft px-1.5 py-0.5 text-xs text-p3-ink">outside the range</span>
  );
}

function CVEHead({ r }: { r: WhereResult }) {
  const c = r.cve!;
  return (
    <div className="mt-2 space-y-2 text-sm">
      <div className="flex flex-wrap gap-2">
        {c.kev && (
          <span className="rounded-md border border-ink/25 bg-white px-2 py-0.5 font-medium text-ink">
            In CISA KEV since {c.kev.date_added}
            {c.kev.ransomware && " · used by ransomware"}
          </span>
        )}
        {c.epss && (
          <span className="rounded-md bg-p3-soft px-2 py-0.5 text-p3-ink">
            EPSS {c.epss.score.toFixed(2)} ({Math.round(c.epss.percentile * 100)}th percentile)
          </span>
        )}
        {(c.not_listed ?? []).map((n) => (
          <span key={n} className="rounded-md bg-p1-soft px-2 py-0.5 text-p1-ink">
            {n}
          </span>
        ))}
      </div>
      {c.debian.length > 0 && (
        <details className="text-muted">
          <summary className="cursor-pointer">Debian: {plural(c.debian.length, "entry", "entries")}</summary>
          <ul className="mt-1 font-mono text-xs">
            {c.debian.map((d) => (
              <li key={`${d.release} ${d.source}`}>
                {d.release} {d.source}: {d.status}
                {d.status === "resolved" && d.fixed_version === "0" ? " (never affected)" : d.fixed_version ? `, fixed in ${d.fixed_version}` : ""}
              </li>
            ))}
          </ul>
        </details>
      )}
      {((c.ubuntu ?? []).length > 0 || (c.ubuntu_kernel ?? []).length > 0) && (
        <details className="text-muted">
          <summary className="cursor-pointer">
            Ubuntu: {plural((c.ubuntu ?? []).length + (c.ubuntu_kernel ?? []).length, "entry", "entries")}
          </summary>
          <ul className="mt-1 font-mono text-xs">
            {(c.ubuntu ?? []).map((u) => (
              <li key={`${u.release} ${u.pro ? "pro" : ""} ${u.source}`}>
                {u.release}
                {u.pro ? " Pro" : ""} {u.source}: {u.fixed_version ? `fixed in ${u.fixed_version}` : "no fix yet"}
                {u.priority ? ` (priority ${u.priority})` : ""}
              </li>
            ))}
            {(c.ubuntu_kernel ?? []).map((rel) => (
              <li key={`${rel} kernel`}>{rel} kernel: listed, by kernel variant</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

// declaredFrom names the distributions whose data names a declared
// product's sources: "Debian's ", "Debian's and Ubuntu's ".
function declaredFrom(from?: string[]): string {
  return from && from.length > 0 ? `${from.join("'s and ")}'s ` : "";
}

// stateTone colours a CVE state. Red only for action needed where it runs,
// orange for action needed where it does not (urgency.ts); fixed green, not
// affected grey; no fix yet, unconfirmed and unknown amber on grey.
function stateTone(m: WhereMatch): string {
  const u = urgency(m);
  if (u === "running") return "bg-p0-soft text-p0-ink";
  if (u === "idle") return "bg-p1-soft text-p1-ink";
  if (m.state === "fixed") return "bg-brand-soft text-ok";
  if (m.state === "not affected per Debian") return "bg-p3-soft text-p3-ink";
  return "bg-p3-soft text-warn";
}

// UrgentCard holds the matches of a CVE that need action, from every host
// and container: "running" highlighted in red on top, "idle" in orange
// below.
function UrgentCard({ tone, matches }: { tone: NonNullable<Urgency>; matches: WhereMatch[] }) {
  const red = tone === "running";
  const title = red ? "Affected and running" : "Affected, not running";
  const hosts = new Set(matches.filter((m) => !m.container).map((m) => m.host)).size;
  const containers = new Set(matches.filter((m) => m.container).map((m) => `${m.host}/${m.container}`)).size;
  const on = [hosts > 0 && plural(hosts, "host"), containers > 0 && plural(containers, "container")].filter(Boolean).join(" and ");
  return (
    <section aria-label={title} className={`overflow-hidden rounded-xl border-2 ${red ? "border-p0 bg-p0-soft" : "border-p1 bg-p1-soft"}`}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 px-5 pt-4 pb-3">
        <h2 className={`text-base font-semibold ${red ? "text-p0-ink" : "text-p1-ink"}`}>
          {title} · {on}
        </h2>
        <span className="text-xs text-muted">
          {red ? "action needed · in use by a running process, or use unknown" : "action needed · not in use by a running process"}
        </span>
      </div>
      <ul className="divide-y divide-line border-t border-line bg-white">
        {matches.map((m, i) => (
          <MatchRow key={i} m={m} ranged={false} where />
        ))}
      </ul>
    </section>
  );
}

// RunningBadge: a running process uses it (or, after a fix, still the old
// code: restart or reboot needed).
function RunningBadge() {
  return <span className="ml-1 rounded bg-ink px-1.5 py-0.5 align-[1px] text-[11px] font-bold tracking-wider text-white uppercase">Running</span>;
}

// ActionLink opens the action a phrase of a match belongs to.
function ActionLink({ a, children }: { a: WhereActionLink; children: React.ReactNode }) {
  return (
    <Link
      to={path({ page: "action", id: a.id })}
      title={`P${a.priority} · ${a.title}`}
      className="text-brand underline decoration-brand/40 underline-offset-2 hover:decoration-brand"
    >
      {children}
    </Link>
  );
}

// withLinks links the phrases of a text that open actions name.
function withLinks(text: string, links: WhereActionLink[]): (string | React.ReactElement)[] {
  let parts: (string | React.ReactElement)[] = [text];
  for (const a of links) {
    parts = parts.flatMap((p, i) => {
      if (typeof p !== "string") return [p];
      const at = p.indexOf(a.for);
      if (at < 0) return [p];
      return [
        p.slice(0, at),
        <ActionLink key={`${a.id}-${i}`} a={a}>
          {a.for}
        </ActionLink>,
        p.slice(at + a.for.length),
      ];
    });
  }
  return parts;
}

// MatchRow is one match; where: name its host and container, for a card
// that holds matches of several.
function MatchRow({ m, ranged, where }: { m: WhereMatch; ranged: boolean; where?: boolean }) {
  const links = m.actions ?? [];
  const stateLinks = links.filter((a) => a.for === m.state);
  const bins = (m.packages ?? []).map((p) => p.name).filter((n) => n !== m.name);
  const origins: { name: string; basis: string; backports: boolean }[] = [];
  for (const p of m.packages ?? []) {
    if (p.origin && !origins.some((o) => o.name === p.origin))
      origins.push({ name: p.origin, basis: p.origin_basis ?? "", backports: p.origin_kind === "backports" });
  }
  return (
    <li className="grid gap-1 px-5 py-3 text-sm sm:grid-cols-[minmax(0,2fr)_minmax(0,3fr)] sm:gap-4">
      <div className="min-w-0">
        {where && (
          <p className="font-medium break-all">
            {m.container ? `${m.host} / ${m.container}` : m.host}
            {m.container && m.image && <span className="ml-2 text-xs font-normal text-muted">{m.image}</span>}
          </p>
        )}
        <p className="break-all">
          <span className="text-xs tracking-wide text-muted uppercase">{m.what}</span>{" "}
          <span className="font-mono font-medium">{m.name}</span> {m.version && <span className="font-mono text-muted">{m.version}</span>}
          {m.compare && <span className="ml-1 text-xs text-muted">({m.compare} searched version)</span>}
          {running(m) && <RunningBadge />}
          {ranged && <RangeBadge m={m} />}
        </p>
        {m.basis && <p className="text-xs text-warn">{m.basis}</p>}
        {bins.length > 0 && <p className="text-xs break-all text-muted">{bins.join(", ")}</p>}
        {origins.length > 0 && (
          <p className="text-xs text-warn" title={origins.map((o) => o.basis).join("; ")}>
            from {origins.map((o) => o.name).join(", ")} ·{" "}
            {origins.every((o) => o.backports) ? "not assessed" : m.distribution ? `not from ${m.distribution}` : "not from the distribution"}
          </p>
        )}
      </div>
      <div className="min-w-0 space-y-0.5">
        {m.state && (
          <p className="flex flex-wrap items-baseline gap-2">
            <span className={`inline-block rounded-md px-2 py-0.5 text-xs font-medium ${stateTone(m)}`}>{m.state}</span>
            {stateLinks.map((a) => (
              <ActionLink key={a.id} a={a}>
                P{a.priority} · {a.title}
              </ActionLink>
            ))}
          </p>
        )}
        {m.state && m.detail && <p className="text-muted">{m.detail}</p>}
        <p className={m.in_use === "unknown" ? "text-warn" : "text-muted"}>
          {m.in_use === "yes" ? `In use: ${m.used_by?.length ? m.used_by.join(", ") : m.use_note}` : m.in_use === "no" ? m.use_note : `Use unknown: ${m.use_note}`}
        </p>
        {m.fix && <p>{withLinks(m.fix, links)}</p>}
        {!m.state && m.detail && <p className="text-muted">{m.detail}</p>}
      </div>
    </li>
  );
}
