import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import {
  assessed,
  canOfferDiscard,
  dataSentence,
  dataState,
  type Explained,
  explainConfirmError,
  explainCreateError,
  explainScanError,
  cliCommand,
  type HostFormErrors,
  otherUserNext,
  containersOf,
  type Known,
  packageSteps,
  packagesOf,
  searchExample,
  servicesOf,
  phaseOf,
  setupUser,
  supportedDistribution,
  validateForm,
} from "./addHost";
import { ApiError, api } from "./api";
import { Card, Problem } from "./App";
import { ago, plural } from "./format";
import { Link, navigate, path } from "./router";
import type { Feeds, HostInfo, HostSetup, PackageInfo, ScanJob, WhoAmI } from "./types";

// "Add host" (ROADMAP v0.1, ADR 0019): a form, then the package and the setup
// command to run on the host, then the pasted fingerprints, then the first
// scan. The page keeps no state of the flow: where it is comes from the
// host the server holds (addHost.ts, phaseOf), so a reload resumes at the
// same step with the same package lines and command. Provenum never asks
// for or stores a root credential of the host.

// useCli: how the CLI is started where the server runs (cli_command), for the
// commands the page shows; "provenum" until it is loaded.
function useCli(enabled = true): string | undefined {
  const setup = useQuery({ queryKey: ["host-setup"], queryFn: () => api<HostSetup>("/api/v1/host-setup"), refetchInterval: false, enabled });
  return setup.data?.cli_command;
}

// useCanSetupHosts: only a session with host-setup (an admin's) is offered
// "Add host"; the server refuses everyone else anyway.
export function useCanSetupHosts(): boolean {
  const who = useQuery({ queryKey: ["whoami"], queryFn: () => api<WhoAmI>("/api/v1/whoami"), refetchInterval: false });
  return who.data?.scopes.includes("host-setup") ?? false;
}

export function AddHostPage({ host, back }: { host?: string; back: React.ReactNode }) {
  const can = useCanSetupHosts();
  const who = useQuery({ queryKey: ["whoami"], queryFn: () => api<WhoAmI>("/api/v1/whoami"), refetchInterval: false });
  return (
    <div className="space-y-5">
      {back}
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight">Add host</h1>
        <p className="mt-1 max-w-3xl text-sm text-muted">
          Provenum reads a host over SSH with a user of its own that can run one program and nothing else. You prepare the host with one command; Provenum never asks for a
          root password or key.
        </p>
      </div>
      {who.isPending ? (
        <p className="text-sm text-muted">Loading…</p>
      ) : !can ? (
        <Problem message="Adding a host needs an admin account. Ask an admin, or add the host with the CLI: provenum hosts add." />
      ) : host ? (
        <HostFlow name={host} />
      ) : (
        <HostForm />
      )}
    </div>
  );
}

function HostForm() {
  const queries = useQueryClient();
  const [form, setForm] = useState({ name: "", address: "", port: "22" });
  const [errors, setErrors] = useState<HostFormErrors>({});
  const create = useMutation({
    mutationFn: (req: { name: string; address: string; port: number }) => api<HostInfo>("/api/v1/hosts", { method: "POST", body: req }),
    onSuccess: async (h) => {
      await queries.invalidateQueries({ queryKey: ["hosts"] });
      navigate(path({ page: "add-host", host: h.name }), { replace: true });
    },
  });
  const field = (key: "name" | "address" | "port", label: string, hint: string, props: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <div>
      <label htmlFor={`host-${key}`} className="text-sm font-medium">
        {label}
      </label>
      <input
        {...props}
        id={`host-${key}`}
        value={form[key]}
        onChange={(ev) => setForm({ ...form, [key]: ev.target.value })}
        aria-invalid={errors[key] ? true : undefined}
        aria-describedby={`${key}-help`}
        className="mt-1 block w-full rounded-lg border border-line bg-white px-3 py-2 text-sm focus:outline-2 focus:outline-brand aria-[invalid=true]:border-p0"
      />
      <span id={`${key}-help`} className={`mt-1 block text-xs ${errors[key] ? "text-p0-ink" : "text-muted"}`}>
        {errors[key] ?? hint}
      </span>
    </div>
  );
  return (
    <form
      className="max-w-xl space-y-4 rounded-xl border border-line bg-white p-5"
      noValidate
      onSubmit={(ev) => {
        ev.preventDefault();
        const v = validateForm(form);
        setErrors(v.errors);
        if (v.request) create.mutate(v.request);
      }}
    >
      {field("name", "Name", "How Provenum shows the host everywhere. Letters, digits, “.”, “_” and “-”.", { autoComplete: "off", spellCheck: false })}
      {field("address", "Address", "The IP address or DNS name the server connects to. Empty: the name.", { autoComplete: "off", spellCheck: false })}
      {field("port", "SSH port", "22 unless you changed it.", { inputMode: "numeric", autoComplete: "off" })}
      {create.isError && <Problem message={explainCreateError(create.error instanceof ApiError ? create.error.status : 0, create.error.message)} />}
      <div className="flex items-center gap-3">
        <button
          type="submit"
          disabled={create.isPending}
          className="rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-strong disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
        >
          {create.isPending ? "Checking the address…" : "Add host"}
        </button>
        <p className="text-xs text-muted">Next: the commands to run on the host. Nothing is trusted yet.</p>
      </div>
    </form>
  );
}

// HostFlow is the rest of the flow for one host, from the server's state.
function HostFlow({ name }: { name: string }) {
  const enc = encodeURIComponent(name);
  const [job, setJob] = useState<string>();
  const host = useQuery({
    queryKey: ["host", name],
    queryFn: () => api<HostInfo>(`/api/v1/hosts/${enc}`),
    // While a scan runs, or a result is not judged yet, the page follows.
    refetchInterval: (q) => {
      const h = q.state.data;
      if (!h) return false;
      const p = phaseOf(h);
      return job || (p === "result" && !assessed(h)) ? 2000 : false;
    },
  });
  if (host.isPending) return <p className="text-sm text-muted">Loading {name}…</p>;
  if (host.isError) {
    if (host.error instanceof ApiError && host.error.status === 404) {
      return (
        <div className="space-y-3">
          <Problem message={`There is no host named ${name}. It may have been discarded or never added.`} />
          <Link to={path({ page: "add-host" })} className="text-sm text-brand hover:underline">
            Add a host
          </Link>
        </div>
      );
    }
    return <Problem message={`The host could not be loaded: ${host.error.message}`} />;
  }
  return <Steps h={host.data} job={job} setJob={setJob} />;
}

function Steps({ h, job, setJob }: { h: HostInfo; job?: string; setJob: (id?: string) => void }) {
  const phase = phaseOf(h);
  const cli = useCli();
  return (
    <div className="space-y-5">
      <p className="text-sm text-muted">
        <span className="font-medium text-ink">{h.name}</span> · {h.address}:{h.port ?? 22} · user {h.user ?? setupUser}
      </p>
      {phase === "install" && <Install h={h} setJob={setJob} />}
      {phase === "mismatch" && <Mismatch h={h} />}
      {(phase === "scan" || phase === "scan-failed") && <Scan h={h} job={job} setJob={setJob} failed={phase === "scan-failed"} />}
      {phase === "result" && <Result h={h} />}
      {phase === "archived" && <Problem message={`${h.name} is archived: Provenum does not contact it. Restore it with the CLI: ${cliCommand(cli, "hosts restore", h.name)}.`} />}
      {phase === "other" && <Problem message={`${h.name} is not an SSH host (an upload host sends its own snapshots), so there is nothing to set up here.`} />}
    </div>
  );
}

// CodeBlock shows text exactly as it is and in full (no scrolling box: ADR 0019, the command is visible in full), selectable, with a copy button
// that also works where the Clipboard API does not (plain HTTP, old
// browsers): then a hidden text field and the browser's copy command.
function CodeBlock({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  return (
    <div className="space-y-2">
      <pre
        tabIndex={0}
        aria-label={label}
        className="rounded-lg border border-line bg-page p-3 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap select-text"
      >
        {text}
      </pre>
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={async () => setState((await copyText(text)) ? "copied" : "failed")}
          className="rounded-lg border border-line bg-white px-3 py-1.5 text-xs font-semibold hover:bg-page focus-visible:outline-2 focus-visible:outline-brand"
        >
          Copy
        </button>
        <span role="status" className={`text-xs ${state === "failed" ? "text-p0-ink" : "text-ok"}`}>
          {state === "copied" && "Copied."}
          {state === "failed" && "Copying did not work here: select the text above and copy it yourself."}
        </span>
      </div>
    </div>
  );
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fall through to the copy command
  }
  const field = document.createElement("textarea");
  field.value = text;
  field.setAttribute("readonly", "");
  field.style.position = "fixed";
  field.style.top = "0";
  field.style.opacity = "0";
  document.body.appendChild(field);
  field.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  field.remove();
  return ok;
}

function Explanation({ e }: { e: Explained }) {
  return (
    <div role="alert" className="space-y-1 rounded-lg border border-p0/30 bg-p0-soft px-4 py-3 text-sm text-p0-ink">
      <p className="font-semibold">{e.cause}</p>
      <p>{e.next}</p>
      {e.detail && (
        <p className="pt-1 font-mono text-xs break-words text-p0-ink/80">
          <span className="font-sans">The server says: </span>
          {e.detail}
        </p>
      )}
    </div>
  );
}

// SetupSteps: the package and the command, exactly as the server sends it.
function SetupSteps({ h }: { h: HostInfo }) {
  const steps = packageSteps(h);
  const setup = useQuery({ queryKey: ["host-setup"], queryFn: () => api<HostSetup>("/api/v1/host-setup"), refetchInterval: false });
  return (
    <>
      <Card title="1 · Install the package on the host" aside="skip if it is installed">
        <div className="space-y-3 px-5 pb-5 text-sm">
          <p>
            The host needs the <code className="font-mono">provenum-collect</code> package of this server’s version. The setup command does not install it, and it downloads
            nothing. Until the first release has download links, build the package and copy it to the host.
          </p>
          <h3 className="font-medium">On your workstation</h3>
          <CodeBlock text={steps.workstation} label="On your workstation" />
          <h3 className="font-medium">On the host</h3>
          <CodeBlock text={steps.host} label="On the host" />
          <p className="text-xs text-muted">
            Hosts without internet need nothing more: the package is a single file. The host must run Debian or Ubuntu, with <code className="font-mono">sudo</code> and{" "}
            <code className="font-mono">openssh-server</code>.
          </p>
        </div>
      </Card>
      <Card title="2 · Run the setup command on the host" aside="as root, or as a user with sudo">
        <div className="space-y-3 px-5 pb-5 text-sm">
          <p>
            It creates the user <code className="font-mono">{setup.data?.user ?? setupUser}</code> on {h.name}, lets this server’s SSH key log in as that user, and allows
            that user to run <code className="font-mono">/usr/bin/provenum-collect</code> with sudo, nothing else. It checks everything first and stops with “Nothing changed” if
            something is off; a second run changes nothing. To undo it, see “Remove this host” on the host page.
          </p>
          {setup.isPending && <p className="text-muted">Loading the command…</p>}
          {setup.isError && <Problem message={`The setup command could not be loaded: ${setup.error.message}`} />}
          {setup.data && <CodeBlock text={setup.data.command} label="Setup command" />}
          <details className="text-xs text-muted">
            <summary className="cursor-pointer text-sm text-ink">If the command stops with a message</summary>
            <ul className="mt-2 list-disc space-y-1 pl-5">
              <li>“only Debian and Ubuntu are supported”: this host cannot be added yet.</li>
              <li>“install the provenum-collect package first”: do step 1, then run the command again.</li>
              <li>“sudo is not installed”: install it as root (apt-get install sudo), then run the command again.</li>
              <li>“no SSH host keys in /etc/ssh”: install openssh-server on the host.</li>
              <li>“a user provenum-collect with home … exists” or “belongs to the user …”: the host was set up another way before; nothing was changed.</li>
            </ul>
          </details>
        </div>
      </Card>
    </>
  );
}

function Install({ h, setJob }: { h: HostInfo; setJob: (id?: string) => void }) {
  const queries = useQueryClient();
  const [text, setText] = useState("");
  const confirm = useMutation({
    mutationFn: () => api<HostInfo>(`/api/v1/hosts/${encodeURIComponent(h.name)}/host-key`, { method: "POST", body: { text } }),
    onSuccess: async () => {
      await queries.invalidateQueries({ queryKey: ["hosts"] });
      await queries.invalidateQueries({ queryKey: ["host", h.name] });
      // The key is confirmed: scan at once, as the page says.
      try {
        const j = await api<ScanJob>("/api/v1/scans", { method: "POST", body: { hosts: [h.name] } });
        setJob(j.id);
      } catch {
        // The next step offers "Scan now".
      }
    },
  });
  const cli = useCli();
  const unreachable = h.key_error ? explainScanError(h.key_error, h.user, cli, h.name) : undefined;
  return (
    <>
      {h.key_error && (
        <div role="alert" className="space-y-1 rounded-lg border border-p1/40 bg-p1-soft px-4 py-3 text-sm text-warn">
          <p className="font-semibold">
            Provenum could not reach {h.address}:{h.port ?? 22} when the host was added.
          </p>
          <p>
            {unreachable?.next} You can still prepare the host (steps 1 and 2) if the address is right; confirming the key in step 3 tries again.
          </p>
          <p className="font-mono text-xs break-words text-warn/80">
            <span className="font-sans">The server says: </span>
            {h.key_error}
          </p>
        </div>
      )}
      {h.user && h.user !== setupUser && (
        <p role="alert" className="rounded-lg border border-p1/40 bg-p1-soft px-4 py-3 text-sm text-warn">
          {otherUserNext(h.user)}
        </p>
      )}
      <SetupSteps h={h} />
      <Card title="3 · Confirm the host key" aside="so Provenum knows it is the right machine">
        <form
          className="space-y-3 px-5 pb-5 text-sm"
          onSubmit={(ev) => {
            ev.preventDefault();
            confirm.mutate();
          }}
        >
          <p>
            The command ended by printing the host’s SSH key fingerprints. Paste those lines here. Provenum trusts a key only if its fingerprint is among them, so it knows the
            machine at this address is the one you ran the command on.
          </p>
          <div>
            <label htmlFor="pasted-lines" className="font-medium">
              Lines printed by the command
            </label>
            <textarea
              id="pasted-lines"
              value={text}
              onChange={(ev) => setText(ev.target.value)}
              rows={5}
              spellCheck={false}
              placeholder={"256 SHA256:… root@web-01 (ED25519)\n256 SHA256:… root@web-01 (ECDSA)"}
              className="mt-1 block w-full rounded-lg border border-line bg-white px-3 py-2 font-mono text-xs focus:outline-2 focus:outline-brand"
            />
          </div>
          {confirm.isError && <Explanation e={explainConfirmError(confirm.error instanceof ApiError ? confirm.error.status : 0, confirm.error.message, cli, h.name)} />}
          <button
            type="submit"
            disabled={confirm.isPending || text.trim() === ""}
            className="rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-strong disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
          >
            {confirm.isPending ? "Checking…" : "Confirm host key and scan"}
          </button>
        </form>
      </Card>
      {canOfferDiscard(h) && <Discard h={h} />}
    </>
  );
}

// Discard: for a host added with a mistyped address. The server removes it
// only if its key was never confirmed and it was never scanned.
function Discard({ h }: { h: HostInfo }) {
  const queries = useQueryClient();
  const [asked, setAsked] = useState(false);
  const discard = useMutation({
    mutationFn: () => api<{ discarded: string }>(`/api/v1/hosts/${encodeURIComponent(h.name)}/discard`, { method: "POST" }),
    onSuccess: async () => {
      queries.removeQueries({ queryKey: ["host", h.name] });
      await queries.invalidateQueries({ queryKey: ["hosts"] });
      await queries.invalidateQueries({ queryKey: ["summary"] });
      navigate(path({ page: "add-host" }), { replace: true });
    },
  });
  return (
    <section aria-label="Discard this host" className="rounded-xl border border-line bg-white px-5 py-4 text-sm">
      <h2 className="font-semibold">Added by mistake?</h2>
      <p className="mt-1 text-muted">
        If the address was wrong, discard {h.name} and add it again. This is possible only while its key is not confirmed and it was never scanned: nothing of it exists
        yet.
      </p>
      {discard.isError && (
        <div className="mt-2">
          <Problem message={discard.error.message} />
        </div>
      )}
      <div className="mt-3 flex items-center gap-3">
        {!asked ? (
          <button type="button" onClick={() => setAsked(true)} className="rounded-lg border border-line px-3 py-1.5 text-xs font-semibold hover:bg-page focus-visible:outline-2 focus-visible:outline-brand">
            Discard this host
          </button>
        ) : (
          <>
            <button
              type="button"
              onClick={() => discard.mutate()}
              disabled={discard.isPending}
              className="rounded-lg bg-p0 px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-brand"
            >
              Yes, discard {h.name}
            </button>
            <button type="button" onClick={() => setAsked(false)} className="text-xs text-muted hover:text-ink">
              Keep it
            </button>
          </>
        )}
      </div>
    </section>
  );
}

// Mismatch: the key changed. The server refuses a session's confirmation,
// so the page offers none; only the CLI confirms a new key.
function Mismatch({ h }: { h: HostInfo }) {
  const presented = h.offered_keys?.[0];
  const cli = useCli();
  return (
    <section aria-label="Host key changed" className="space-y-3 rounded-xl border-2 border-p0 bg-p0-soft px-5 py-4 text-sm text-p0-ink">
      <h2 className="text-base font-bold">The SSH host key of {h.name} changed</h2>
      <p>
        {h.name} now offers another key than the one you confirmed. It may have been reinstalled, or another machine, or someone between the server and the host, answers at{" "}
        {h.address}. Provenum does not contact it, and this page cannot confirm a new key.
      </p>
      <dl className="grid gap-x-4 gap-y-1 font-mono text-xs sm:grid-cols-[auto_1fr]">
        <dt className="font-sans font-semibold">Confirmed</dt>
        <dd className="break-all">{h.host_key ? `${h.host_key.fingerprint} (${h.host_key.type})` : "—"}</dd>
        <dt className="font-sans font-semibold">Offered now</dt>
        <dd className="break-all">{presented ? `${presented.fingerprint} (${presented.type})` : "—"}</dd>
      </dl>
      <p>
        Find out why on the host itself (<code className="font-mono">ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>). Only if the change is expected, confirm the new key
        on the server{cli && cli !== "provenum" ? ", in the folder with compose.yaml" : ""}:
      </p>
      <CodeBlock text={cliCommand(cli, "hosts confirm-key", h.name)} label="Command to confirm the new key" />
    </section>
  );
}

// Scan: the key is confirmed; the first scan runs, failed, or has not
// started (a reload between the two).
function Scan({ h, job, setJob, failed }: { h: HostInfo; job?: string; setJob: (id?: string) => void; failed: boolean }) {
  const queries = useQueryClient();
  const status = useQuery({
    queryKey: ["scan", job],
    queryFn: () => api<ScanJob>(`/api/v1/scans/${job}`),
    enabled: !!job,
    refetchInterval: (q) => (q.state.data?.done ? false : 1000),
  });
  const start = useMutation({
    mutationFn: () => api<ScanJob>("/api/v1/scans", { method: "POST", body: { hosts: [h.name] } }),
    onSuccess: (j) => setJob(j.id),
  });
  const mine = status.data?.hosts.find((x) => x.name === h.name);
  const running = !!job && !status.data?.done && !status.isError;
  // The job is done: the host's own last scan is the truth; the page reads it again.
  const done = !!status.data?.done;
  useEffect(() => {
    if (!done) return;
    void queries.invalidateQueries({ queryKey: ["host", h.name] });
    void queries.invalidateQueries({ queryKey: ["hosts"] });
  }, [done, queries, h.name]);
  // A scan that did not run (skipped) has no last scan to show: its reason.
  const skipped = done && mine?.status === "skipped" ? mine.error : undefined;
  const error = skipped ?? (failed && !running ? h.last_scan?.error : undefined);
  const cli = useCli();
  return (
    <>
      <Card title="4 · First scan">
        <div className="space-y-3 px-5 pb-5 text-sm">
          {running ? (
            <p role="status">Scanning {h.name}… This takes a few seconds; the page follows.</p>
          ) : (
            <p>
              {failed || skipped ? "The scan did not go through." : "The key is confirmed. Scan the host to see what it runs."}
            </p>
          )}
          {error && <Explanation e={explainScanError(error, h.user, cli, h.name)} />}
          {start.isError && <Problem message={`The scan could not be started: ${start.error.message}`} />}
          {!running && (
            <button
              type="button"
              onClick={() => start.mutate()}
              disabled={start.isPending}
              className="rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-strong disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
            >
              {failed || skipped ? "Scan again" : "Scan now"}
            </button>
          )}
        </div>
      </Card>
      {failed && !running && (
        <details className="rounded-xl border border-line bg-white px-5 py-3 text-sm">
          <summary className="cursor-pointer font-medium">Show the package and the setup command again</summary>
          <div className="mt-4 space-y-5">
            <SetupSteps h={h} />
          </div>
        </details>
      )}
    </>
  );
}

// Result: a scan went through. What the host needs is said only if the server
// judged it; without data it reads "unknown", never "up to date".
function Result({ h }: { h: HostInfo }) {
  const feeds = useQuery({ queryKey: ["feeds"], queryFn: () => api<Feeds>("/api/v1/feeds"), refetchInterval: 10_000 });
  const judged = assessed(h);
  const data = dataState(feeds.data, feeds.isError ? feeds.error.message : undefined);
  const sentence = dataSentence(data);
  const supported = supportedDistribution(h);
  const a = h.asset;
  const pkgs = useQuery({
    queryKey: ["packages", h.name],
    queryFn: () => api<{ packages: PackageInfo[] }>(`/api/v1/hosts/${encodeURIComponent(h.name)}/packages`),
  });
  const list = pkgs.data?.packages;
  const containers = containersOf(h, list?.map((p) => p.name));
  const services = servicesOf(h);
  const packages = packagesOf(h, list?.length);
  const example = searchExample(list);
  return (
    <>
      <Card title={`${h.name} is set up`} aside={h.last_scan?.finished_at ? `scanned ${ago(h.last_scan.finished_at)}` : undefined}>
        <dl className="grid gap-x-8 gap-y-3 px-5 pb-5 text-sm sm:grid-cols-3 lg:grid-cols-6">
          <div>
            <dt className="text-xs text-muted">System</dt>
            <dd>{a?.os ?? "—"}{a?.arch ? ` · ${a.arch}` : ""}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Installed packages</dt>
            <dd>
              <Fact k={packages} />
              {example && (
                <Link to={path({ page: "where", q: example })} className="mt-0.5 block text-xs text-brand hover:underline">
                  Where does {example} run?
                </Link>
              )}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Containers</dt>
            <dd>
              <Fact k={containers} />
            </dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Services</dt>
            <dd>
              <Fact k={services} />
            </dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Pending updates</dt>
            <dd>{judged && h.updates ? plural(h.updates.packages, "package") : "unknown"}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Open actions</dt>
            <dd>
              {judged && h.actions
                ? h.actions.alerts + h.actions.planned === 0
                  ? "none"
                  : `${plural(h.actions.alerts, "alert")}, ${h.actions.planned} planned`
                : "unknown"}
            </dd>
          </div>
        </dl>
        {!judged && (
          <p role="status" className="mx-5 mb-5 rounded-lg border border-line bg-page px-4 py-3 text-sm">
            <span className="font-semibold">What {h.name} needs is not known yet.</span>{" "}
            {sentence || "Provenum is comparing it with the vulnerability data; this page follows."}
          </p>
        )}
        {judged && sentence && (
          <p role="status" className="mx-5 mb-5 rounded-lg border border-line bg-page px-4 py-3 text-sm">
            {sentence}
          </p>
        )}
        {supported === false && (
          <p role="alert" className="mx-5 mb-5 rounded-lg border border-p1/40 bg-p1-soft px-4 py-3 text-sm text-warn">
            This distribution is not supported yet: Provenum collected what it could, but cannot say what the host needs.
          </p>
        )}
        {h.last_scan?.error && <p className="mx-5 mb-5 text-xs text-warn">{h.last_scan.error}</p>}
      </Card>
      <div className="flex flex-wrap items-center gap-4 text-sm">
        <Link to={path({ page: "host", name: h.name })} className="rounded-lg bg-brand px-4 py-2 font-semibold text-white hover:bg-brand-strong">
          Open {h.name}
        </Link>
        <Link to={path({ page: "add-host" })} className="text-brand hover:underline">
          Add another host
        </Link>
      </div>
    </>
  );
}

// Fact shows a Known: unknown always with its reason.
function Fact({ k }: { k: Known }) {
  if (k.state !== "unknown") return <span className={k.state === "absent" ? "text-muted" : undefined}>{k.text}</span>;
  return (
    <span>
      {k.text}
      {k.reason !== "loading" && <span className="block text-xs text-muted">{k.reason}</span>}
    </span>
  );
}

// RemoveHost: how to take a host out again (host page), in the order that
// stops Provenum connecting first.
export function RemoveHost({ h }: { h: HostInfo }) {
  const can = useCanSetupHosts();
  const setup = useQuery({ queryKey: ["host-setup"], queryFn: () => api<HostSetup>("/api/v1/host-setup"), refetchInterval: false, enabled: can });
  if (!can || h.archived_at || h.mode !== "ssh-installed") return null;
  return (
    <Card title="Remove this host" aside="in this order">
      <ol className="list-decimal space-y-3 px-5 pb-5 pl-9 text-sm">
        <li>
          In Provenum, on the server: <code className="font-mono">{cliCommand(setup.data?.cli_command, "hosts remove", h.name)}</code>. Provenum stops connecting and keeps
          the inventory and journal. Add <code className="font-mono">{cliCommand(setup.data?.cli_command, "hosts purge", h.name)}</code> to delete them too.
        </li>
        <li>
          On the host, as root or with sudo, to remove the user {setup.data?.user ?? setupUser} with its key and the sudoers rule (the package stays; remove it with{" "}
          <code className="font-mono">sudo apt purge provenum-collect</code>):
          {setup.isPending && <p className="mt-2 text-muted">Loading the command…</p>}
          {setup.isError && <Problem message={`The removal command could not be loaded: ${setup.error.message}`} />}
          {setup.data && (
            <div className="mt-2">
              <CodeBlock text={setup.data.removal_command} label="Removal command" />
            </div>
          )}
        </li>
        {setup.data && h.user && h.user !== setup.data.user && (
          <li>
            This host uses the user <code className="font-mono">{h.user}</code> (set up before 2026-12-22), which the command above does not remove: it removes the sudoers rule
            only. Then remove that user with <code className="font-mono">sudo userdel -r {h.user}</code>, but only if{" "}
            <code className="font-mono">getent passwd {h.user}</code> shows the home <code className="font-mono">{setup.data.home}</code>. Never on a Provenum server, where the
            user provenum is the server’s own, with its data.
          </li>
        )}
      </ol>
    </Card>
  );
}
