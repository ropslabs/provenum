// The logic of "Add host" (ADR 0019), without React so that Node's test
// runner can load it (web/test/addhost.test.mjs). The page keeps no state of
// the flow: where it is comes from the host the server holds, so a reload
// resumes exactly there (principle 8: unknown is not absent).

import type { Feeds, HostInfo } from "./types";

// What the form accepts: the server's rules (internal/server/api/hosts.go,
// HostRequest.normalise), so that a typo is caught before the request. The
// server checks again.
const hostNameRe = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;
const hostAddrRe = /^[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*\.?$/;
const ipv4Re = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

// cliCommand is a CLI command for the operator to copy, started the way the
// CLI runs where the server runs: cli_command from GET /api/v1/host-setup
// ("docker compose exec provenum provenum" with Docker, else "provenum"; the
// server checks it at start). The host name goes in only if it is one the
// server accepts (TestHostNameCarriesNoShell), else the placeholder NAME: no
// shell from a host stored some other way. Words in args are fixed text of
// the page, never input.
const cliRe = /^[A-Za-z0-9._/][A-Za-z0-9._/-]*( [A-Za-z0-9._/-]+)*$/;
export function cliCommand(cli: string | undefined, args: string, name?: string): string {
  const prog = cli && cli.length <= 200 && cliRe.test(cli) ? cli : "provenum";
  const host = name === undefined ? "" : ` ${hostNameRe.test(name) ? name : "NAME"}`;
  return `${prog} ${args}${host}`;
}

export interface HostForm {
  name: string;
  address: string;
  port: string;
}

export interface HostFormErrors {
  name?: string;
  address?: string;
  port?: string;
}

export interface HostRequest {
  name: string;
  address: string;
  port: number;
}

// An IPv6 address, loosely: hex groups and colons, at least two colons. The
// server parses it for real.
function looksLikeIPv6(s: string): boolean {
  return /^[0-9A-Fa-f:.]+$/.test(s) && (s.match(/:/g) ?? []).length >= 2;
}

export function validateForm(f: HostForm): { request?: HostRequest; errors: HostFormErrors } {
  const errors: HostFormErrors = {};
  const name = f.name.trim();
  const address = f.address.trim() || name;
  const portText = f.port.trim() || "22";
  if (name === "") {
    errors.name = "Give the host a name: it is how Provenum shows it everywhere.";
  } else if (!hostNameRe.test(name)) {
    errors.name = "Use letters, digits, “.”, “_” or “-” in the name, starting with a letter or digit.";
  }
  const ipv4 = ipv4Re.exec(address);
  const validIPv4 = ipv4 !== null && ipv4.slice(1).every((o) => Number(o) <= 255);
  const given = f.address.trim() !== "";
  if (!given && errors.name) {
    // The address would be the name; the name's error says what is wrong.
  } else if (ipv4 !== null && !validIPv4) {
    // The server would take this for a DNS name; four numbers that are not an
    // address are a typo.
    errors.address = "This looks like an IP address, but a number in it is above 255. Check it for typos.";
  } else if (address !== "" && !validIPv4 && !looksLikeIPv6(address) && (address.length > 253 || !hostAddrRe.test(address))) {
    errors.address = given
      ? "This is neither an IP address nor a DNS name. Check it for typos, and leave out “ssh://”, “user@” and the port."
      : "Without an address Provenum connects to the name, which is not a DNS name. Enter the address of the host.";
  }
  const port = /^\d{1,5}$/.test(portText) ? Number(portText) : NaN;
  if (!(port >= 1 && port <= 65535)) {
    errors.port = "The port is a number from 1 to 65535 (SSH uses 22 unless you changed it).";
  }
  if (errors.name || errors.address || errors.port) return { errors };
  return { request: { name, address, port }, errors };
}

// Where a host is in the flow, from the server's state alone.
export type Phase =
  | "install" // the package and the command, then the pasted lines (key pending)
  | "mismatch" // the key changed: only the CLI can confirm a new one
  | "scan" // key confirmed, no scan yet
  | "scan-failed" // the first scans failed: the cause and "Scan again"
  | "result" // a scan went through
  | "archived"
  | "other"; // an upload host: not for this page

export function phaseOf(h: HostInfo): Phase {
  if (h.archived_at) return "archived";
  if (h.mode === "upload" || h.key_status === "none") return "other";
  if (h.key_status === "host_key_mismatch") return "mismatch";
  if (h.key_status === "pending_host_key") return "install";
  if (h.key_status === "confirmed") {
    if (!h.last_scan) return "scan";
    return h.last_scan.status === "ok" ? "result" : "scan-failed";
  }
  return "other";
}

// A host left behind by an unfinished setup: the host list says so and
// leads back to it.
// A host that was scanned before (it has an inventory) and whose latest scan
// failed is not an unfinished setup: its last scan says what went wrong.
export function setupUnfinished(h: HostInfo): boolean {
  const p = phaseOf(h);
  return p === "install" || p === "scan" || (p === "scan-failed" && !h.asset);
}

// The user the setup command creates on targets (internal/server/hostsetup,
// GET /api/v1/host-setup). Hosts set up before 2026-12-22 keep the user
// provenum (ADR 0019 amendment): for them the command does not apply.
export const setupUser = "provenum-collect";

// What to do on a host whose stored user is not the setup command's: the
// command would set up another user, and stops anyway (docs/hosts.md).
export function otherUserNext(user: string): string {
  return `This host uses the user ${user} (set up before 2026-12-22), not ${setupUser}, so the setup command does not apply: run the provenum_target role with provenum_target_user: ${user}, or move the host to ${setupUser} as docs/hosts.md describes.`;
}

// Whether the page offers "Discard this host". The server decides (a key
// never confirmed, never scanned, nothing inventoried; store.DiscardHost):
// this only keeps the button away where it can only be refused.
export function canOfferDiscard(h: HostInfo): boolean {
  return phaseOf(h) === "install" && !h.last_scan && !h.asset && h.mode === "ssh-installed" && (h.user ?? setupUser) === setupUser;
}

// What a scan error means, in plain words: the cause and the next step. The
// matching is on the texts of internal/server/providers/ssh (and the
// setup command's own messages); an unknown text is shown as it is, with a
// next step that fits any cause.
export interface Explained {
  cause: string;
  next: string;
  // The server's own text, for the details line.
  detail: string;
}

// user is the SSH user stored for the host: advice names it, never a fixed one.
// cli and name give the CLI command it names (cliCommand).
export function explainScanError(raw: string, user: string = setupUser, cli?: string, name?: string): Explained {
  const e = raw.toLowerCase();
  const detail = raw.trim();
  if (e.includes("host key mismatch")) {
    return {
      cause: "The host presented another SSH host key than the one you confirmed.",
      next: `Find out why on the host itself. If it was reinstalled, confirm the new key on the server with \`${cliCommand(cli, "hosts confirm-key", name)}\`.`,
      detail,
    };
  }
  if (e.includes("was refused for user") || e.includes("unable to authenticate")) {
    return {
      cause: `The host refused the server’s SSH key for the user ${user}.`,
      next:
        (user === setupUser ? "Run the setup command on the host again." : otherUserNext(user)) +
        ` If it was set up, check that sshd lets ${user} in: an AllowUsers (or AllowGroups) line in /etc/ssh/sshd_config must name ${user}; reload sshd after changing it.`,
      detail,
    };
  }
  if (e.includes("password is required") || e.includes("a terminal is required") || e.includes("sudo asks for a password")) {
    return {
      cause: `sudo on the host asks ${user} for a password: the rule that lets the collector run without one is missing.`,
      next:
        user === setupUser
          ? `Run the setup command on the host again, as root or as a user with sudo. It writes the rule to /etc/sudoers.d/${setupUser}.`
          : otherUserNext(user),
      detail,
    };
  }
  if (e.includes("is not installed") || e.includes("command not found") || e.includes("no such file") || e.includes("status 127")) {
    return {
      cause: "The provenum-collect package is not installed on the host.",
      next: "Install the package (step 1), then scan again.",
      detail,
    };
  }
  if (e.includes("cannot connect") || e.includes("cannot reach") || e.includes("connection refused") || e.includes("i/o timeout") || e.includes("no route to host") || e.includes("no such host") || e.includes("network is unreachable")) {
    return {
      cause: "Provenum cannot reach the host over SSH.",
      next: "Check the address and port, that sshd runs on the host and that no firewall blocks the server. If the address was wrong, discard the host and add it again.",
      detail,
    };
  }
  if (e.includes("did not finish within") || e.includes("deadline exceeded") || e.includes("timed out")) {
    return {
      cause: "The collector on the host took too long.",
      next: "Scan again. If it repeats, run `sudo /usr/bin/provenum-collect` on the host and see how long it takes.",
      detail,
    };
  }
  if (e.includes("already running")) {
    return { cause: "A scan of this host is already running.", next: "Wait a moment and reload this page.", detail };
  }
  if (e.includes("not confirmed") || e.includes("pending_host_key")) {
    return { cause: "The host key is not confirmed yet.", next: "Paste the lines the setup command printed (step 3).", detail };
  }
  return {
    cause: "The scan failed for a reason this page does not know.",
    next: "Scan again. If it fails the same way, the server’s log has more about this host.",
    detail,
  };
}

// The answer of confirming the key, in plain words. status is the HTTP
// status of POST /api/v1/hosts/{name}/host-key.
export function explainConfirmError(status: number, message: string, cli?: string, name?: string): Explained {
  const detail = message.trim();
  switch (status) {
    case 400:
      return {
        cause: "Nothing in what you pasted looks like a fingerprint.",
        next: "Paste the lines the setup command printed after “Paste these lines into Provenum”. Each starts with a number and a SHA256: fingerprint.",
        detail,
      };
    case 409:
      return detail.includes("not the host’s own") || detail.includes("not the host's own")
        ? {
            cause: "The key Provenum is offered at this address is not the one the host printed: it may be another machine, or someone in between.",
            next: "Do not confirm anything. Check the address and port, and that you ran the command on the host you meant.",
            detail,
          }
        : {
            cause: "None of the pasted fingerprints matches a key this address offers.",
            next: "Check that you ran the command on the host you added, and paste its whole output. If the address is wrong, discard the host and add it again.",
            detail,
          };
    case 502:
      return {
        cause: "Provenum cannot reach the host to check the key.",
        next: "Check the address and port, that sshd runs on the host and that no firewall blocks the server, then paste again. If the address was wrong, discard the host and add it again.",
        detail,
      };
    case 403:
      return {
        cause: "This host’s key cannot be confirmed from the web UI.",
        next: `If its key changed, find out why on the host, then confirm the new key on the server with \`${cliCommand(cli, "hosts confirm-key", name)}\`.`,
        detail,
      };
    default:
      return { cause: "The key could not be confirmed.", next: "Try again. If it repeats, the server’s log has more.", detail };
  }
}

// The answer of adding the host.
export function explainCreateError(status: number, message: string): string {
  switch (status) {
    case 409:
      return `${message}. Choose another name, or continue that host from the host list.`;
    case 403:
      return `${message}`;
    default:
      return message;
  }
}

// Whether the vulnerability data a host is judged by is there (item 6 of the
// plan): the state of the feeds in words that are true. "Still loading" is
// said only while a feed with no data really syncs; a failing fetch, an
// offline server and a feed that never started each say so.
export type DataState =
  | { kind: "ready" }
  | { kind: "loading"; feeds: string[] }
  | { kind: "failing"; feeds: { name: string; error: string }[] }
  | { kind: "offline" }
  | { kind: "waiting"; feeds: string[] } // no data, not syncing, no error (yet)
  | { kind: "stale"; feeds: string[] }
  | { kind: "unknown"; why: string }; // the state itself could not be read

export function dataState(feeds: Feeds | undefined, error?: string): DataState {
  if (!feeds) return { kind: "unknown", why: error ?? "the feeds were not loaded" };
  const none = feeds.feeds.filter((f) => f.state !== "ok" && f.state !== "stale");
  const failing = none.filter((f) => f.last_error);
  if (failing.length > 0) return { kind: "failing", feeds: failing.map((f) => ({ name: f.name, error: f.last_error ?? "" })) };
  if (feeds.offline && none.length > 0) return { kind: "offline" };
  const syncing = none.filter((f) => f.syncing);
  if (syncing.length > 0) return { kind: "loading", feeds: syncing.map((f) => f.name) };
  if (none.length > 0) return { kind: "waiting", feeds: none.map((f) => f.name) };
  const stale = feeds.feeds.filter((f) => f.state === "stale");
  if (stale.length > 0) return { kind: "stale", feeds: stale.map((f) => f.name) };
  return { kind: "ready" };
}

// The sentence for a data state, or "" when there is nothing to say.
export function dataSentence(d: DataState): string {
  switch (d.kind) {
    case "ready":
      return "";
    case "loading":
      return `Feeds are still loading (${d.feeds.join(", ")}). Until they have, what the host needs is unknown.`;
    case "failing":
      return `The vulnerability data could not be fetched: ${d.feeds.map((f) => `${f.name}: ${f.error}`).join("; ")}. Until it can be, what the host needs is unknown. Check the server’s network, or import an offline bundle.`;
    case "offline":
      return "This server fetches no feeds (it is set to offline). Until you import an offline bundle, what the host needs is unknown.";
    case "waiting":
      return `The server has no data from ${d.feeds.join(", ")} yet and is not fetching it right now. Until it has, what the host needs is unknown.`;
    case "stale":
      return `Some data is out of date (${d.feeds.join(", ")}). What the host needs may be incomplete.`;
    case "unknown":
      return `The state of the vulnerability data could not be read (${d.why}). What the host needs is unknown until it can be.`;
  }
}

// Whether the server has judged the host: only then may the page say what
// is open. Without it the answer is "unknown", never "up to date".
export function assessed(h: HostInfo): boolean {
  return h.actions !== undefined;
}

// The lines for step 1, before there is a download: one block for the
// workstation, one for the host, each copied on its own. They hold the host's
// address and port as the server stored them (an IP address or a DNS name,
// checked by the server; never free text), and download nothing.
export function packageSteps(h: { address?: string; port?: number }): { workstation: string; host: string } {
  // The server refuses any other address (TestHostAddressCarriesNoShell);
  // this keeps the line safe for a host stored some other way: only letters,
  // digits, dots, colons and hyphens, not starting with a hyphen, else HOST.
  const addr = h.address && /^[A-Za-z0-9.:][A-Za-z0-9.:-]*$/.test(h.address) ? h.address : "HOST";
  // scp needs brackets around an IPv6 address.
  const target = addr.includes(":") ? `[${addr}]` : addr;
  const port = h.port && Number.isInteger(h.port) && h.port > 0 && h.port <= 65535 && h.port !== 22 ? `-P ${h.port} ` : "";
  return {
    workstation: `# With the Provenum source (once per version): build, check, copy.
make debs
(cd bin/packages && sha256sum -c --ignore-missing SHA256SUMS)
# Replace admin with your user on the host:
scp ${port}bin/packages/provenum-collect_*_amd64.deb admin@${target}:`,
    host: "sudo apt install ./provenum-collect_*_amd64.deb",
  };
}

// What is known about a part of the host after a scan: a number, a part that
// is not there (only where that is certain), or unknown with the reason.
// Never 0 for something that was not looked at (principle 8).
export type Known = { state: "known"; text: string } | { state: "absent"; text: string } | { state: "unknown"; text: string; reason: string };

type Coverage = NonNullable<HostInfo["coverage"]>[number];

function coverageOf(h: HostInfo, collector: string): Coverage | undefined {
  return h.coverage?.find((c) => c.collector === collector);
}

// The packages that install each container runtime (Debian, Ubuntu and the
// vendors' repositories).
const runtimePackages: Record<string, string[]> = {
  docker: ["docker.io", "docker-ce", "docker-engine", "moby-engine"],
  podman: ["podman"],
};
const runtimeTitle: Record<string, string> = { docker: "Docker", podman: "Podman" };

// containersOf: the containers collectors run once per runtime. A runtime
// counts as not installed only when its collector found no socket *and*
// the package list (collected) has none of its packages; a socket missing
// while the package is there is unknown (installed, not running?).
// packages: the host's binary package names, undefined while not loaded.
export function containersOf(h: HostInfo, packages: string[] | undefined): Known {
  const dpkgOK = coverageOf(h, "dpkg")?.status === "ok";
  const installed = new Set(packages ?? []);
  const ok: string[] = [];
  const absent: string[] = [];
  const unknown: string[] = [];
  for (const rt of Object.keys(runtimePackages)) {
    const title = runtimeTitle[rt] ?? rt;
    const c = coverageOf(h, `containers.${rt}`);
    if (!c) {
      unknown.push(`${title}: not collected`);
    } else if (c.status === "ok") {
      ok.push(title);
    } else if (c.status === "skipped" && dpkgOK && packages && !(runtimePackages[rt] ?? []).some((p) => installed.has(p))) {
      absent.push(title);
    } else {
      unknown.push(`${title}: ${c.error || c.status}`);
    }
  }
  if (unknown.length > 0) {
    const known = ok.length > 0 ? `${plural(h.counts?.containers ?? 0, "container")} in ${ok.join(" and ")}; ` : "";
    return { state: "unknown", text: ok.length > 0 ? `${plural(h.counts?.containers ?? 0, "container")} or more` : "unknown", reason: known + unknown.join("; ") };
  }
  if (ok.length === 0) return { state: "absent", text: `${absent.join(" and ")} not installed` };
  return { state: "known", text: plural(h.counts?.containers ?? 0, "container") };
}

// servicesOf: active service units, only where systemd was asked.
export function servicesOf(h: HostInfo): Known {
  const c = coverageOf(h, "systemd");
  if (!c) return { state: "unknown", text: "unknown", reason: "systemd: not collected" };
  if (c.status === "ok") return { state: "known", text: plural(h.counts?.services ?? 0, "service") };
  if (c.status === "unsupported") return { state: "absent", text: "no systemd" };
  return { state: "unknown", text: "unknown", reason: `systemd: ${c.error || c.status}` };
}

// packagesOf: the number of installed packages, only where dpkg was read.
export function packagesOf(h: HostInfo, count: number | undefined): Known {
  const c = coverageOf(h, "dpkg");
  if (!c || c.status !== "ok") return { state: "unknown", text: "unknown", reason: `dpkg: ${c ? c.error || c.status : "not collected"}` };
  if (count === undefined) return { state: "unknown", text: "…", reason: "loading" };
  return { state: "known", text: plural(count, "package") };
}

// plural as format.ts has it; repeated here, because this module is loaded
// by Node's test runner, which resolves no import without an extension.
function plural(n: number, word: string): string {
  return `${n.toLocaleString("en")} ${word}${n === 1 ? "" : "s"}`;
}

// A package to try "Where does … run?" with: openssl when the host has it
// (by binary or source name, as the search matches), otherwise another
// installed source package, the more familiar the better.
const examples = ["openssl", "openssh", "curl", "systemd", "bash", "coreutils"];

export function searchExample(packages: { name: string; source_name: string }[] | undefined): string | undefined {
  if (!packages || packages.length === 0) return undefined;
  const names = new Set(packages.flatMap((p) => [p.name, p.source_name]));
  for (const e of examples) if (names.has(e)) return e;
  return [...new Set(packages.map((p) => p.source_name || p.name))].sort()[0];
}


// Only Debian and Ubuntu hosts can be added here (ADR 0019).
export function supportedDistribution(h: HostInfo): boolean | undefined {
  const id = h.asset?.os_id;
  if (!id) return undefined;
  return id === "debian" || id === "ubuntu";
}
