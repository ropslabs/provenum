// Tests of web/src/addHost.ts, run by `npm test`: the logic of "Add host".
import assert from "node:assert/strict";
import test from "node:test";
import {
  assessed,
  canOfferDiscard,
  cliCommand,
  dataSentence,
  dataState,
  explainConfirmError,
  explainCreateError,
  explainScanError,
  containersOf,
  packagesOf,
  packageSteps,
  searchExample,
  servicesOf,
  phaseOf,
  setupUnfinished,
  supportedDistribution,
  validateForm,
} from "../test-build/addHost.js";

const host = (over = {}) => ({ name: "web-01", mode: "ssh-installed", key_status: "pending_host_key", ...over });
const scan = (status, error) => ({ status, error, finished_at: "2026-12-22T10:00:00Z" });

test("form: defaults and what is sent", () => {
  assert.deepEqual(validateForm({ name: " web-01 ", address: "", port: "" }).request, { name: "web-01", address: "web-01", port: 22 });
  assert.deepEqual(validateForm({ name: "web-01", address: "192.0.2.10", port: "2222" }).request, { name: "web-01", address: "192.0.2.10", port: 2222 });
  assert.deepEqual(validateForm({ name: "db", address: "db-01.example.org.", port: "22" }).request?.address, "db-01.example.org.");
  assert.deepEqual(validateForm({ name: "v6", address: "2001:db8::10", port: "22" }).request?.address, "2001:db8::10");
});

test("form: what is refused, each with its own words", () => {
  const bad = (f) => validateForm({ name: "web-01", address: "", port: "", ...f });
  assert.match(bad({ name: "" }).errors.name, /Give the host a name/);
  assert.match(bad({ name: "web 01" }).errors.name, /letters, digits/);
  assert.match(bad({ name: "-web" }).errors.name, /letters, digits/);
  assert.match(bad({ address: "192.0.2.300" }).errors.address, /above 255/);
  assert.match(bad({ address: "user@host" }).errors.address, /“user@”/);
  assert.match(bad({ address: "ssh://host" }).errors.address, /“ssh:\/\/”/);
  assert.match(bad({ address: "web_01" }).errors.address, /neither/);
  assert.match(bad({ port: "0" }).errors.port, /1 to 65535/);
  assert.match(bad({ port: "70000" }).errors.port, /1 to 65535/);
  assert.match(bad({ port: "22a" }).errors.port, /1 to 65535/);
  for (const f of [{ name: "" }, { address: "x y" }, { port: "-1" }]) {
    assert.equal(bad(f).request, undefined);
  }
  // Without an address the name is used: not a DNS name (an underscore) needs one.
  assert.match(bad({ name: "web_01" }).errors.address, /Enter the address/);
  // An error in one field does not hide another.
  const both = validateForm({ name: "web 01", address: "", port: "0" });
  assert.ok(both.errors.name && both.errors.port && !both.errors.address);
});

test("phase follows the host the server holds, nothing else", () => {
  assert.equal(phaseOf(host()), "install");
  assert.equal(phaseOf(host({ key_error: "cannot reach the host: connection refused" })), "install");
  assert.equal(phaseOf(host({ key_status: "host_key_mismatch" })), "mismatch");
  assert.equal(phaseOf(host({ key_status: "confirmed" })), "scan");
  assert.equal(phaseOf(host({ key_status: "confirmed", last_scan: scan("failed", "x") })), "scan-failed");
  assert.equal(phaseOf(host({ key_status: "confirmed", last_scan: scan("ok") })), "result");
  assert.equal(phaseOf(host({ archived_at: "2026-12-22T10:00:00Z" })), "archived");
  assert.equal(phaseOf(host({ mode: "upload", key_status: "none" })), "other");
  assert.equal(phaseOf(host({ key_status: "something-new" })), "other");
});

test("an unfinished setup is named in the host list", () => {
  assert.equal(setupUnfinished(host()), true);
  assert.equal(setupUnfinished(host({ key_status: "confirmed" })), true);
  assert.equal(setupUnfinished(host({ key_status: "confirmed", last_scan: scan("failed", "x") })), true);
  assert.equal(setupUnfinished(host({ key_status: "confirmed", last_scan: scan("ok") })), false);
  assert.equal(setupUnfinished(host({ key_status: "host_key_mismatch" })), false);
  // A host scanned before whose latest scan failed: not a setup, its last scan says why.
  assert.equal(setupUnfinished(host({ key_status: "confirmed", asset: { os: "Debian 12" }, last_scan: scan("failed", "x") })), false);
});

test("discard is offered only where the server can allow it", () => {
  assert.equal(canOfferDiscard(host()), true);
  assert.equal(canOfferDiscard(host({ key_error: "cannot reach the host: connection refused" })), true);
  for (const h of [
    host({ key_status: "confirmed" }),
    host({ key_status: "host_key_mismatch" }),
    host({ last_scan: scan("failed", "x") }),
    host({ asset: { os: "Debian 12" } }),
    host({ mode: "ssh-temporary" }),
    host({ archived_at: "2026-12-22T10:00:00Z" }),
    host({ user: "provenum" }), // a session may discard only hosts with provenum-collect
  ]) {
    assert.equal(canOfferDiscard(h), false, JSON.stringify(h));
  }
});

test("scan errors: cause and next step, from the texts the server sends", () => {
  const cases = [
    ["cannot connect to 192.0.2.10:22: dial tcp 192.0.2.10:22: connect: connection refused", /cannot reach the host over SSH/, /discard the host/],
    ["cannot connect to 192.0.2.10:22: dial tcp 192.0.2.10:22: i/o timeout", /cannot reach/, /firewall/],
    [
      "the server's SSH key was refused for user provenum-collect: add the line from `provenum init` to ~provenum-collect/.ssh/authorized_keys (the provenum_target role does this)",
      /refused the server’s SSH key for the user provenum-collect/,
      /AllowUsers.*sshd_config/,
    ],
    [
      'provenum-collect exited with status 1: sudo asks for a password; the sudoers rule for provenum-collect is missing (provenum-collect ALL=(root) NOPASSWD: /usr/bin/provenum-collect "", in /etc/sudoers.d; the setup command or the provenum_target role writes it); stderr: sudo: a password is required',
      /asks provenum-collect for a password/,
      /setup command on the host again.*\/etc\/sudoers.d\/provenum-collect/,
    ],
    ["provenum-collect exited with status 1; stderr: sudo: a password is required", /asks provenum-collect for a password/, /setup command on the host again/],
    ["provenum-collect exited with status 127: /usr/bin/provenum-collect is not installed (package provenum-collect); stderr:", /package is not installed/, /Install the package/],
    ["provenum-collect did not finish within 2m0s", /too long/, /Scan again/],
    ["host key mismatch: the host presented SHA256:abc, the confirmed key is SHA256:def", /another SSH host key/, /confirm-key/],
    ["a scan of this host is already running", /already running/, /Wait/],
    ["something nobody has seen", /reason this page does not know/, /server’s log/],
  ];
  for (const [raw, cause, next] of cases) {
    const e = explainScanError(raw);
    assert.match(e.cause, cause, raw);
    assert.match(e.next, next, raw);
    assert.equal(e.detail, raw);
  }
  // The user named in the advice is the one stored for the host. A host set
  // up before 2026-12-22 keeps the user provenum: the setup command (which
  // sets up provenum-collect) is not its way, the role with its user is.
  const old = explainScanError("the server's SSH key was refused for user provenum: add the line", "provenum");
  assert.match(old.cause, /user provenum\./);
  assert.match(old.next, /provenum_target_user: provenum/);
  assert.doesNotMatch(old.next, /Run the setup command/);
  assert.match(old.next, /AllowUsers.*must name provenum;/);
  const oldSudo = explainScanError("sudo asks for a password; the sudoers rule for provenum is missing", "provenum");
  assert.match(oldSudo.cause, /asks provenum for a password/);
  assert.match(oldSudo.next, /provenum_target_user: provenum/);
  assert.doesNotMatch(oldSudo.next, /sudoers.d\/provenum-collect/);
  const sudoNew = explainScanError("sudo asks for a password", "provenum-collect");
  assert.match(sudoNew.next, /Run the setup command on the host again/);
});

test("confirming the key: each refusal says what to do", () => {
  assert.match(explainConfirmError(400, "text: no SHA256 fingerprint found").next, /Paste the lines/);
  assert.match(explainConfirmError(409, "web-01 offers SHA256:aaa (ED25519), not SHA256:bbb; nothing was changed").cause, /None of the pasted fingerprints matches/);
  const other = explainConfirmError(409, "web-01: the key Provenum is offered is not the host's own (another machine at this address)");
  assert.match(other.cause, /not the one the host printed/);
  assert.match(other.next, /Do not confirm anything/);
  assert.match(explainConfirmError(502, "cannot be reached now: cannot reach the host").next, /discard the host/);
  assert.match(explainConfirmError(403, "the host key changed").next, /confirm-key/);
  assert.match(explainConfirmError(500, "internal error").cause, /could not be confirmed/);
  assert.equal(explainConfirmError(409, "x").detail, "x");
});

test("adding the host: a taken name leads to the host list", () => {
  assert.match(explainCreateError(409, "a host named web-01 already exists"), /continue that host from the host list/);
  assert.equal(explainCreateError(400, "port 0 out of range"), "port 0 out of range");
});

const feed = (name, over = {}) => ({ name, title: name, url: "", attribution: "", state: "ok", ...over });

test("feeds: loading only while they really load", () => {
  const sentence = (feeds, offline = false) => dataSentence(dataState({ offline, feeds }));
  // Everything there: nothing to say.
  assert.deepEqual(dataState({ offline: false, feeds: [feed("kev"), feed("epss")] }), { kind: "ready" });
  assert.equal(sentence([feed("kev")]), "");
  // A feed with no data that syncs now: loading.
  const loading = dataState({ offline: false, feeds: [feed("kev"), feed("debian-tracker", { state: "no data", syncing: true })] });
  assert.deepEqual(loading, { kind: "loading", feeds: ["debian-tracker"] });
  assert.match(dataSentence(loading), /still loading \(debian-tracker\)/);
  // No data, not syncing, an error: failing, never loading.
  const failing = dataState({ offline: false, feeds: [feed("kev", { state: "no data", last_error: "fetch: dial tcp: lookup example.org: no such host" })] });
  assert.equal(failing.kind, "failing");
  assert.doesNotMatch(dataSentence(failing), /still loading/);
  assert.match(dataSentence(failing), /could not be fetched: kev: fetch: dial tcp/);
  // An error wins over syncing (a retry of a failing feed is not progress).
  assert.equal(dataState({ offline: false, feeds: [feed("kev", { state: "no data", syncing: true, last_error: "boom" })] }).kind, "failing");
  // Offline: said so.
  assert.equal(dataState({ offline: true, feeds: [feed("kev", { state: "no data" })] }).kind, "offline");
  assert.match(sentence([feed("kev", { state: "no data" })], true), /set to offline/);
  // Offline with data (an imported bundle) is ready.
  assert.equal(dataState({ offline: true, feeds: [feed("kev")] }).kind, "ready");
  // No data, nothing syncing, no error: not "loading".
  const waiting = dataState({ offline: false, feeds: [feed("kev", { state: "no data" })] });
  assert.equal(waiting.kind, "waiting");
  assert.doesNotMatch(dataSentence(waiting), /still loading/);
  // Stale data is said, and is not "no data".
  assert.equal(dataState({ offline: false, feeds: [feed("kev", { state: "stale" })] }).kind, "stale");
  // The feeds could not be read at all: unknown, with the reason.
  const unknown = dataState(undefined, "503 service unavailable");
  assert.equal(unknown.kind, "unknown");
  assert.match(dataSentence(unknown), /could not be read \(503 service unavailable\).*unknown/);
});

test("a host is judged only when the server says so", () => {
  assert.equal(assessed(host({ key_status: "confirmed" })), false);
  assert.equal(assessed(host({ key_status: "confirmed", actions: { alerts: 0, planned: 0, top: -1 } })), true);
});

test("only Debian and Ubuntu are supported", () => {
  assert.equal(supportedDistribution(host()), undefined);
  assert.equal(supportedDistribution(host({ asset: { os_id: "debian" } })), true);
  assert.equal(supportedDistribution(host({ asset: { os_id: "ubuntu" } })), true);
  assert.equal(supportedDistribution(host({ asset: { os_id: "alpine" } })), false);
});

test("step 1: a block for the workstation and one for the host; the port in scp only when it is not 22; no shell from the address", () => {
  const std = packageSteps({ address: "192.0.2.10", port: 22 });
  assert.match(std.workstation, /make debs/);
  assert.match(std.workstation, /sha256sum -c/);
  assert.match(std.workstation, /^scp bin\/packages\/provenum-collect_\*_amd64\.deb admin@192\.0\.2\.10:$/m);
  assert.doesNotMatch(std.workstation, /apt install/);
  assert.equal(std.host, "sudo apt install ./provenum-collect_*_amd64.deb");
  assert.match(packageSteps({ address: "web-01.example.org", port: 2222 }).workstation, /^scp -P 2222 bin\/packages\/\S+ admin@web-01\.example\.org:$/m);
  // scp wants brackets around an IPv6 address.
  assert.match(packageSteps({ address: "2001:db8::10", port: 22 }).workstation, /admin@\[2001:db8::10\]:$/m);
  // An address that is not a plain IP address or DNS name never reaches the
  // line (the server refuses them anyway): the placeholder HOST instead.
  for (const evil of ["host; reboot", "$(id)", "`id`", "host && id", "host|sh", "host\nreboot", "-oProxyCommand=id", "a b", "host'", ""]) {
    const w = packageSteps({ address: evil, port: 22 }).workstation;
    assert.match(w, /^scp bin\/packages\/provenum-collect_\*_amd64\.deb admin@HOST:$/m, JSON.stringify(evil));
    assert.ok(evil === "" || !w.includes(evil), JSON.stringify(evil));
  }
  assert.doesNotMatch(packageSteps({ address: "192.0.2.10", port: "22; id" }).workstation, /id/);
  for (const b of Object.values(packageSteps({ address: "192.0.2.10", port: 2222 }))) {
    assert.doesNotMatch(b, /curl|wget|\| *sh/);
  }
});

const cov = (collector, status, error) => ({ collector, status, error, last_run: "2026-12-22T10:00:00Z" });
const scanned = (coverage, counts) => host({ key_status: "confirmed", last_scan: scan("ok"), coverage, counts });
const noSocket = (rt) => cov(`containers.${rt}`, "skipped", `${rt} is not installed (no socket at /run/${rt}.sock)`);

test("containers: zero only where the runtimes were asked", () => {
  const ok = [cov("dpkg", "ok"), cov("containers.docker", "ok"), cov("containers.podman", "ok")];
  assert.deepEqual(containersOf(scanned(ok, { containers: 0, running: 0, services: 0 }), []), { state: "known", text: "0 containers" });
  assert.deepEqual(containersOf(scanned(ok, { containers: 3, running: 2, services: 0 }), []), { state: "known", text: "3 containers" });
  // Asked, and no workload rows at all: still a real zero.
  assert.equal(containersOf(scanned(ok, undefined), []).text, "0 containers");
  // No socket and no package: certainly not installed.
  const none = [cov("dpkg", "ok"), noSocket("docker"), noSocket("podman")];
  assert.deepEqual(containersOf(scanned(none), ["bash", "openssh-server"]), { state: "absent", text: "Docker and Podman not installed" });
  // No socket, but the package is there: not "not installed", unknown with the reason.
  const docker = containersOf(scanned(none), ["docker.io"]);
  assert.equal(docker.state, "unknown");
  assert.match(docker.reason, /Docker: docker is not installed \(no socket/);
  // The package list not read: unknown, never "not installed".
  assert.equal(containersOf(scanned([cov("dpkg", "failed", "x"), noSocket("docker"), noSocket("podman")]), []).state, "unknown");
  assert.equal(containersOf(scanned(none), undefined).state, "unknown");
  // A runtime that failed or was not collected: unknown, with what is known.
  const failed = containersOf(scanned([cov("dpkg", "ok"), cov("containers.docker", "ok"), cov("containers.podman", "failed", "permission denied")], { containers: 2, running: 2, services: 0 }), []);
  assert.deepEqual(failed, { state: "unknown", text: "2 containers or more", reason: "2 containers in Docker; Podman: permission denied" });
  const missing = containersOf(scanned([cov("dpkg", "ok")]), []);
  assert.equal(missing.state, "unknown");
  assert.match(missing.reason, /Docker: not collected; Podman: not collected/);
});

test("services: zero only where systemd was asked", () => {
  assert.deepEqual(servicesOf(scanned([cov("systemd", "ok")], { containers: 0, running: 0, services: 0 })), { state: "known", text: "0 services" });
  assert.deepEqual(servicesOf(scanned([cov("systemd", "ok")], { containers: 0, running: 0, services: 12 })), { state: "known", text: "12 services" });
  assert.deepEqual(servicesOf(scanned([cov("systemd", "unsupported", "systemd is not the running init system")])), { state: "absent", text: "no systemd" });
  assert.deepEqual(servicesOf(scanned([cov("systemd", "failed", "dbus: connection refused")])), { state: "unknown", text: "unknown", reason: "systemd: dbus: connection refused" });
  assert.equal(servicesOf(scanned([])).reason, "systemd: not collected");
});

test("installed packages: counted only where dpkg was read", () => {
  assert.deepEqual(packagesOf(scanned([cov("dpkg", "ok")]), 412), { state: "known", text: "412 packages" });
  assert.deepEqual(packagesOf(scanned([cov("dpkg", "failed", "no status file")]), 0), { state: "unknown", text: "unknown", reason: "dpkg: no status file" });
  assert.equal(packagesOf(scanned([]), 3).state, "unknown");
});

test("the search example: openssl if the host has it, else another installed package", () => {
  const p = (name, source_name = name) => ({ name, source_name });
  assert.equal(searchExample([p("bash"), p("openssl")]), "openssl");
  // libssl3 comes from the source openssl: the search finds it by that name.
  assert.equal(searchExample([p("bash"), p("libssl3", "openssl")]), "openssl");
  assert.equal(searchExample([p("bash"), p("openssh-server", "openssh")]), "openssh");
  assert.equal(searchExample([p("zlib1g", "zlib"), p("adduser")]), "adduser");
  assert.equal(searchExample([]), undefined);
  assert.equal(searchExample(undefined), undefined);
});

test("CLI commands: as the server starts the CLI (cli_command), the host name only if the server would accept it", () => {
  const docker = "docker compose exec provenum provenum";
  assert.equal(cliCommand(docker, "hosts confirm-key", "web-01"), "docker compose exec provenum provenum hosts confirm-key web-01");
  assert.equal(cliCommand("provenum", "hosts confirm-key", "web_01.example.org"), "provenum hosts confirm-key web_01.example.org");
  // Not loaded yet, or not a plain command: the plain CLI.
  for (const cli of [undefined, "", "provenum; id", "$(id)", "a  b", "-x", "a\nb", "a|b", "x".repeat(201)]) {
    assert.equal(cliCommand(cli, "hosts confirm-key", "web-01"), "provenum hosts confirm-key web-01", JSON.stringify(cli));
  }
  // A name with shell characters, a leading hyphen or dot, or too long never
  // reaches the line (the server refuses them anyway): NAME instead.
  for (const evil of ["web; reboot", "$(id)", "`id`", "web&&id", "web|sh", "web\nreboot", "a b", "-oProxyCommand=id", "--fingerprint", ".x", "web'", "", "a".repeat(254)]) {
    const line = cliCommand(docker, "hosts confirm-key", evil);
    assert.equal(line, docker + " hosts confirm-key NAME", JSON.stringify(evil));
  }
  assert.equal(cliCommand(docker, "hosts list"), docker + " hosts list");
  // The explanations name the same command.
  const mismatch = explainScanError("host key mismatch: the host presented SHA256:abc", "provenum-collect", docker, "web-01");
  assert.match(mismatch.next, /`docker compose exec provenum provenum hosts confirm-key web-01`/);
  assert.match(explainConfirmError(403, "the host key changed", docker, "web-01").next, /`docker compose exec provenum provenum hosts confirm-key web-01`/);
  assert.match(explainConfirmError(403, "the host key changed", docker, "$(id)").next, /hosts confirm-key NAME`/);
  assert.match(explainScanError("host key mismatch").next, /`provenum hosts confirm-key`/);
});
