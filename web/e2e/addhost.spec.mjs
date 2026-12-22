// "Add host" in a real browser, against a real server and a real Debian
// container as the target (test/integration/webui_test.go starts both).
// The setup command is read from the page and run in the container as the
// operator would run it; what it prints is pasted back.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";

const env = (k) => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is not set: these tests are started by test/integration/webui_test.go`);
  return v;
};
const password = readFileSync(env("PROVENUM_E2E_PASSWORD_FILE"), "utf8").trim();
const container = env("PROVENUM_E2E_CONTAINER");
const address = env("PROVENUM_E2E_ADDRESS");
const port = env("PROVENUM_E2E_PORT");
const deadPort = env("PROVENUM_E2E_DEAD_PORT");
const shots = process.env.PROVENUM_E2E_SHOTS ?? "";

const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
// Runs text in the container as the user "admin" (sudo, no root login), in bash.
const asAdmin = (text) => docker("exec", "-u", "admin", container, "bash", "-c", text);
const asRoot = (text) => docker("exec", "-u", "root", container, "sh", "-c", text);

async function shot(page, name) {
  if (!shots) return;
  mkdirSync(shots, { recursive: true });
  await page.screenshot({ path: join(shots, `${name}.png`), fullPage: true });
}

async function login(page) {
  await page.goto("/");
  await page.getByLabel("User name").fill("admin");
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page.getByRole("link", { name: "Assets" })).toBeVisible();
}

async function addHost(page, name, addr, prt) {
  await page.goto("/hosts/new");
  await page.getByLabel("Name", { exact: true }).fill(name);
  await page.getByLabel("Address").fill(addr);
  await page.getByLabel("SSH port").fill(prt);
  await page.getByRole("button", { name: "Add host" }).click();
}

// The text of a block of the page, exactly (the page shows the command as the server sent it).
const blockText = (page, label) => page.getByLabel(label, { exact: true }).textContent();

// What the setup command printed on the host, as the operator pastes it.
function runSetup(command) {
  const out = asAdmin(command);
  expect(out).toContain("provenum: done.");
  return out;
}

test.describe.configure({ mode: "serial" });

let page;
test.beforeAll(async ({ browser }) => {
  page = await (await browser.newContext({ viewport: { width: 1280, height: 900 } })).newPage();
  await login(page);
});
test.afterAll(async () => page.context().close());

test("a server without hosts leads to Add host", async () => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "No hosts yet" })).toBeVisible();
  // No "No alerts": with nothing inventoried that would read like "all is well".
  await expect(page.getByText("No alerts")).toHaveCount(0);
  await shot(page, "01-start-page-without-hosts");
  await page.getByRole("link", { name: "Add host" }).click();
  await expect(page).toHaveURL(/\/hosts\/new$/);
  await expect(page.getByRole("button", { name: "Add host" })).toBeVisible();
});

test("the form names each mistake before anything is sent", async () => {
  await page.goto("/hosts/new");
  let sent = 0;
  page.on("request", (r) => r.method() === "POST" && r.url().includes("/api/v1/hosts") && sent++);
  await page.getByLabel("Name", { exact: true }).fill("bad name");
  await page.getByLabel("Address").fill("192.0.2.300");
  await page.getByLabel("SSH port").fill("0");
  await page.getByRole("button", { name: "Add host" }).click();
  await expect(page.getByText("Use letters, digits")).toBeVisible();
  await expect(page.getByText("a number in it is above 255")).toBeVisible();
  await expect(page.getByText("from 1 to 65535")).toBeVisible();
  await shot(page, "02-form-errors");
  expect(sent).toBe(0);
});

test("add a host, run the command on a real container, confirm the key, first scan", async () => {
  await addHost(page, "web-01", address, port);
  await expect(page).toHaveURL(/\/hosts\/new\?host=web-01$/);
  await expect(page.getByRole("heading", { name: "1 · Install the package on the host" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "2 · Run the setup command on the host" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "3 · Confirm the host key" })).toBeVisible();
  // The package step before the release: build, check, copy; no download.
  // Two blocks, each with its own copy button; the target's port (not 22
  // here) is in the scp line.
  const workstation = await blockText(page, "On your workstation");
  expect(workstation).toContain("make debs");
  expect(workstation).toContain(`scp -P ${port} bin/packages/provenum-collect_*_amd64.deb admin@${address}:`);
  expect(workstation).not.toMatch(/curl|wget|apt install/);
  expect(await blockText(page, "On the host")).toBe("sudo apt install ./provenum-collect_*_amd64.deb");
  await expect(page.getByRole("button", { name: "Copy" })).toHaveCount(3);

  // The command is exactly what the server sends.
  const command = await blockText(page, "Setup command");
  const api = await page.request.get("/api/v1/host-setup");
  expect((await api.json()).command).toBe(command);
  expect(command).toContain("sudo sh -eu <<'EOF'");
  expect(command).not.toContain(address);
  await shot(page, "03-package-and-command");

  // The copy button works without the Clipboard API (plain HTTP, old browsers).
  await page.evaluate(() => Object.defineProperty(navigator, "clipboard", { value: undefined, configurable: true }));
  await page.getByRole("button", { name: "Copy" }).nth(2).click();
  await expect(page.getByText("Copied.")).toBeVisible();

  const printed = runSetup(command);
  await page.getByLabel("Lines printed by the command").fill(printed);
  await shot(page, "04-paste-the-lines");
  await page.getByRole("button", { name: "Confirm host key and scan" }).click();

  const result = page.getByRole("region", { name: "web-01 is set up" });
  await expect(result).toBeVisible();
  await expect(result).toContainText("Debian");
  // What was asked, and only that: the container has neither systemd nor a
  // container runtime, so no "0 services" or "0 containers".
  const fact = (name) => result.getByText(name, { exact: true }).locator("..");
  await expect(fact("Services")).toContainText("no systemd");
  await expect(fact("Containers")).toContainText("Docker and Podman not installed");
  await expect(result).not.toContainText(/\b0 (containers|services)\b/);
  await expect(fact("Installed packages")).toContainText(/\d+ packages/);
  // openssl is on the target (libssl3, from the source openssl): the search for it.
  await fact("Installed packages").getByRole("link", { name: "Where does openssl run?" }).click();
  await expect(page).toHaveURL(/\/where\?q=openssl$/);
  await expect(page.getByText("web-01").first()).toBeVisible();
  await page.goBack();
  await expect(result).toBeVisible();
  // No vulnerability data here (the server is offline, with no bundle): what
  // the host needs is unknown, and the page says why. Never "up to date".
  await expect(result.getByText("Pending updates").locator("..")).toContainText("unknown");
  await expect(result).toContainText("What web-01 needs is not known yet");
  await expect(result).toContainText("set to offline");
  await expect(page.getByText(/up to date/i)).toHaveCount(0);
  await expect(page.getByText("Feeds are still loading")).toHaveCount(0);
  await shot(page, "05-result-without-feed-data");

  // A host that was scanned cannot be discarded from here.
  await expect(page.getByRole("button", { name: "Discard this host" })).toHaveCount(0);
  const refused = await page.request.post("/api/v1/hosts/web-01/discard", { headers: { "X-Provenum-Request": "1" } });
  expect(refused.status()).toBe(409);
  expect((await refused.json()).error).toContain("host key was confirmed");
});

test("a reload resumes with the package lines and the command, and a failed first scan is retried without starting over", async () => {
  await addHost(page, "web-02", address, port);
  await expect(page).toHaveURL(/host=web-02$/);
  const command = await blockText(page, "Setup command");
  // The package goes missing before the scan: the scan fails for that reason.
  asRoot("mv /usr/bin/provenum-collect /usr/bin/provenum-collect.off");
  await page.reload();
  await expect(page.getByRole("heading", { name: "3 · Confirm the host key" })).toBeVisible();
  // Not only the paste step: the package lines and the command are there again.
  expect(await blockText(page, "On your workstation")).toContain("make debs");
  expect(await blockText(page, "Setup command")).toBe(command);
  await shot(page, "06-resumed-after-reload");

  // The command is run while the package is missing: it stops, changes nothing.
  let refusedText = "";
  try {
    asAdmin(command);
  } catch (e) {
    refusedText = String(e.stderr ?? e);
  }
  expect(refusedText).toContain("install the provenum-collect package first");
  // The package is back for the command, and gone again for the scan.
  asRoot("mv /usr/bin/provenum-collect.off /usr/bin/provenum-collect");
  const printed = runSetup(command);
  asRoot("mv /usr/bin/provenum-collect /usr/bin/provenum-collect.off");
  await page.getByLabel("Lines printed by the command").fill(printed);
  await page.getByRole("button", { name: "Confirm host key and scan" }).click();

  const failed = page.getByRole("alert").filter({ hasText: "provenum-collect package is not installed" });
  await expect(failed).toBeVisible();
  await expect(failed).toContainText("Install the package (step 1), then scan again.");
  await shot(page, "07-first-scan-failed");
  // After a reload it is still there: the cause comes from the server.
  await page.reload();
  await expect(page.getByRole("alert").filter({ hasText: "provenum-collect package is not installed" })).toBeVisible();
  // Scanning again without the package fails the same way, without starting over.
  await page.getByRole("button", { name: "Scan again" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "provenum-collect package is not installed" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Scan again" })).toBeVisible();
  // The package and the command can be shown again from here.
  await page.getByText("Show the package and the setup command again").click();
  expect(await blockText(page, "Setup command")).toBe(command);

  asRoot("mv /usr/bin/provenum-collect.off /usr/bin/provenum-collect");
  await page.getByRole("button", { name: "Scan again" }).click();
  await expect(page.getByRole("region", { name: "web-02 is set up" })).toBeVisible();
});

test("a host that was not reachable when added can be resumed, and discarded when the address was wrong", async () => {
  await addHost(page, "typo-01", "127.0.0.1", deadPort);
  await expect(page).toHaveURL(/host=typo-01$/);
  const notice = page.getByRole("alert").filter({ hasText: "could not reach" });
  await expect(notice).toBeVisible();
  await expect(notice).toContainText(`127.0.0.1:${deadPort}`);
  // Reload: the host is still there, with the same help.
  await page.reload();
  await expect(notice).toBeVisible();
  await expect(page.getByRole("heading", { name: "2 · Run the setup command on the host" })).toBeVisible();
  // The host list says that its setup is not finished, and leads back.
  await page.goto("/assets");
  await page.getByRole("link", { name: "Setup not finished · continue" }).first().click();
  await expect(page).toHaveURL(/hosts\/new\?host=/);

  // Confirming the key tries again, and says what it found.
  await page.goto("/hosts/new?host=typo-01");
  await page.getByLabel("Lines printed by the command").fill("256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA root@x (ED25519)");
  await page.getByRole("button", { name: "Confirm host key and scan" }).click();
  const unreachable = page.getByRole("alert").filter({ hasText: "cannot reach the host to check the key" });
  await expect(unreachable).toBeVisible();
  await shot(page, "08-not-reachable");

  await page.getByRole("button", { name: "Discard this host" }).click();
  await page.getByRole("button", { name: "Yes, discard typo-01" }).click();
  await expect(page).toHaveURL(/\/hosts\/new$/);
  const hosts = await (await page.request.get("/api/v1/hosts")).json();
  expect(hosts.hosts.map((h) => h.name)).not.toContain("typo-01");
  // The name is free again.
  await addHost(page, "typo-01", address, port);
  await expect(page).toHaveURL(/host=typo-01$/);
});

test("a changed host key shows a red warning and no confirm button, and the server refuses anyway", async () => {
  // The host gets new SSH host keys (a reinstall) and sshd reads them again.
  asRoot("rm -f /etc/ssh/ssh_host_* && ssh-keygen -A >/dev/null && kill -HUP 1");
  await expect
    .poll(async () => {
      const r = await page.request.post("/api/v1/scans", { headers: { "X-Provenum-Request": "1" }, data: { hosts: ["web-01"] } });
      expect(r.status()).toBe(202);
      await new Promise((ok) => setTimeout(ok, 1500));
      return (await (await page.request.get("/api/v1/hosts/web-01")).json()).key_status;
    }, { timeout: 60_000 })
    .toBe("host_key_mismatch");

  await page.goto("/hosts/new?host=web-01");
  const warning = page.getByRole("region", { name: "Host key changed" });
  await expect(warning).toBeVisible();
  await expect(warning).toContainText("The SSH host key of web-01 changed");
  await expect(warning).toContainText("provenum hosts confirm-key web-01");
  // The command to copy, as the server starts the CLI (cli_command; the
  // default here, "docker compose exec provenum provenum" in the Docker image).
  await expect(page.getByLabel("Command to confirm the new key")).toHaveText("provenum hosts confirm-key web-01");
  await expect(page.getByRole("button", { name: /confirm/i })).toHaveCount(0);
  await expect(page.getByLabel("Lines printed by the command")).toHaveCount(0);
  await shot(page, "09-key-changed");

  const refused = await page.request.post("/api/v1/hosts/web-01/host-key", {
    headers: { "X-Provenum-Request": "1" },
    data: { text: "256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA root@x (ED25519)" },
  });
  expect(refused.status()).toBe(403);
  expect((await refused.json()).error).toContain("host_key_mismatch");
});

test("a session without host-setup is offered nothing", async ({ browser }) => {
  // The server refuses such a session whatever the UI shows (Go tests of
  // internal/server/api); this is what the UI does with it.
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  await p.route("**/api/v1/whoami", async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    await route.fulfill({ response: res, json: { ...body, scopes: ["read", "plan"], user: { ...body.user, admin: false } } });
  });
  await p.goto("/");
  await p.getByLabel("User name").fill("admin");
  await p.getByLabel("Password").fill(password);
  await p.getByRole("button", { name: "Log in" }).click();
  await expect(p.getByRole("link", { name: "Assets" })).toBeVisible();
  await p.goto("/assets");
  await expect(p.getByRole("heading", { name: "Assets" })).toBeVisible();
  await expect(p.getByRole("link", { name: "Add host", exact: true })).toHaveCount(0);
  await p.goto("/hosts/new");
  await expect(p.getByRole("alert")).toContainText("needs an admin account");
  await expect(p.getByLabel("Name", { exact: true })).toHaveCount(0);
  await shot(p, "10-without-host-setup");
  await ctx.close();
});
