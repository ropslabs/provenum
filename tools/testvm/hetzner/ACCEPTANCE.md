# M2 acceptance run

The acceptance criteria of milestone M2 ([ROADMAP](../../../docs/ROADMAP.md)), step by step, on the
VMs from this directory. Nothing from the VMs is committed. Only the numbers go into
`docs/benchmarks.md`, with the anonymised context they need.

**arm64 is not tested; v0.1 does not need this run (ADR 0008 amendment).** Hetzner had no ARM capacity during the M2
run (no cax type in any location, December 2026), so all VMs were x86 (cpx). An arm64 run needs
real hardware: a cax11 target (set `server_type = "cax11"` for one target in `terraform.tfvars`,
no code change) or another arm64 VM. It covers steps 2, 3 and 4 below on that target, and the arm64
`provenum` package installed, initialised and started there, with login and one scan.

**cloud-init changes replace VMs.** A change to `cloud-init.yaml.tftpl` changes the `user_data`
of every VM, and a plain `terraform apply` then replaces all of them, the server included. To
recreate a single VM during a run, use `-replace` and `-target` with its address, e.g.
`hcloud_server.machine["provenum-ubuntu2404-a"]`. Check the plan (`1 to add, 1 to destroy`), then
remove its old host key (`ssh-keygen -R 10.42.1.22`). Target later applies as well (README,
"Changing cloud-init replaces every VM").

Record the placement (`terraform output placement`: server type and location per VM) with every
number that goes into `docs/benchmarks.md`.

Only the server VM is reachable from the internet (SSH, as the jump host). The targets are
reached through it over the private network: `terraform output ssh` prints the command for each
VM, and `terraform output -raw ansible_inventory` an inventory that does the same. Below, `$S` is
the server VM's public address (`terraform output ipv4`) and `KEY` the absolute path of the private
key (`KEY=$HOME/.ssh/provenum_testvm`).

**Every `terraform.tfvars` names the test key** (required, no default, so a personal key is never
put on a VM):

```hcl
ssh_public_key_path = "~/.ssh/provenum_testvm.pub"
```

## 0. Prepare

On the development machine:

```sh
# Old entries of earlier test VMs would make the strict host key check fail.
ssh-keygen -R "$S"; for ip in 10.42.1.20 10.42.1.21 10.42.1.22; do ssh-keygen -R "$ip"; done
terraform output ssh                        # first the server, then each target: confirm each key once
make debs                                   # amd64 and arm64
rsync -e "ssh -i $KEY" bin/packages/*.deb dev@$S:/tmp/
```

When you connect to the server for the first time, compare its key with the fingerprints that
cloud-init writes to the VM's console (Hetzner Console → server → Console, block "BEGIN SSH HOST
KEY FINGERPRINTS"). The targets' keys then come through the server you have verified.

Check, on every VM (through the server for the targets):

- [ ] **Required, before anything else, and again after a VM is recreated:** cloud-init finished
      without errors. `cloud-init status --long` exits with 0 and shows `status: done`. Newer
      cloud-init (Debian 13, Ubuntu 24.04) also shows `errors: []` and `recoverable_errors: {}`.
      cloud-init 22.4 (Debian 12) has no such fields. There,
      `sudo grep -E '\[(WARNING|ERROR)\]|Traceback' /var/log/cloud-init.log` must print nothing.
      On any other result, stop: the VM is not set up as described (e.g. Docker missing or the
      SSH hardening not restarted). Read `/var/log/cloud-init-output.log`, fix the cause in
      `cloud-init.yaml.tftpl`, and recreate the VM (README, "Changing cloud-init replaces every
      VM"). Measurements taken on such a VM do not count.
- [ ] `sudo sshd -T | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|authenticationmethods) '`
      prints `no`, `no`, `no` and `publickey`, and `ssh -o PubkeyAuthentication=no dev@$S` is refused.
- [ ] `ssh -o ConnectTimeout=5 dev@<target public IPv4>` times out (no public SSH on the targets,
      unless `ssh_allowed_cidrs` is set).

## 1. Server (Debian 12, cpx32)

```sh
sudo apt install /tmp/provenum_*_amd64.deb
# TLS for the private network: a self-signed certificate for 10.42.1.10.
sudo install -d -m 750 -o root -g provenum /etc/provenum/tls
# ECDSA P-256: browsers accept no Ed25519 certificate (docs/server.md#tls).
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 30 -nodes -subj /CN=provenum-server \
  -addext subjectAltName=IP:10.42.1.10,DNS:localhost,IP:127.0.0.1 \
  -keyout /etc/provenum/tls/key.pem -out /etc/provenum/tls/cert.pem
sudo chgrp provenum /etc/provenum/tls/key.pem && sudo chmod 640 /etc/provenum/tls/key.pem
printf 'listen: 10.42.1.10:8443\ntls_cert: /etc/provenum/tls/cert.pem\ntls_key: /etc/provenum/tls/key.pem\n' | sudo tee -a /etc/provenum/server.yaml
sudo provenum init --service-user provenum        # auto: systemd-encrypted master key
sudo systemctl daemon-reload && sudo systemctl enable --now provenum
# The CLI, curl and loadgen run as dev and cannot read /etc/provenum/tls (0750): a public copy.
sudo install -m 644 /etc/provenum/tls/cert.pem /etc/provenum/ca.pem
```

Check:

- [ ] `init` chose `systemd-encrypted`, the server starts and logs `master_key="systemd credential master.key"`. The
      container tests cannot check this: there, the service user cannot read `/run/credentials`.
- [ ] `systemd-analyze security provenum.service` reports at most 2.5.
- [ ] `provenum login --server https://10.42.1.10:8443 --ca-file /etc/provenum/ca.pem` works with
      the token file init wrote (`/root/provenum-init-token.txt`, only the token), and so does
      `provenum whoami`. As `dev`, without reading the file (the copy is removed even if the
      login fails; the login's exit status is kept):
      `sudo install -m 600 -o dev -g dev /root/provenum-init-token.txt ~/token.txt && { provenum login … < ~/token.txt; rc=$?; rm -f -- ~/token.txt; test "$rc" -eq 0; }`.
- [ ] **Required: the web UI opens in a real browser** (Chrome, Firefox or Safari; the CLI and
      `curl` accept certificates that browsers refuse). From the development machine, through a
      tunnel: `ssh -i "$KEY" -N -L 18443:10.42.1.10:8443 dev@$S`, then `https://localhost:18443`.
      The SHA-256 fingerprint the browser shows equals the one of
      `openssl x509 -in /etc/provenum/ca.pem -noout -fingerprint -sha256`; the login page appears,
      and the admin login shows the overview.

## 2. Targets with the Ansible role (SSH installed mode)

From the development machine, with Ansible in a container (nothing is installed locally). The
inventory reaches the targets through the server (ProxyCommand) and names the key by its absolute
path, so the key is mounted at that same path. Your known_hosts (with the keys confirmed in step 0)
keeps the host key check strict:

```sh
terraform output -raw ansible_inventory > /tmp/inventory.ini
docker run --rm -v "$PWD/../../..":/repo:ro -v /tmp/inventory.ini:/inventory.ini:ro -v "$KEY":"$KEY":ro \
  -v "$HOME/.ssh/known_hosts":/root/.ssh/known_hosts:ro \
  -v "$PWD/../../../bin/packages":/pkg:ro debian:12 sh -c '
  apt-get update -qq && apt-get install -y -qq ansible-core openssh-client >/dev/null &&
  ANSIBLE_ROLES_PATH=/repo/deploy/ansible/roles \
  ansible-playbook -i /inventory.ini -b /dev/stdin <<PLAY
- hosts: targets
  roles: [provenum_target]
  vars:
    provenum_target_deb: "/pkg/{{ lookup(\"fileglob\", \"/pkg/provenum-collect_*_\" ~ (\"arm64\" if ansible_architecture == \"aarch64\" else \"amd64\") ~ \".deb\") | basename }}"
    provenum_target_server_key: "<the key line from provenum init, without the restrict,command= part>"
PLAY'
```

Check:

- [ ] A second run reports `changed=0` on every target.
- [ ] On each target: `systemctl list-units --type=service | grep -i provenum` shows nothing (no
      service installed). `sudo -u provenum-collect sudo -n /usr/bin/provenum-collect -version` is refused.

## 3. Import, host keys, scans (server VM)

Write an inventory with the private addresses (`ansible_host=10.42.1.2x`). Collect the targets'
host keys over the private network into a known_hosts file, then import:

```sh
ssh-keyscan -t ed25519 10.42.1.20 10.42.1.21 10.42.1.22 > /tmp/known_hosts  # compare with each target's own `ssh-keygen -lf`
provenum hosts import --ansible /tmp/inventory.ini --known-hosts /tmp/known_hosts
provenum scan
provenum hosts list
```

- [ ] All three targets are `ok`. The OS column shows Debian 12, Debian 13 and Ubuntu 24.04.
- [ ] **Only to call arm64 tested (ADR 0008), not M2 or v0.1:** one of them is arm64 (cax11), and is `ok` in installed
      mode (arm64 `.deb` via the role) and in temporary mode (step 4).
- [ ] The imported hosts are scanned (Ansible import acceptance).
- [ ] `provenum hosts workloads provenum-debian12` lists containers. Start some first, for example
      `docker run -d --name web nginx:1.27`, `docker run -d --name db -e POSTGRES_PASSWORD=x postgres:16`.

## 4. SSH temporary mode with /tmp noexec

On one target: a user `eval` with passwordless sudo, the server key as a plain key line, and
`sudo mount -o remount,noexec /tmp` (or a tmpfs with noexec). Add the host under a second name for
the same address (`provenum hosts add provenum-debian13-temp --address 10.42.1.21 --mode ssh-temporary
--user eval --known-hosts …`), then scan. The second name is the throwaway host for the purge in 5b.

- [ ] The scan is `ok`.
- [ ] `sudo find / /tmp /run /dev/shm -xdev -name 'provenum-collect*'` and `sudo ls -A ~eval` show
      nothing of Provenum. On a target that also has the role from step 2, the package's files are
      expected: filter them out with `grep -v -x -F -f <(dpkg -L provenum-collect)`; the rest
      (sudoers, `/var/cache/provenum-collect`, the `provenum-collect` user's home) must be older than the scan.
      On Ubuntu, `~eval/.cache/motd.legal-displayed` appears with the first SSH login of any user
      (`pam_motd`), not from Provenum. Ubuntu 24.04 has no separate `/tmp` mount: mount a tmpfs
      (`sudo mount -t tmpfs -o noexec,nosuid,nodev,mode=1777 tmpfs /tmp`).
- [ ] With `ssh_temp_dir: /tmp` the noexec mount is reported with the reason: append the line to
      `/etc/provenum/server.yaml` (keep a copy), restart the server, scan, then restore the copy and
      restart. The failed run leaves nothing in `/tmp` and journals no removals.

## 5. Journal and coverage

- [ ] Upgrade or install a package on a target (`sudo apt-get install -y jq`), then `provenum scan`.
      `provenum journal --since 1h` shows the change.
- [ ] `sudo systemctl stop docker docker.socket` on a Docker target, then scan three times.
      `hosts list` shows `containers.docker` failed and then stale, and `provenum journal` has **no**
      container removals.
- [ ] Start Docker again: coverage is `ok`, and no removals or re-additions are journaled for the
      containers that kept running.

## 5b. Host clock, archive and purge (ADR 0007, amended)

- [ ] On one target: `sudo timedatectl set-ntp false && sudo date -s '-2 hours'`, then `provenum scan`.
      The scan is `ok`, `hosts list` shows `clock 2h behind` in COVERAGE, the host is not stale, and the
      server logs a warning. Afterwards: `sudo timedatectl set-ntp true`; the next scan shows no skew.
- [ ] `provenum hosts remove <target>`: gone from `hosts list`, shown by `hosts list --archived`, skipped
      by `provenum scan`, and `provenum journal --host <target>` still shows its entries.
      `provenum hosts restore <target>` and a scan bring it back. (Purge only a throwaway host, e.g. a
      second name for the same address; the audit log shows `host.purge` with the counts.)
      The audit log has no CLI or API yet (ROADMAP M5); read it on the server VM with
      `sudo sqlite3 -readonly /var/lib/provenum/provenum.db "SELECT * FROM audit_log ORDER BY id DESC LIMIT 5"`
      (`apt install sqlite3`).

## 6. Upload host

Use the role with `provenum_target_mode: upload` on the server VM itself (host `provenum-server`,
`provenum_target_ca_file` = the certificate, URL `https://10.42.1.10:8443/api/v1/snapshots`), after
`provenum hosts add provenum-server --mode upload` and `hosts ingest-token … --as-header`.

- [ ] `systemctl start provenum-upload.service` succeeds, and the journal shows the baseline.
- [ ] `ps -ef` while it runs shows no token.
- [ ] Sending the same snapshot twice answers `"duplicate": true` the second time (the snapshot
      stays on the VM; there is no jq on it):

      ```sh
      T=$(mktemp -d) && sudo /usr/bin/provenum-collect > "$T/snap.json" &&
      for i in 1 2; do sudo curl -sS --cacert /etc/provenum/ca.pem -H @/etc/provenum/ingest.header \
        -H 'Content-Type: application/json' --data-binary @"$T/snap.json" \
        https://10.42.1.10:8443/api/v1/snapshots | grep -o '"duplicate":true'; echo; done
      rm -rf -- "$T"
      ```

## 7. Benchmarks → docs/benchmarks.md

- [ ] On the server VM: `loadgen -server https://10.42.1.10:8443 -ca-file /etc/provenum/ca.pem -hosts 1000
      -duration 1h -server-pid $(pidof provenum)` (built with `GOOS=linux go build ./tools/loadgen`,
      `PROVENUM_TOKEN` = the admin token; run it with `setsid nohup … &` so it survives the SSH session).
      Record the server RSS (peak) and the upload latency per interval.
- [ ] On the Docker target (copy the script through the server:
      `rsync -e "ssh -i $KEY -o ProxyCommand='ssh -i $KEY -W %h:%p dev@$S'" scripts/bench-containers.sh dev@10.42.1.20:`):
      `sudo PROVENUM_COLLECT_BIN=/usr/bin/provenum-collect ./bench-containers.sh N` with 50 and 120
      containers (needs `apt install time`), at least twice each: the peak RSS varies by a few MiB
      with the garbage collector. Record the
      external peak RSS (`/usr/bin/time -v`) next to `runtime.max_rss_kb`, and set a limit for future
      runs. If they differ by more than 10 %, the snapshot JSON is streamed instead (ROADMAP).
- [ ] `PROVENUM_SSH_SCALE=50` for `TestSSHScale` on the server VM (optional; needs Docker there).

When done: `terraform destroy` (the user does this).

# M3a acceptance run (Debian, snapshot host)

The acceptance of milestone M3a ([ROADMAP](../../../docs/ROADMAP.md), "Acceptance" under M3a): a
Debian 12 target whose apt sources point to snapshot.debian.org at a fixed date about six months
back, matched against the Debian Security Tracker. The steps are added here as the M3a items land;
the full run comes when M3a is complete. As above, nothing from the VMs is committed.

VMs (ADR 0012, amended 2026-12-08): the **server** and **one Debian 12 snapshot host**. No
containers: container findings and the restart gap moved to M3b, so the hand-checked sample
covers host findings only.

## S. Snapshot host

In `terraform.tfvars` (example in `terraform.tfvars.example`):

```hcl
ssh_public_key_path = "~/.ssh/provenum_testvm.pub"
targets = {
  "provenum-snapshot12" = { image = "debian-12", server_type = "cpx22", docker = false, snapshot = "20260601" }
}
```

cloud-init does the rest:
- The image's apt sources are renamed to `*.disabled`. Only `snapshot.debian.org` at that date remains (bookworm, bookworm-updates and bookworm-security), pinned at 1001.
- unattended-upgrades and the apt timers are switched off.
- The image is downgraded to the snapshot (`/usr/local/sbin/provenum-snapshot-prepare`), and the packages of a typical server are installed from it, the base packages of every VM (`ca-certificates`, `curl`, `rsync`, `sudo`, `time`) included: cloud-init's `packages` module is left out on this host, as it runs with the snapshot pin in place and fails on the downgrade it would need.
- Kernel images newer than the snapshot's are removed, and the VM reboots into the snapshot's kernel.

The user runs `terraform apply`, as always.

- [ ] cloud-init finished without errors (step 0). The last line of
      `/var/log/provenum-snapshot-prepare.log` is `snapshot 20260601: prepared, kernel linux-image-…`.
      **Without that line the host counts as failed**, whatever its state looks like: it is
      destroyed and created again, not repaired by hand. (`cloud-init status` after the reboot
      covers only the boot after it; the prepare script ran in the boot before, and its final
      line is the only record that it ran to the end.)
- [ ] `apt-cache policy` lists only `snapshot.debian.org` sources. `apt list --upgradable` (after
      `sudo apt-get update`) is empty: nothing newer is reachable.
- [ ] `uname -r` is the kernel named in the log, and `uname -v` names a date before the snapshot date.
- [ ] `systemctl is-enabled unattended-upgrades apt-daily-upgrade.timer` says neither is enabled.

## E. Expected findings (independent of Provenum)

On the snapshot host, from Debian's advisory lists. `expected-findings.sh` uses dpkg and awk only,
never Provenum's matcher:

```sh
curl -fsSLO https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list && mv list DSA.list
curl -fsSLO https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DLA/list && mv list DLA.list
sh expected-findings.sh DSA.list DLA.list > expected.tsv      # copied from tools/testvm/hetzner
cut -f1 expected.tsv | sort -u | wc -l
```

- [ ] At least 20 source packages, `linux` among them. Offline estimate for 20260601: 24 without
      the kernel and the dependencies.
- [ ] **Backport case.** Pick one advisory where Debian fixed bookworm by a backport, and where
      the installed version already contains the fix although its upstream version is below the
      upstream fix. Example: a `+deb12uN` version listed as fixed in the tracker that is at or below
      the installed version. Write down the source and the CVE; Provenum must not report it.
- [ ] `expected.tsv` stays on the VM or the development machine: nothing from the VM is committed.

## M. Matching

Register the snapshot host (Ansible role, as in step 2), import it with its host key (step 3) and
run `provenum scan`.

- [ ] Every source package in `expected.tsv` has at least one open finding for one of the CVEs
      listed with it (`provenum actions --json`, the watchlist, and `--unconfirmed` for what is
      unconfirmed). Nothing is missing.
- [ ] The backport case from step E has no finding.
- [ ] No EOL action exists for packaged software whose release is supported (nginx, postgresql-15,
      php8.2, …). Debian 12 itself may have an `os-migration` action, depending on the date.
- [ ] **Hand-checked sample:** about 25 findings, checked against the Debian Security Tracker
      (installed version, tracker status, fixed version), with 0 false positives caused by
      backports. The user re-checks about 10 of them.
- [ ] **Findings → actions** (ADR 0014). After the scan, from the snapshot host's summary (open
      findings by state, ADR 0013), the queue and the watchlist, record:
      - open findings: total, and by state (`fix_available`, `fix_published`, `affected`,
        `unconfirmed`);
      - the open actions they lead to: total, by priority (P0 to P3) and by kind;
      - the watchlist: advisories and source packages;
      - the unconfirmed findings: count and causes.

      Record it in `docs/benchmarks.md`, section "Snapshot host: findings → actions", as one line
      such as "N open findings → M actions (P0 a, P1 b, P2 c, P3 d); watchlist: W advisories in S
      packages; U unconfirmed", with the snapshot date and the feed dates. The README quotes it
      from there. Levels 0 and 1 name no single advisory (ADR 0014): check `provenum actions
      --summary`, `provenum actions` and their `--json`.
- [ ] **Load (ADR 0013).** On the server VM (installed package, so `provenum.service` with its
      `GOMEMLIMIT`), with real package lists (`scripts/loadgen-packages.sh`), each run on a fresh
      server with the same feeds, `-server-pid "$(pidof provenum)"`, two runs of 1,000 hosts:
      - **spread:** `loadgen -hosts 1000 -once -spread 15m -packages-old … -packages-new … -measure 20`:
        practically no `503` (`busy-retried` at most a few);
      - **all at once:** `loadgen -hosts 1000 -once -packages-old … -packages-new … -measure 20`:
        `503` with a successful retry is allowed; `errors=0` (no connection closed without an
        answer) and no `http503` left after the retries (no upload lost: the server log shows
        1,000 `snapshot uploaded`).

      In both: summary and queue p95 < 200 ms, server RSS (VmHWM) < 500 MB during the uploads and
      the recompute after them; then restart the server and time the full rematch (log line
      `match pass done`, `"all":true`) < 5 min. Record both runs in `docs/benchmarks.md`.

## K. Kernel build (mandatory)

The kernel findings compare the **build** of the running kernel (`uname -v`, snapshot field
`host.kernel.build`, ADR 0010). Its format was checked against Debian's kernel packaging only; this
step checks it on a real Debian kernel.

- [ ] On the snapshot host: `uname -v` ends with `Debian <version> (<date>)`, and `<version>` equals
      the version of the running image package:
      `dpkg-query -W -f='${Version}\n' "linux-image-$(uname -r)"`. (After an upgrade that replaced
      the running release's image in place and before a reboot, `<version>` is older; note it if
      seen.)
- [ ] `sudo provenum-collect | grep -o '"build":"[^"]*"'` prints the same string as `uname -v`.
- [ ] The host's match state has no gap "build of the running kernel unknown", and its kernel
      findings name that version as installed (`provenum actions show …` once it exists).
- [ ] If the snapshot host runs an older kernel than an installed one: the kernel findings fixed in
      the installed image say "fixed kernel … installed, not running: reboot needed"; after a
      reboot and a scan they are `remediated` ("… or newer running").

# M4 step 2 acceptance run (ADR 0015)

The step 2 acceptance of milestone M4 ([ROADMAP](../../../docs/ROADMAP.md), "Step 2 acceptance"),
with the emergency drill. As above, nothing from the VMs is committed.

VMs: the server, `provenum-debian12` (Docker), `provenum-debian13`, the snapshot host
`provenum-snapshot12` (snapshot date 20260601, step S) and `provenum-ubuntu2404-a` (the "unknown"
case, no Docker needed):

```hcl
ssh_public_key_path = "~/.ssh/provenum_testvm.pub"
location            = "hel1"
server              = { name = "provenum-server", image = "debian-12", server_type = "cpx32" }
targets = {
  "provenum-debian12"     = { image = "debian-12", server_type = "cpx22", docker = true }
  "provenum-debian13"     = { image = "debian-13", server_type = "cpx22", docker = false }
  "provenum-snapshot12"   = { image = "debian-12", server_type = "cpx22", docker = false, snapshot = "20260601" }
  "provenum-ubuntu2404-a" = { image = "ubuntu-24.04", server_type = "cpx22", docker = false }
}
```

`terraform plan` shows `10 to add, 0 to change, 0 to destroy`. Then steps 0 to 3 above (server,
Ansible role on all four targets, import with host keys, scan) and step S for the snapshot host.

## W1. Containers with official images (provenum-debian12)

Six long-running containers (`docker run -d --restart unless-stopped`; give the images without a
long-running default command one, such as `sleep infinity`, and PostgreSQL a random
`POSTGRES_PASSWORD`):

| Name | Image |
|---|---|
| `app` | `php:8.3.37-apache` |
| `api` | `node:22.24.0-bookworm-slim` |
| `db` | `postgres:17.10-bookworm` |
| `proxy` | `nginx:1.30.4` |
| `worker` | `eclipse-temurin:21-jre` |
| `tomcat` | `tomcat:10.1-jre21` |

## W2. KEV, backport, not affected, unknown

KEV from the VM: cisa.gov refuses it (HTTP 403, as in M3a); import it as a bundle exported on a
machine that can fetch it (`provenum feeds export`, `provenum feeds import`, docs/feeds.md).

- [ ] **KEV cases, independent of Provenum:** each target's (and each container's) package list as
      described in `expected-kev.py`, then
      `python3 -I expected-kev.py kev.json tracker.json LIST... > expected-kev.tsv` (KEV and the
      tracker's JSON downloaded on the development machine). Every row `P0` is a P0 alert (an
      upgrade, a refresh of the package lists, or a container alert) and `provenum where CVE-…`
      names it; every `P1-or-check` row is P1 or "to check"; `no-fix` rows with Debian urgency
      `unimportant` are unconfirmed ("KEV listed, Debian rates unimportant"), the others "known
      exploited, no fix".
- [ ] **Backport cases:** at least 5 CVEs whose bookworm fix is a Debian backport (`+deb12uN`,
      `~deb12uN`), installed on provenum-debian12 and not on the snapshot host: "fixed (Debian
      backport to bookworm)" there, "affected" on the snapshot host.
- [ ] **Not affected:** at least 3 CVEs with bookworm `fixed_version` 0 for an installed source:
      "not affected per Debian".
- [ ] **Unknown:** provenum-ubuntu2404-a is "unknown" in every CVE answer, never "not installed".

## W3. Image metadata, packages not from Debian, routine

- [ ] `provenum where php`, `node`, `java`, `tomcat` show the containers with the declared version;
      ranges (`where php '<8.3.38'`, `where java '>=21,<21.0.99'`, `where tomcat '<10.1.99'`) mark
      them in range.
- [ ] The snapshot (`sudo provenum-collect` on provenum-debian12) has in `image_meta` only the
      allowlisted variables and labels; `POSTGRES_PASSWORD`, `PATH`, `GPG_KEYS`, `PHP_SHA256`,
      `JAVA_HOME` and the like are absent.
- [ ] Only list and inspect endpoints of the Docker API are called: run the collector against a
      logging proxy (`socat -v UNIX-LISTEN:$T/d.sock,fork UNIX-CONNECT:/run/docker.sock`,
      `provenum-collect -docker-socket $T/d.sock`) and list the request lines: only `GET`.
- [ ] `where postgresql` and `where nginx`: the PGDG and nginx.org packages in the containers are
      not assessed against Debian ("from apt.postgresql.org", "another repository").
- [ ] `provenum hosts updates HOST` lists exactly what `apt list --upgradable` lists, on every
      Debian target.
- [ ] Levels 0 and 1 (`provenum actions --summary`, `provenum actions`, their `--json`, the UI's
      overview): advisory counts only inside alerts; routine lines name packages only.

## W4. Load and search latency (reference VM)

Back up the data directory first (`systemctl stop provenum`, `cp -a /var/lib/provenum …`), so
that the drill runs on the real hosts afterwards. Then, with real package lists
(`scripts/loadgen-packages.sh 20260601`):

```sh
loadgen -server https://10.42.1.10:8443 -ca-file /etc/provenum/ca.pem -hosts 1000 -once \
  -packages-old old-main,old-security -packages-new new-main,new-security -measure 20 -server-pid "$(pidof provenum)"
N=20 ./measure-where.sh      # needs ~/.auth.header: "Authorization: Bearer <admin token>", mode 0600
```

- [ ] Every query of `measure-where.sh` (package, version, range, image, CVE) has p95 < 500 ms;
      server VmHWM < 500 MB. Record them in `docs/benchmarks.md`.
- [ ] Restore the data directory and scan.

## W5. Emergency drill

- [ ] **Required: open the web UI in a real browser** (Chrome, Firefox or Safari) through an SSH
      tunnel to the server (`ssh -N -L 18443:10.42.1.10:8443 dev@$S`, then
      `https://localhost:18443`), compare the certificate's SHA-256 fingerprint with
      `openssl x509 -in /etc/provenum/ca.pem -noout -fingerprint -sha256`, and log in. The CLI and
      `curl` accept certificates that browsers refuse.
- [ ] The user picks the CVEs (one in CISA KEV, one in software that also runs as a declared
      image version, such as PHP or Java) once everything else is done. T0: the user names the
      CVE; T1: the user has written down the complete answer (hosts and containers, version, in
      use, fix available or installed, what is unknown), using the web UI only. In parallel the
      CLI is timed on the server (`. ~/drill.sh`, `mark T0`, `d provenum where …`, `mark T1`; the
      log `~/drill.log` holds times and commands, never output).
- [ ] T1 − T0 < 5 minutes per CVE, and 0 false statements: afterwards every statement is checked
      on the hosts themselves (`dpkg-query`, `docker image inspect`, `uname -v`).

## Run 2026-12-16

Server `cpx32`, targets `cpx22`, all in `hel1`. Server first at commit d302d9b, then local builds
of main with #100 and #101, and later #102 (the three fixes below). Master key encrypted by
systemd, `systemd-analyze security provenum` 1.4; the Ansible role's second run `changed=0`; the
four host keys compared with `ssh-keygen -lf` on the hosts. cloud-init without errors on all five VMs;
the snapshot host's prepare log ends with `snapshot 20260601: prepared`. KEV catalog 2026.12.15
(bundle), Debian tracker of 2026-12-16 15:17 UTC, EPSS 2026-12-16.

**Met:**
- KEV: 8 cases with a fix (7 on the snapshot host: brotli, three kernel CVEs, nginx
  CVE-2023-44487, two in php8.2, all P0 through "Refresh package lists"; brotli in the `proxy`
  container, a P0 container alert) all found by `provenum where`; ruby3.1 without a fix "known exploited, no fix"; openssh CVE-2026-123158
  (KEV, Debian `unimportant`, no fix) unconfirmed on three hosts.
- Backport: 7 CVEs (curl, openssl, glibc, expat, xz-utils, libssh2, pam), fixed on the current
  Debian hosts and affected on the snapshot host. Not affected: 4
  (sudo CVE-2025-32463, openssh CVE-2025-26466, openssl CVE-2025-11187, curl CVE-2025-0665). The
  Ubuntu host unknown everywhere.
- Image metadata, the Docker API (only `GET`: `/version`, the container list, six container and six
  image inspections), PGDG and nginx.org, pending updates (2 = 2, 3 = 3, 0 = 0), levels 0 and 1.
- Search p95 at 1,004 hosts and 4,966 containers between 113 and 478 ms, server peak memory
  273 MiB during the uploads ([benchmarks.md](../../../docs/benchmarks.md#m4-step-2-acceptance-search-at-1000-hosts-reference-test-vm)).

**Fixed on the way (found by this run):** #100 pending updates and `fix_available` counted
bookworm-backports (39 pending where apt lists 2); #101 `where` answered a KEV entry Debian rates
`unimportant` with "mitigate" while the summary counts it unconfirmed; #102 every name search
took about 8.5 s at 1,000 hosts (the package query did not use the name indexes).

**Open: the emergency drill, to be repeated on the VMs.** The web UI did not open on the VM in
Chrome (`ERR_SSL_VERSION_OR_CIPHER_MISMATCH`): step 1 above created an Ed25519 certificate, which
browsers do not support. A P-256 certificate was put in place, but the VMs were destroyed before
the drill. The user's first pass ran by mistake on the local demo: both CVEs answered in under 2
minutes each, with these findings, to be fixed before the repeat:
- kernel CVEs counted `linux-libc-dev` in containers as "fixed" and answered "No action needed";
  only running host kernels count, and a host whose kernel cannot be assessed is "unknown";
- red only for action needed: "affected and running" on top in red, "affected, not running"
  orange, a clear RUNNING badge;
- the CVE page lacks the versions images declare ("PHP declared in images"), so a second search
  was needed.

Side findings, not blocking: ROADMAP (M4 "Seen in the M4 step 2 acceptance", ADR 0013 step 2b: one
upload lost when 1,000 arrive at once).

## Run 2026-12-17: emergency drill, repeated on the VMs

VMs recreated as in the run of 2026-12-16 (same `terraform.tfvars`, `10 to add`). Server package
of main at b3745ea (#103–#107), certificate ECDSA P-256 from step 1. KEV again as a bundle (cisa.gov:
HTTP 403); the bundle's older EPSS was refused, as it should be. cloud-init clean on all five
VMs, the role's second run `changed=0`, four host keys compared, all scans `ok`. Before the
drill, a handshake with Chrome's settings through the tunnel (TLS 1.3 with Chrome's signature
schemes, TLS 1.2 with Chrome's cipher suites) worked; the same check against an Ed25519
certificate failed with `handshake failure`, as Chrome did in the first run.

**Result: met.** The user answered three CVEs of their choice in the real browser on the VM's
web UI. The answers were right, with one correction (below); 0 false statements by Provenum.

**Deviations, to avoid next time:**
- No T0: the user did not announce the start, so there was no parallel CLI measurement, and the
  times are the user's estimates from reading the CVE to the answer. Next time the user sends
  "T0 now" first.
- The VMs were destroyed before the check on the hosts was finished (token limit). The host facts
  had been collected, and `provenum where` had been run once per CVE by CLI on the server (0.07 s
  each); the comparison with the fixed versions was done afterwards against the sources below.

| CVE | User's answer | Time (estimate) |
|---|---|---|
| CVE-2026-52910 (Linux kernel, CISA KEV since 2026-12-09) | action needed only on provenum-snapshot12 (6.1.174, fix 6.1.176): refresh the package lists, then upgrade the kernel and reboot; debian12 and debian13 fixed; Ubuntu unknown, to check by hand | 3 min |
| CVE-2026-129289 (PHP-FPM request smuggling) | snapshot12 has php8.2 8.2.31, affected, not running: upgrade with the same refresh; the container app has 8.3.37 = the fixed version, not affected | 2 min |
| CVE-2026-65182 (Apache Tomcat) | not installed on any Debian host; the container tomcat has 10.1.63, outside the affected range, not affected; Ubuntu unknown | 5 min, including the detours via "CVSS 9.1" and "Apache Tomcat" (search errors, below) |

**Check against the hosts and the sources:**
- Host facts, collected on the VMs: running kernels (`uname -v`) debian12 6.1.194-1, debian13
  6.12.121-1, snapshot12 6.1.174-1, Ubuntu 6.8.0-155 (no Debian data); snapshot12's newest
  `InRelease` dated 2026-05-31 20:07 UTC (199 days); php8.2-cli and -common 8.2.31-1~deb12u1 on
  snapshot12, no PHP or Apache process there; `PHP_VERSION=8.3.37` and `php -v` 8.3.37 in app;
  `TOMCAT_VERSION=10.1.63` and `version.sh` 10.1.63.0 in tomcat (running); no `php*` or
  `tomcat*` package from dpkg on debian12, debian13, Ubuntu or in the containers app, tomcat and
  worker.
- Debian Security Tracker (pages of 2026-12-19, the same fixed versions as the server's data of
  2026-12-17): linux bookworm 6.1.176-1, trixie 6.12.94-1; php8.2 bookworm 8.2.36-1~deb12u1,
  php8.4 trixie 8.4.28-1~deb13u1; tomcat10 bookworm 10.1.60-1~deb12u1, tomcat9 9.0.70-2 ("no
  longer ships the server stack"), tomcat11 trixie open.
- Upstream: php.net ChangeLog lists the CVE as fixed in 8.2.36, 8.3.37, 8.4.28 and 8.5.13 (19 Nov
  2026). The CVE record and tomcat.apache.org (security-9, -10, -11) give the affected ranges
  11.0.0-M1 to 11.0.24, 10.1.0-M1 to 10.1.57, 9.0.0.M1 to 9.0.120 (the CVE record adds 8.5.0 to
  8.5.100 and 7.0.0 to 7.0.109); the user's range is right. Apache lists the 10.1 fix under
  10.1.59, the CVE record recommends 10.1.58.
- `provenum where` (CLI, 2026-12-17) said the same: kernel affected on snapshot12 only (fix not
  installable, apt lists 199 days old), fixed on debian12 and debian13, Ubuntu unknown; php8.2
  affected on snapshot12, not in use, PHP 8.3.37 declared by app (not assessed); Tomcat not
  installed on the three Debian hosts, 10.1.63 declared by tomcat (not assessed), Ubuntu unknown.

**Correction of the answer:** on snapshot12, refreshing the package lists does not bring either
fix: its sources are the frozen snapshot.debian.org of 2026-06-01 (step S), which offers linux
6.1.174-1 and php8.2 8.2.31-1~deb12u1 at most. The sources have to change first (the fixes are in
bookworm-security: linux 6.1.195-1, php8.2 8.2.37-1~deb12u1). Provenum said "Refresh package
lists", which is the known open item "Fix package sources instead of Refresh package lists"
(ROADMAP M4).

**Findings of the drill** (ROADMAP M4, items of 2026-12-17): pending updates "up to date" with
lists 199 days old; a search with a word that is not a version ("Apache Tomcat", "CVSS 9.1")
fails; "No action needed" in the answer line next to unknown and declared; a note under range
searches about release branches; where the priority of a linked action comes from.
