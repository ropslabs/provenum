// Types of the API responses the UI reads (internal/server/api). Strings
// such as reasons, causes and states are shown as the server sends them:
// the UI has no fixed Debian cases (ADR 0012).

export interface User {
  id: string;
  name: string;
  admin: boolean;
}

export interface WhoAmI {
  user?: User;
  scopes: string[];
  session?: { id: string; created_at: string; expires_at: string };
}

export interface CauseInfo {
  cause: string;
  findings: number;
  hosts: number;
}

export interface FeedFreshness {
  name: string;
  title: string;
  state: string; // ok, stale, no data
  last_success?: string;
  last_error?: string;
}

export interface Summary {
  generated_at: string;
  overview_at?: string;
  sentence: string;
  hosts: number;
  // Alerts: actions with priority P0 or P1 (ADR 0015), and the container
  // alerts (counted in open, p0 and p1); the rest is routine.
  alerts: { open: number; p0: number; p1: number; containers: number; hosts: number };
  // Running containers with findings in CISA KEV (P0) or on the watchlist
  // (P1), until the image actions of ROADMAP M3b. Not actions.
  container_alerts: ContainerAlert[];
  // The operator's watchlist: entries, and those with findings no action fixes.
  watched: { entries: number; without_action: number };
  routine: RoutineSummary;
  // Counts per source package: level 0 names no single CVE (ADR 0014).
  kev_without_fix: {
    advisories: number;
    hosts: number;
    ransomware?: number;
    packages: { package: string; advisories: number; ransomware?: number; hosts: string[]; why: string[] }[];
  };
  not_installable: { findings: number; hosts: number; causes: CauseInfo[] };
  coverage_gaps: { host: string; gaps: string[] }[];
  os_support_ending: { os: string; ends: string; hosts: string[]; reason: string }[];
  security_support_ended: PackageSupport[];
  security_support_ending: PackageSupport[];
  feeds: FeedFreshness[] | null;
  unconfirmed: { findings: number; hosts: number; kev: number; causes: CauseInfo[] };
}

// Routine updates at level 0: "3 hosts have pending updates → apt upgrade".
export interface RoutineSummary {
  line: string;
  hosts: number;
  packages: number;
  after: number; // of hosts, those that then need a restart or reboot
  restart: number;
  reboot: number;
  sources: { cause: string; hosts: number }[]; // what keeps updates back
  unknown: number; // hosts whose pending updates are unknown
}

// One host's routine updates (level 1).
export interface RoutineHost {
  host: string;
  line: string; // "web-03 · 41 packages pending · then restart nginx.service"
  packages: number;
  unknown?: string;
  incomplete?: string;
  first?: string[]; // what to do before apt upgrade: "refresh package lists"
  sources?: string[];
  restart?: string[];
  restart_unknown?: string;
  reboot?: string;
}

export interface PackageSupport {
  ecosystem: string;
  source: string;
  ends?: string;
  hosts: string[];
  advisories: number;
  kev?: number;
}

export interface Action {
  id: string;
  kind: string;
  variant?: string;
  title: string; // what and where: "Upgrade openssl · 3 hosts"
  source?: string; // package-upgrade: the source package
  effect?: string; // what it achieves: "closes 3 CVEs, 1 known exploited"
  priority: number; // 0 (P0, most urgent) to 3
  reasons: string[];
  impact?: string[];
  not_closed?: string[]; // what it leaves open, per cause: "10 CVEs: no fix in Debian yet"
  closes?: number;
  advisories?: number;
  in_use: number;
  hosts: string[];
  status: string;
  opened_at: string;
  updated_at: string;
}

// One host an action concerns (level 2).
export interface ActionTarget {
  host: string;
  host_id: string;
  container?: string; // image actions: the container's name

  archived?: boolean;
  priority: number;
  detail?: string[];
  packages?: { name: string; arch: string; from: string; to: string }[];
  use?: string; // yes, privileged, unknown, no
  used_by?: string[];
  privileged?: string[];
  use_unknown?: string[];
}

export interface ActionDetail extends Action {
  targets: ActionTarget[];
}

export interface HostKeyInfo {
  type: string;
  fingerprint: string;
  key: string;
}

export interface HostInfo {
  name: string;
  address?: string;
  port?: number;
  user?: string;
  mode?: string;
  // confirmed, pending_host_key, host_key_mismatch or none (an upload host).
  key_status?: string;
  host_key?: HostKeyInfo;
  offered_keys?: HostKeyInfo[];
  // Why the last key scan failed (the host was not reachable, say).
  key_error?: string;
  labels?: string[];
  last_scan?: { status: string; trigger?: string; finished_at?: string; error?: string };
  asset?: {
    hostname?: string;
    arch?: string;
    os?: string;
    os_id?: string;
    os_version_id?: string;
    kernel_running?: string;
    kernel_newest?: string;
    running_is_newest?: boolean;
    reboot_required?: boolean;
    collector_version?: string;
    last_seen?: string;
    stale?: boolean;
  };
  coverage_summary?: { ok: number; failed: number; stale: number; other: number; clock_skew_seconds?: number };
  coverage?: { collector: string; status: string; error?: string; last_run: string; last_success?: string; failures?: number }[];
  // A note leaves the host's state as it is (e.g. kernel CVEs without data
  // for the running variant, none of which would be an alert).
  gaps?: { short: string; detail: string; note?: boolean }[];
  security_support?: { source: string; status: string; ends?: string; last_version?: string; details?: string }[];
  // The Assets view (absent until the host was matched).
  support?: OSSupport;
  livepatches?: string[]; // enabled live patches: coverage not checked, a reboot is still needed
  updates?: {
    packages: number;
    unknown?: string;
    incomplete?: string;
    lists_outdated?: string;
    restart?: string[];
    restart_unknown?: string;
    reboot?: boolean;
    phased?: number; // phased updates (Ubuntu), counted in packages: apt upgrade may hold them back
  };
  counts?: { containers: number; running: number; services: number; processes?: string[] };
  actions?: { alerts: number; planned: number; top: number };
  archived_at?: string;
}

// A host's routine updates at level 2 (GET /api/v1/hosts/{name}/updates).
export interface UpdateList {
  updates: {
    name: string;
    arch: string;
    installed: string;
    candidate: string;
    source: string;
    advisories?: string[];
    kev?: number;
    used_by?: string[];
    reboot?: boolean;
    phased?: number; // Phased-Update-Percentage of the candidate: apt upgrade may hold it back
  }[];
  unknown?: string;
  incomplete?: string;
  lists_outdated?: string; // "apt lists 199 days old": none pending is unknown, some: more may be
  restart_unknown?: string;
  restart?: string[];
  reboot?: boolean;
  security: number;
  security_unknown?: string;
}

export interface WorkloadInfo {
  kind: "unit" | "container";
  name: string;
  id?: string;
  state: string;
  sub_state?: string;
  unit_type?: string;
  package?: string;
  runtime?: string;
  image?: string;
  image_id?: string;
  compose_project?: string;
  compose_service?: string;
  os?: string;
  inventory_status?: string;
  inventory_error?: string;
}

export interface PackageInfo {
  name: string;
  arch: string;
  version: string;
  source_name: string;
  source_version: string;
  status: string;
  origin?: string;
  origin_basis?: string;
  origin_kind?: "other" | "backports";
}

export interface FeedInfo {
  name: string;
  title: string;
  url: string;
  attribution: string;
  state: string; // ok, stale, no data
  syncing?: boolean;
  note?: string;
  last_success?: string;
  last_error?: string;
}

export interface Feeds {
  offline: boolean;
  feeds: FeedInfo[];
}

// One entry of the operator's watchlist and where its open findings stand
// (ADR 0015).
export interface WatchEntry {
  id: number;
  kind: "cve" | "package" | "binary" | "image"; // package: a source package
  value: string;
  label: string; // "CVE-2024-4577", "package openssl", "binary package libssl3"
  also?: string; // what else it matches: "also libssl3t64 (renamed for 64-bit time_t)"
  added_by: string;
  added_at: string;
  status: string; // "1 advisory open on 4 hosts: action on 3, fix not installable on 1"
  computed: boolean;
  without_action: boolean;
  hosts: number;
  action: number;
  no_fix: number;
  not_installable: number;
  unconfirmed: number;
  // Running containers of active hosts with open findings, by where they
  // stand; stopped ones make no alert.
  containers: number;
  container_fixed: number; // fixed in the distribution: pull or rebuild the image
  container_no_fix: number;
  container_unconfirmed: number;
  containers_stopped: number;
  // An image entry: its running containers, and those not assessed.
  image_containers: number;
  image_not_assessed: number;
  not_assessed_why: string[];
  advisories: number;
  kev: number;
  sources: string[];
  // Only in the answer to adding an entry.
  resolved_from?: string; // the binary package asked for ("libssl3")
  note?: string; // "libssl3 → watching source openssl"
}

export interface Watchlist {
  entries: WatchEntry[];
  unmatched_hosts: number;
  unmatched_containers: number;
}

// GET /api/v1/where (ADR 0015, section 2).
export interface WhereMatch {
  host: string;
  distribution?: string; // a package match: its host's or container's distribution (Debian, Ubuntu)
  container?: string;
  image?: string;
  what: "package" | "image" | "unit" | "process" | "declared"; // declared: a version the container's image declares
  name: string;
  version?: string;
  source?: string;
  packages?: { name: string; version: string; origin?: string; origin_basis?: string; origin_kind?: "other" | "backports" }[];
  compare?: "<" | "=" | ">";
  in_range?: boolean; // for a version range; absent when the match has no comparable version
  basis?: string; // where a declared version comes from
  in_use: "yes" | "no" | "unknown";
  used_by?: string[];
  use_note?: string;
  fix?: string;
  state?: string; // for a CVE: "affected, fix installable", "fixed", …
  detail?: string;
  mitigate?: boolean; // no fix yet, but in CISA KEV or watched
  actions?: WhereActionLink[]; // open actions for a phrase of fix or state
}

export interface WhereActionLink {
  for: string; // "fix installable for 2", "affected, fix installable"
  id: string;
  title: string;
  priority: number;
}

export interface WhereResult {
  query: string;
  kind: "cve" | "name" | "image";
  version?: string;
  cve?: {
    id: string;
    kev?: { date_added: string; ransomware: boolean; name?: string };
    epss?: { score: number; percentile: number };
    debian: { release: string; source: string; status: string; fixed_version?: string; urgency?: string }[];
    // Canonical's rows (standard archive and Ubuntu Pro); ubuntu_kernel:
    // releases whose kernel Canonical lists for it.
    ubuntu: { release: string; source: string; pro?: boolean; fixed_version?: string; priority?: string }[];
    ubuntu_kernel?: string[];
    // Per distribution of the fleet whose data does not list it: "Debian's tracker does not list it".
    not_listed?: string[];
  };
  // For a CVE: is action needed? Unknown never counts as no action needed.
  answer?: { level: "action" | "no_fix" | "open" | "none"; text: string };
  range?: { level: "in" | "open" | "none"; text: string; in: number; outside: number; no_version: number };
  matches: WhereMatch[];
  hosts: number;
  not_installed: number;
  unknown: { reason: string; where: string[] }[];
  // For a CVE: the versions containers' images declare for its software,
  // per product; not assessed, so never "no action needed".
  // from: the distributions whose data names the sources (Debian, Ubuntu).
  declared?: { product: string; name: string; sources: string[]; from?: string[]; matches: WhereMatch[] }[];
  limits: string[];
}

// A container alert (level 1): what to do and where, why, and what the
// search shows its evidence for (GET /api/v1/summary).
export interface ContainerAlert {
  priority: number;
  title: string;
  host: string;
  container: string;
  image: string;
  why: string[];
  advisories: number;
  kev: number;
  sources: string[];
  search: string;
}

// The support of an OS release (a host's, or a container's base OS).
export interface OSSupport {
  status: string; // supported, ending, ended, extended, unknown
  product?: string;
  cycle?: string;
  ends?: string;
  reason?: string;
}

// GET /api/v1/containers: the containers of the active hosts (Assets).
export interface ContainerItem {
  host: string;
  name: string;
  id: string; // short container ID
  runtime: string;
  state: string;
  running: boolean;
  image: string;
  image_id: string;
  repo_digests: string[];
  compose_project?: string;
  compose_service?: string;
  os: string; // "debian 12 (bookworm)"; "" when not collected
  support?: OSSupport;
  collected: boolean; // its packages were collected
  packages: number;
  declared: { product: string; version: string; source: string }[]; // versions the image declares
  distribution?: string; // whose data matches its packages (Debian, Ubuntu); absent when none does
  not_assessed?: string; // why its packages are not matched
  origins: { origin: string; packages: number }[]; // not from the distribution
  advisories: number; // open
  fixed: number; // of them fixed in the distribution: pull or rebuild the image
  unconfirmed: number;
  // The open image actions whose targets include the container, most urgent
  // first: image-refresh or image-rebuild, and image-rebuild of variant
  // ubuntu-pro for fixes only Ubuntu Pro has.
  actions?: { id: string; kind: string; variant?: string; title: string; effect?: string; priority: number }[];
  // What no image action fixes: no fix in the distribution.
  alert?: { priority: number; title: string; why: string[] };
}

// GET /api/v1/hosts/{name}/containers/{container}
export interface ContainerDetail extends ContainerItem {
  sources: { source: string; ecosystem: string; advisories: number; fixed: number; unconfirmed: number }[];
}

// GET /api/v1/host-setup (ADR 0019): the commands are shown as the server
// sends them.
export interface HostSetup {
  user: string;
  home: string;
  authorized_keys_line: string;
  command: string;
  removal_command: string;
  // How the CLI is started where the server runs (cli_command), e.g.
  // "docker compose exec provenum provenum".
  cli_command: string;
}

// One scan, as POST /api/v1/scans and GET /api/v1/scans/{id} answer.
export interface ScanJob {
  id: string;
  done: boolean;
  hosts: { name: string; status: string; error?: string; duration_ms?: number; warnings?: string[] }[];
}
