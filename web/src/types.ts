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
  // Alerts: actions with priority P0 or P1 (ADR 0015); the rest is routine.
  alerts: { open: number; p0: number; p1: number; hosts: number };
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

export interface HostInfo {
  name: string;
  last_scan?: { status: string; finished_at?: string };
  asset?: { os?: string; os_id?: string; os_version_id?: string };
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
}

// GET /api/v1/where (ADR 0015, section 2).
export interface WhereMatch {
  host: string;
  container?: string;
  image?: string;
  what: "package" | "image" | "unit" | "process";
  name: string;
  version?: string;
  source?: string;
  packages?: { name: string; version: string }[];
  compare?: "<" | "=" | ">";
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
  };
  // For a CVE: is action needed? Unknown never counts as no action needed.
  answer?: { level: "action" | "no_fix" | "open" | "none"; text: string };
  matches: WhereMatch[];
  hosts: number;
  not_installed: number;
  unknown: { reason: string; where: string[] }[];
  limits: string[];
}
