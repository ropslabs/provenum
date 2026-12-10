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
  actions: { open: number; p0: number; p1: number; p2: number; p3: number; hosts: number };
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
  watchlist: { lines: number; advisories: number; hosts: number; kev: number };
  unconfirmed: { findings: number; hosts: number; kev: number; causes: CauseInfo[] };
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
  title: string;
  priority: number; // 0 (P0, most urgent) to 3
  reasons: string[];
  impact?: string[];
  closes?: number;
  advisories?: number;
  in_use: number;
  hosts: string[];
  status: string;
  opened_at: string;
  updated_at: string;
}
