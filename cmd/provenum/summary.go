package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/api"
)

// Lines the summary shows before it counts the rest.
const (
	summaryGapHosts   = 10
	summaryGapsByHost = 3
	watchAdvisories   = 5
)

func printSummary(out io.Writer, s api.SummaryResponse) error {
	fmt.Fprintf(out, "%s\n\n", printable(s.Sentence))

	if s.Alerts.Open > 0 {
		var ps []string
		for i, n := range []int{s.Alerts.P0, s.Alerts.P1} {
			if n > 0 {
				ps = append(ps, fmt.Sprintf("%d %s", n, priority(i)))
			}
		}
		fmt.Fprintf(out, "Alerts: %s on %d %s. Queue: provenum actions\n", strings.Join(ps, ", "), s.Alerts.Hosts,
			plural(s.Alerts.Hosts, "host", "hosts"))
		printContainerAlerts(out, s.ContainerAlerts, "  ")
	} else {
		fmt.Fprintln(out, "Alerts: none open.")
	}
	if w := s.Watched; w.WithoutAction > 0 {
		fmt.Fprintf(out, "Watched: %d of %d %s with findings no action fixes (no fix yet, not installable or unconfirmed). Where: provenum watchlist list\n",
			w.WithoutAction, w.Entries, plural(w.Entries, "entry", "entries"))
	}
	printRoutineSummary(out, s.Routine)

	if k := s.KEV; k.Advisories > 0 {
		fmt.Fprintf(out, "\nKnown exploited (CISA KEV), no fix to install: %d %s on %d %s\n", k.Advisories,
			plural(k.Advisories, "vulnerability", "vulnerabilities"), k.Hosts, plural(k.Hosts, "host", "hosts"))
		for _, p := range k.Packages {
			line := fmt.Sprintf("  %d in %s on %s · %s", p.Advisories, printable(p.Package), hostList(p.Hosts), printable(strings.Join(p.Why, "; ")))
			if p.Ransomware > 0 {
				line += fmt.Sprintf(" · %d with known ransomware use", p.Ransomware)
			}
			fmt.Fprintln(out, line)
		}
		fmt.Fprintln(out, "  What CISA says to do: provenum actions --no-fix --raw")
	}

	if ni := s.NotInstallable; ni.Findings > 0 {
		var cs []string
		for _, c := range ni.Causes {
			cs = append(cs, fmt.Sprintf("%s (%d)", c.Cause, c.Findings))
		}
		fmt.Fprintf(out, "\nNot installable: %d published %s on %d %s: %s\n", ni.Findings, plural(ni.Findings, "fix", "fixes"),
			ni.Hosts, plural(ni.Hosts, "host", "hosts"), printable(strings.Join(cs, ", ")))
	}

	if u := s.Unconfirmed; u.Findings > 0 {
		var cs []string
		for _, c := range u.Causes {
			cs = append(cs, fmt.Sprintf("%s (%d)", c.Cause, c.Findings))
		}
		kev := ""
		if u.KEV > 0 {
			kev = fmt.Sprintf(", %d in CISA KEV", u.KEV)
		}
		fmt.Fprintf(out, "\nUnconfirmed: %d %s on %d %s%s, no actions: %s. Review: provenum actions --unconfirmed\n",
			u.Findings, plural(u.Findings, "finding", "findings"), u.Hosts, plural(u.Hosts, "host", "hosts"), kev, printable(strings.Join(cs, ", ")))
	}

	if len(s.Gaps) > 0 {
		fmt.Fprintf(out, "\nCoverage gaps on %d %s:\n", len(s.Gaps), plural(len(s.Gaps), "host", "hosts"))
		for i, h := range s.Gaps {
			if i == summaryGapHosts {
				fmt.Fprintf(out, "  (%d more hosts: provenum hosts list)\n", len(s.Gaps)-i)
				break
			}
			gaps := h.Gaps
			if len(gaps) > summaryGapsByHost {
				gaps = gaps[:summaryGapsByHost]
			}
			for j, g := range gaps {
				if j == 0 {
					fmt.Fprintf(out, "  %s: %s\n", printable(h.Host), printable(g))
				} else {
					fmt.Fprintf(out, "      %s\n", printable(g))
				}
			}
			if n := len(h.Gaps) - len(gaps); n > 0 {
				fmt.Fprintf(out, "      (%d more: provenum hosts show %s)\n", n, printable(h.Host))
			}
		}
		fmt.Fprintln(out, "  Details: provenum hosts show HOST")
	}

	if len(s.SecuritySupportEnded) > 0 {
		fmt.Fprintf(out, "\nDebian security support ended, no further fixes (debian-security-support):\n")
		for _, e := range s.SecuritySupportEnded {
			advs := "no open advisories"
			if n := e.Advisories; n > 0 {
				advs = fmt.Sprintf("%d open %s", n, plural(n, "advisory", "advisories"))
				if e.KEV > 0 {
					advs += fmt.Sprintf(", %d in CISA KEV", e.KEV)
				}
			}
			fmt.Fprintf(out, "  %s (%s) on %s · %s\n", printable(e.Source), printable(strings.ReplaceAll(e.Ecosystem, ":", " ")),
				hostList(e.Hosts), advs)
			ended := "ended " + e.Ends
			if e.Ends == "" {
				ended = "date not stated"
			}
			if e.Details != "" {
				ended += " · " + e.Details
			}
			fmt.Fprintf(out, "      %s\n", printable(ended))
		}
	}

	if len(s.SupportEnding) > 0 || len(s.SecuritySupportEnding) > 0 {
		fmt.Fprintln(out)
		for _, e := range s.SupportEnding {
			fmt.Fprintf(out, "Support ending: %s on %s, ends %s\n", printable(e.OS), hostList(e.Hosts), printable(e.Ends))
		}
		for _, e := range s.SecuritySupportEnding {
			line := fmt.Sprintf("Security support ending: %s (%s) on %s, ends %s", e.Source, strings.ReplaceAll(e.Ecosystem, ":", " "),
				hostList(e.Hosts), e.Ends)
			if e.Details != "" {
				line += " (" + e.Details + ")"
			}
			fmt.Fprintln(out, printable(line))
		}
	}

	if s.Feeds != nil {
		var bad []string
		for _, f := range s.Feeds {
			if f.State == "ok" && f.LastError == "" {
				continue
			}
			line := f.Title + ": " + f.State
			if f.LastSuccess != nil {
				line += ", last success " + f.LastSuccess.UTC().Format("2006-01-02 15:04") + " UTC"
			}
			if f.LastError != "" {
				line += ", last attempt failed: " + f.LastError
			}
			bad = append(bad, line)
		}
		fmt.Fprintln(out)
		if len(bad) == 0 {
			fmt.Fprintln(out, "Feeds: all current.")
		} else {
			fmt.Fprintln(out, "Feeds:")
			for _, b := range bad {
				fmt.Fprintf(out, "  %s\n", printable(b))
			}
			fmt.Fprintln(out, "  Details: provenum feeds")
		}
	}

	return nil
}

// printRoutineSummary prints the routine updates in one line, with what
// follows them and what keeps them back (ADR 0015, level 0).
func printRoutineSummary(out io.Writer, r api.RoutineSummary) {
	if r.Line == "" {
		return // a server before ADR 0015
	}
	line := "Routine: " + r.Line
	if r.Hosts > 0 {
		line += ". Per host: provenum actions"
	}
	fmt.Fprintln(out, printable(line))
	if r.After > 0 {
		fmt.Fprintf(out, "  %d of them then %s a restart or reboot\n", r.After, plural(r.After, "needs", "need"))
	}
	for _, s := range r.Sources {
		fmt.Fprintf(out, "  %d of them: %s\n", s.Hosts, printable(s.Cause))
	}
}

// printNoFix prints "No fix yet": counts per package, and with raw the
// advisory IDs and the known exploited vulnerabilities no action fixes
// with CISA's texts (level 3, ADR 0014).
func printNoFix(out io.Writer, w api.NoFixResponse, raw bool) error {
	if raw && len(w.KEV) > 0 {
		fmt.Fprintf(out, "Known exploited (CISA KEV), no fix to install:\n")
		for _, k := range w.KEV {
			fmt.Fprintf(out, "  %s  %s\n", printable(k.CVE), printable(k.KEV.Name))
			fmt.Fprintf(out, "      on %s · %s · %s\n", hostList(k.Hosts), printable(strings.Join(k.Sources, ", ")),
				printable(strings.Join(k.Why, "; ")))
			kev := "in CISA KEV since " + k.KEV.DateAdded
			if k.KEV.Ransomware {
				kev += ", known ransomware use"
			}
			if k.KEV.DueDate != "" {
				kev += ", due " + k.KEV.DueDate
			}
			fmt.Fprintf(out, "      %s\n", printable(kev))
			if k.KEV.RequiredAction != "" {
				fmt.Fprintf(out, "      CISA: %s\n", printable(k.KEV.RequiredAction))
			}
			if k.KEV.Notes != "" {
				fmt.Fprintf(out, "      notes: %s\n", printable(k.KEV.Notes))
			}
		}
		fmt.Fprintln(out)
	}
	if len(w.Items) == 0 {
		fmt.Fprintln(out, "No advisories without a fix.")
		return nil
	}
	for _, it := range w.Items {
		eco := strings.ReplaceAll(it.Ecosystem, ":", " ")
		var head string
		if it.Kernel {
			head = fmt.Sprintf("%s on %s (running kernel, source version %s, %s)", it.Source, it.Host, it.Installed, eco)
		} else {
			head = fmt.Sprintf("%s (%s) on %s", it.Source, eco, hostList(it.Hosts))
		}
		counts := []string{fmt.Sprintf("%d %s without a fix", it.Advisories, plural(it.Advisories, "advisory", "advisories"))}
		if it.KEV > 0 {
			counts = append(counts, fmt.Sprintf("%d in CISA KEV", it.KEV))
		}
		if it.Unimportant > 0 {
			counts = append(counts, fmt.Sprintf("%d unimportant", it.Unimportant))
		}
		fmt.Fprintf(out, "%s: %s\n", printable(head), strings.Join(counts, ", "))
		if !raw || it.Kernel {
			continue // counts only (ADR 0014); a kernel has hundreds: --raw --json lists them (ADR 0010)
		}
		advs := it.AdvisoryIDs
		more := ""
		if len(advs) > watchAdvisories {
			more = fmt.Sprintf(" and %d more (--json lists them)", len(advs)-watchAdvisories)
			advs = advs[:watchAdvisories]
		}
		fmt.Fprintf(out, "    %s%s\n", printable(strings.Join(advs, ", ")), more)
	}
	fmt.Fprintln(out, "\nNo fix in the distribution yet: no action until there is one. KEV entries among them are counted on the summary.")
	if !raw {
		fmt.Fprintln(out, "Advisory IDs, and what CISA says about known exploited ones: provenum actions --no-fix --raw")
	}
	fmt.Fprintln(out, "Unimportant: Debian rates the issue as minor or not reachable in the package (never an action without a fix).")
	return nil
}

func printUnconfirmed(out io.Writer, u api.UnconfirmedResponse) error {
	if len(u.Items) == 0 {
		fmt.Fprintln(out, "No unconfirmed findings.")
		return nil
	}
	for _, it := range u.Items {
		eco := strings.ReplaceAll(it.Ecosystem, ":", " ")
		where := fmt.Sprintf("%s (%s) on %s", it.Source, eco, hostList(it.Hosts))
		if it.Kernel {
			where = fmt.Sprintf("%s on %s (running kernel, %s)", it.Source, it.Host, eco)
		}
		counts := fmt.Sprintf("%d %s", len(it.Advisories), plural(len(it.Advisories), "advisory", "advisories"))
		if it.KEV > 0 {
			counts += fmt.Sprintf(", %d in CISA KEV", it.KEV)
		}
		fmt.Fprintf(out, "%s: %s, %s\n", printable(where), counts, printable(it.Cause))
		var reasons []string // the cause says those equal to it
		for _, r := range it.Reasons {
			if r != it.Cause {
				reasons = append(reasons, r)
			}
		}
		nReasons := len(reasons)
		if len(reasons) > summaryGapsByHost {
			reasons = reasons[:summaryGapsByHost]
		}
		for _, r := range reasons {
			fmt.Fprintf(out, "    %s\n", printable(r))
		}
		if n := nReasons - len(reasons); n > 0 {
			fmt.Fprintf(out, "    (%d more reasons: --json)\n", n)
		}
		links := it.Links
		if len(links) > watchAdvisories {
			links = links[:watchAdvisories]
		}
		for _, l := range links {
			fmt.Fprintf(out, "    tracker: %s\n", printable(l))
		}
		if n := len(it.Links) - len(links); n > 0 {
			fmt.Fprintf(out, "    (%d more tracker links: --json)\n", n)
		}
		if it.Kernel && len(it.Advisories) > watchAdvisories {
			continue // hundreds: counted only; --json lists them
		}
		advs := it.Advisories
		more := ""
		if len(advs) > watchAdvisories {
			more = fmt.Sprintf(" and %d more", len(advs)-watchAdvisories)
			advs = advs[:watchAdvisories]
		}
		fmt.Fprintf(out, "    %s%s\n", printable(strings.Join(advs, ", ")), more)
	}
	fmt.Fprintln(out, "\nUnconfirmed: Provenum cannot decide these reliably, so they create no actions (ADR 0010).")
	fmt.Fprintln(out, "Check them against the distribution's data (Debian Security Tracker, Ubuntu CVE pages); they are decided when the data allows it.")
	if slices.ContainsFunc(u.Items, func(it api.UnconfirmedItemInfo) bool { return it.Cause == actions.KEVUnimportant }) {
		fmt.Fprintln(out, actions.KEVUnimportant+": CISA lists the vulnerability, Debian rates its package")
		fmt.Fprintln(out, "as not the affected configuration; check the tracker's notes. A fix, when there is one, is a P1 upgrade.")
	}
	if slices.ContainsFunc(u.Items, func(it api.UnconfirmedItemInfo) bool { return it.Cause == actions.KEVNegligible }) {
		fmt.Fprintln(out, actions.KEVNegligible+": CISA lists the vulnerability, Ubuntu rates its package")
		fmt.Fprintln(out, "as not the affected configuration; check Ubuntu's CVE page. A fix, when there is one, is a P1 upgrade.")
	}
	return nil
}
