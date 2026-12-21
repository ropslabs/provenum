package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/client"
	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/store"
)

func newActionsCmd() *cobra.Command {
	var asJSON, closed, all, summary, noFix, unconfirmed, raw bool
	var f client.ActionFilter
	cmd := &cobra.Command{
		Use:   "actions",
		Short: "Show what to do: alerts first, then routine updates",
		Long: "Lists the open alerts, most urgent first: what to do, on which hosts, how urgent\n" +
			"(P0 or P1) and why, then the routine updates, one line per host (apt upgrade and\n" +
			"what follows). `provenum actions show ID` shows an action's hosts, and `--raw` the\n" +
			"evidence it is based on. --priority P2,P3 (or all) lists the actions behind the\n" +
			"routine updates.\n\n" +
			"--summary says in one sentence where the fleet stands, and lists what no action\n" +
			"covers: known exploited vulnerabilities without a fix (with what CISA says to do),\n" +
			"published fixes that are not installable, coverage gaps, OS support ending soon and\n" +
			"stale feeds. --no-fix counts the advisories without a fix per package (--raw adds\n" +
			"their IDs and what CISA says about known exploited ones), --unconfirmed lists the\n" +
			"findings Provenum cannot decide reliably (no actions; to review). See docs/actions.md.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if closed && all {
				return fmt.Errorf("--closed and --all: use one")
			}
			if raw && !noFix {
				return fmt.Errorf("--raw goes with --no-fix (for an action: provenum actions show ID --raw)")
			}
			if views := countTrue(summary, noFix, unconfirmed); views > 0 {
				filtered := closed || all || len(f.Priorities) > 0 || len(f.Kinds) > 0 || f.Host != ""
				if views > 1 || filtered {
					return fmt.Errorf("--summary, --no-fix and --unconfirmed: use one, with no other option but --json (and --raw for --no-fix)")
				}
				return showView(cmd, summary, noFix, raw, asJSON)
			}
			switch {
			case closed:
				f.Status = store.ActionClosed
			case all:
				f.Status = "all"
			}
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			resp, err := c.Actions(cmd.Context(), f)
			if err != nil {
				return err
			}
			// The queue (no priority or kind chosen, open actions) ends with
			// the routine updates (ADR 0015).
			q := queue{Actions: resp.Actions, alerts: len(f.Priorities) == 0}
			if q.alerts && len(f.Kinds) == 0 && f.Status == "" {
				r, err := c.Routine(cmd.Context())
				if err != nil {
					return err
				}
				q.Routine = []api.RoutineHostInfo{}
				for _, h := range r.Hosts {
					if f.Host == "" || h.Host == f.Host {
						q.Routine = append(q.Routine, h)
					}
				}
				s, err := c.Summary(cmd.Context())
				if err != nil {
					return err
				}
				for _, a := range s.ContainerAlerts {
					if f.Host == "" || a.Host == f.Host {
						q.Containers = append(q.Containers, a)
					}
				}
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), q)
			}
			return printActions(cmd.OutOrStdout(), q, f.Status)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.Flags().BoolVar(&closed, "closed", false, "list closed actions instead")
	cmd.Flags().BoolVar(&all, "all", false, "list open and closed actions")
	cmd.Flags().BoolVar(&summary, "summary", false, "show the summary: where the fleet stands, and what no action covers")
	cmd.Flags().BoolVar(&noFix, "no-fix", false, "count the advisories without a fix yet per package")
	cmd.Flags().BoolVar(&noFix, "watchlist", false, "old name of --no-fix")
	_ = cmd.Flags().MarkDeprecated("watchlist", "use --no-fix (ADR 0015: the watchlist becomes the list of what you watch)")
	cmd.Flags().BoolVar(&raw, "raw", false, "with --no-fix: add the advisory IDs and the known exploited ones with what CISA says")
	cmd.Flags().BoolVar(&unconfirmed, "unconfirmed", false, "list the findings Provenum cannot decide reliably, for review")
	cmd.Flags().StringSliceVar(&f.Priorities, "priority", nil, "only these priorities, e.g. P2,P3, or all (default: the alerts, P0 and P1)")
	cmd.Flags().StringSliceVar(&f.Kinds, "kind", nil, "only these kinds, e.g. package-upgrade")
	cmd.Flags().StringVar(&f.Host, "host", "", "only actions on this host")
	cmd.AddCommand(newActionsShowCmd())
	return cmd
}

func countTrue(bs ...bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}

// showView prints the summary, "No fix yet" or the unconfirmed findings.
func showView(cmd *cobra.Command, summary, noFix, raw, asJSON bool) error {
	c, err := loadClient(cmd)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	switch {
	case summary:
		s, err := c.Summary(cmd.Context())
		if err != nil {
			return err
		}
		if asJSON {
			return writeJSONTo(out, s)
		}
		return printSummary(out, s)
	case noFix:
		w, err := c.NoFix(cmd.Context(), raw)
		if err != nil {
			return err
		}
		if asJSON {
			return writeJSONTo(out, w)
		}
		return printNoFix(out, w, raw)
	}
	u, err := c.Unconfirmed(cmd.Context())
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSONTo(out, u)
	}
	return printUnconfirmed(out, u)
}

func priority(p int) string { return fmt.Sprintf("P%d", p) }

// queue is what `provenum actions` shows: the actions (by default the
// alerts) and, for the queue, the routine updates per host.
type queue struct {
	Actions []api.ActionInfo `json:"actions"`
	// Containers: the container alerts (until the image actions of
	// ROADMAP M3b), with the alerts.
	Containers []api.ContainerAlertInfo `json:"container_alerts,omitempty"`
	Routine    []api.RoutineHostInfo    `json:"routine,omitempty"`
	alerts     bool                     // no priority chosen: the actions are the alerts
}

func printActions(out io.Writer, q queue, status string) error {
	as := q.Actions
	noun := func(n int) string { return plural(n, "action", "actions") }
	if q.alerts {
		noun = func(n int) string { return plural(n, "alert", "alerts") }
	}
	if len(as) == 0 && len(q.Containers) == 0 {
		switch {
		case status == store.ActionClosed || status == "all":
			fmt.Fprintf(out, "No %s.\n", noun(2))
		case q.alerts && q.Routine != nil:
			fmt.Fprintln(out, "No alerts.")
		default:
			fmt.Fprintf(out, "No open %s. What no action covers (coverage gaps, data freshness): provenum actions --summary\n", noun(2))
		}
	}
	counts := [4]int{}
	for _, a := range as {
		// Level 1: what and where, what it achieves, what it causes; the
		// reasons are level 2 (provenum actions show ID).
		fmt.Fprintf(out, "%s  %s\n", priority(a.Priority), printable(a.Title))
		if a.Effect != "" {
			fmt.Fprintf(out, "    %s\n", printable(a.Effect))
		}
		meta := []string{a.ID, kindLabel(a.Kind, a.Variant), hostList(a.Hosts)}
		if a.Status == store.ActionClosed && a.ClosedAt != nil {
			meta = append(meta, "closed "+a.ClosedAt.UTC().Format("2006-01-02 15:04")+" UTC")
		}
		fmt.Fprintf(out, "    %s\n", strings.Join(meta, " · "))
		printLabelled(out, "    ", "impact", a.Impact)
		fmt.Fprintln(out)
		if a.Status == store.ActionOpen && a.Priority >= 0 && a.Priority < len(counts) {
			counts[a.Priority]++
		}
	}
	var parts []string
	for p, n := range counts {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, priority(p)))
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(out, "%d open %s: %s. Details: provenum actions show ID\n", sum(counts[:]), noun(sum(counts[:])),
			strings.Join(parts, ", "))
	}
	if len(q.Containers) > 0 {
		if len(as) > 0 {
			fmt.Fprintln(out)
		}
		fmt.Fprintf(out, "Containers, %d %s without a fix in a public image:\n", len(q.Containers),
			plural(len(q.Containers), "alert", "alerts"))
		printContainerAlerts(out, q.Containers, "")
	}
	if q.Routine != nil {
		printRoutine(out, q.Routine, len(as)+len(q.Containers) > 0)
	}
	return nil
}

// printContainerAlerts prints the container alerts: what to do and where,
// why, and where the evidence is.
func printContainerAlerts(out io.Writer, cs []api.ContainerAlertInfo, indent string) {
	for _, c := range cs {
		fmt.Fprintf(out, "%s%s  %s\n", indent, priority(c.Priority), printable(c.Title))
		fmt.Fprintf(out, "%s    %s\n", indent, printable(strings.Join(c.Why, " · ")))
		fmt.Fprintf(out, "%s    container %s · evidence: provenum where %s\n", indent, printable(c.Container), printable(c.Search))
	}
}

// printRoutine prints the routine updates, one line per host (ADR 0015).
func printRoutine(out io.Writer, hosts []api.RoutineHostInfo, gap bool) {
	if gap {
		fmt.Fprintln(out)
	}
	if len(hosts) == 0 {
		fmt.Fprintln(out, "Routine updates: none pending.")
		return
	}
	fmt.Fprintf(out, "Routine updates (apt upgrade), %d %s:\n", len(hosts), plural(len(hosts), "host", "hosts"))
	for _, h := range hosts {
		fmt.Fprintf(out, "  %s\n", printable(h.Line))
	}
	fmt.Fprintln(out, "The actions behind them: provenum actions --priority P2,P3")
}

func kindLabel(kind, variant string) string {
	if variant != "" {
		return kind + " (" + variant + ")"
	}
	return kind
}

// hostListLimit is how many hosts a line names before it counts the rest.
const hostListLimit = 5

// hostList names up to hostListLimit hosts and counts the rest.
func hostList(hosts []string) string {
	limit := hostListLimit
	if len(hosts) == 0 {
		return "no hosts"
	}
	if len(hosts) <= limit {
		return printable(strings.Join(hosts, ", "))
	}
	return printable(strings.Join(hosts[:limit], ", ")) + fmt.Sprintf(" and %d more", len(hosts)-limit)
}

// printLabelled prints items under a label.
func printLabelled(out io.Writer, indent, label string, items []string) {
	pad := strings.Repeat(" ", len(label)+2)
	for i, it := range items {
		head := pad
		if i == 0 {
			head = label + ": "
		}
		fmt.Fprintf(out, "%s%s%s\n", indent, head, printable(it))
	}
}

func sum(ns []int) int {
	t := 0
	for _, n := range ns {
		t += n
	}
	return t
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func newActionsShowCmd() *cobra.Command {
	var asJSON, raw bool
	cmd := &cobra.Command{
		Use:   "show ID",
		Short: "Show an action's hosts, and with --raw the evidence",
		Long: "Shows an action with all its reasons and every host it concerns: the priority there,\n" +
			"what it changes and what uses the packages. --raw adds the evidence of every finding:\n" +
			"advisory, exact versions, what the priority is based on, links and history.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			d, err := c.Action(cmd.Context(), args[0], raw)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), d)
			}
			return printAction(cmd.OutOrStdout(), d)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.Flags().BoolVar(&raw, "raw", false, "add the evidence of every finding")
	return cmd
}

func printAction(out io.Writer, d api.ActionDetail) error {
	fmt.Fprintf(out, "%s  %s\n", priority(d.Priority), printable(d.Title))
	if d.Effect != "" {
		fmt.Fprintf(out, "    %s\n", printable(d.Effect))
	}
	state := "open since " + d.OpenedAt.UTC().Format("2006-01-02 15:04") + " UTC"
	if d.Status == store.ActionClosed && d.ClosedAt != nil {
		state = "closed " + d.ClosedAt.UTC().Format("2006-01-02 15:04") + " UTC"
	}
	fmt.Fprintf(out, "    %s · %s · %s\n", d.ID, kindLabel(d.Kind, d.Variant), state)
	printLabelled(out, "    ", "why", d.Reasons)
	printLabelled(out, "    ", "not closed", d.NotClosed)
	printLabelled(out, "    ", "impact", d.Impact)

	noun := plural(len(d.Targets), "host", "hosts")
	if d.Kind == store.ActionImageRefresh || d.Kind == store.ActionImageRebuild {
		noun = plural(len(d.Targets), "container", "containers")
	}
	fmt.Fprintf(out, "\n%d %s:\n", len(d.Targets), noun)
	for _, t := range d.Targets {
		line := fmt.Sprintf("  %s  %s", priority(t.Priority), printable(t.Host))
		if t.Container != "" {
			line += "/" + printable(t.Container)
		}
		if t.Archived {
			line += " (archived)"
		}
		if u := useText(t); u != "" {
			line += "  " + u
		}
		fmt.Fprintln(out, line)
		for _, det := range t.Detail {
			fmt.Fprintf(out, "        %s\n", printable(det))
		}
	}
	if d.Evidence != nil {
		printEvidence(out, d.Evidence, d.Sources)
	} else if len(d.Targets) > 0 && hasFindings(d.Targets) {
		fmt.Fprintf(out, "\nEvidence: provenum actions show %s --raw\n", d.ID)
	}
	return nil
}

func hasFindings(ts []api.ActionTargetInfo) bool {
	for _, t := range ts {
		if len(t.Findings) > 0 {
			return true
		}
	}
	return false
}

// useText says what uses the target's packages.
func useText(t api.ActionTargetInfo) string {
	switch t.Use {
	case store.UsageYes:
		return "used by " + strings.Join(t.UsedBy, ", ")
	case "privileged":
		return "privileged program " + strings.Join(t.Privileged, ", ") + " (not running)"
	case store.UsageUnknown:
		if len(t.UseUnknown) > 0 {
			return strings.Join(t.UseUnknown, "; ")
		}
		return "use unknown"
	case store.UsageNo:
		return "not in use by a running process"
	}
	return ""
}

func printEvidence(out io.Writer, ev []api.FindingEvidence, sources []string) {
	fmt.Fprintf(out, "\nEvidence (%d %s):\n", len(ev), plural(len(ev), "finding", "findings"))
	for _, e := range ev {
		state := e.State
		if e.Unconfirmed != "" {
			state += ", unconfirmed: " + e.Unconfirmed
		}
		where := printable(e.Host)
		if e.Container != "" {
			where += "/" + printable(e.Container) + " (container)"
		}
		fmt.Fprintf(out, "\n  %s  %s · %s on %s · %s\n", priority(e.Priority), printable(e.Advisory), printable(e.Source), where, printable(state))
		fixed := "no fix yet"
		if e.Fixed != "" {
			fixed = "fixed in " + e.Fixed
		}
		fmt.Fprintf(out, "      %s: installed %s, %s\n", printable(e.Ecosystem), printable(e.Installed), printable(fixed))
		for _, b := range e.Binaries {
			cand := "no candidate"
			if b.Candidate != "" {
				cand = "apt candidate " + b.Candidate
			}
			fmt.Fprintf(out, "      %s:%s %s, %s\n", printable(b.Name), printable(b.Arch), printable(b.Version), printable(cand))
		}
		printLabelled(out, "      ", "priority", e.Basis)
		var data []string
		if e.KEV != nil {
			k := "CISA KEV since " + e.KEV.DateAdded
			if e.KEV.Ransomware {
				k += ", known ransomware use"
			}
			if e.KEV.DueDate != "" {
				k += ", due " + e.KEV.DueDate
			}
			data = append(data, k)
			if e.KEV.RequiredAction != "" {
				data = append(data, "CISA: "+e.KEV.RequiredAction)
			}
			if e.KEV.Notes != "" {
				data = append(data, "CISA notes: "+e.KEV.Notes)
			}
		}
		if e.EPSS != nil {
			s := fmt.Sprintf("EPSS %.2f (percentile %.2f", e.EPSS.Score, e.EPSS.Percentile)
			if e.EPSS.Date != "" {
				s += ", " + e.EPSS.Date
			}
			data = append(data, s+")")
		}
		if t := trackerText(e); t != "" {
			data = append(data, t)
		}
		if e.SecuritySupport != "" {
			data = append(data, e.SecuritySupport)
		}
		printLabelled(out, "      ", "data", data)
		printLabelled(out, "      ", "newer releases", e.NewerReleases)
		printLabelled(out, "      ", "state", append(append([]string{}, e.Reasons...), restartText(e)...))
		var history []string
		for _, h := range e.Events {
			from := h.From
			if from == "" {
				from = "opened"
			}
			line := h.At.UTC().Format("2006-01-02 15:04") + " UTC " + from + " → " + h.To
			if len(h.Reasons) > 0 {
				line += ": " + strings.Join(h.Reasons, "; ")
			}
			history = append(history, line)
		}
		printLabelled(out, "      ", "history", history)
		printLabelled(out, "      ", "links", e.Links)
	}
	if len(sources) > 0 {
		fmt.Fprintln(out, "\nData sources:")
		for _, s := range sources {
			fmt.Fprintf(out, "  %s\n", printable(s))
		}
	}
}

func trackerText(e api.FindingEvidence) string {
	var parts []string
	if e.TrackerStatus != "" {
		parts = append(parts, "tracker status "+e.TrackerStatus)
	}
	if e.Urgency != "" {
		parts = append(parts, "urgency "+e.Urgency)
	}
	if e.NoDSA != "" {
		nd := "no DSA: " + e.NoDSA
		if e.NoDSAReason != "" {
			nd += " (" + e.NoDSAReason + ")"
		}
		parts = append(parts, nd)
	}
	return strings.Join(parts, ", ")
}

func restartText(e api.FindingEvidence) []string {
	var out []string
	if len(e.Restart) > 0 {
		out = append(out, "restart needed: "+strings.Join(e.Restart, ", "))
	}
	if e.Reboot {
		out = append(out, "reboot needed")
	}
	return out
}
