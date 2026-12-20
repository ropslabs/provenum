package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/match"
)

func newHostsUpdatesCmd() *cobra.Command {
	var asJSON, security bool
	cmd := &cobra.Command{
		Use:   "updates NAME",
		Short: "List the pending updates of a host: what apt upgrade would install, and what follows",
		Long: "Each package apt upgrade would install on the host, with its installed and candidate\n" +
			"version, whether it brings security fixes (open advisories of its source the upgrade\n" +
			"closes, KEV marked), and what to restart or whether to reboot afterwards. Computed\n" +
			"from the host's latest snapshot; pins are not evaluated.",
		Example: "  provenum hosts updates web-01\n  provenum hosts updates web-01 --security",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			list, err := c.Updates(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if security {
				kept := list.Updates[:0]
				for _, u := range list.Updates {
					if len(u.Advisories) > 0 {
						kept = append(kept, u)
					}
				}
				list.Updates = kept
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), list)
			}
			return printUpdates(cmd.OutOrStdout(), args[0], list, security)
		},
	}
	cmd.Flags().BoolVar(&security, "security", false, "only packages that bring security fixes")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func printUpdates(out io.Writer, host string, l api.UpdatesResponse, security bool) error {
	if l.Unknown != "" {
		fmt.Fprintf(out, "%s: pending updates unknown: %s.\n", printable(host), printable(l.Unknown))
		return nil
	}
	n := len(l.Updates)
	switch {
	case n == 0 && l.ListsOutdated != "":
		// Old lists offer nothing newer: unknown, not up to date.
		fmt.Fprintf(out, "%s: pending updates unknown: %s; refresh package lists, then scan again.\n",
			printable(host), printable(l.ListsOutdated))
		return nil
	case n == 0 && security:
		fmt.Fprintf(out, "%s: no pending update brings a security fix.\n", printable(host))
	case n == 0:
		fmt.Fprintf(out, "%s: up to date (no pending updates).\n", printable(host))
	default:
		head := fmt.Sprintf("%s: %d pending %s", host, n, plural(n, "update", "updates"))
		if p := phasedCount(l.Updates); p > 0 {
			head += fmt.Sprintf(" (%d phased: apt upgrade may hold %s back)", p, plural(p, "it", "them"))
		}
		switch {
		case l.SecurityUnknown != "":
			head += "; security fixes unknown: " + lowerFirstRune(l.SecurityUnknown)
		case !security:
			head += fmt.Sprintf(", %d with security fixes", l.Security)
		}
		fmt.Fprintf(out, "%s\n\n", printable(head))
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "PACKAGE\tINSTALLED\tCANDIDATE\tSECURITY\tRESTART")
		for _, u := range l.Updates {
			sec := "-"
			if l.SecurityUnknown != "" {
				sec = "unknown"
			}
			if k := len(u.Advisories); k > 0 {
				sec = fmt.Sprintf("%d %s", k, plural(k, "advisory", "advisories"))
				if u.KEV > 0 {
					sec += fmt.Sprintf(" (%d KEV)", u.KEV)
				}
			}
			restart := listUpTo(u.UsedBy, 3)
			if u.Reboot {
				restart = "reboot"
			}
			cand := u.Candidate
			if u.Phased != nil {
				cand += fmt.Sprintf(" (phased %d%%)", *u.Phased)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", printable(u.Name), printable(u.Installed), printable(cand), sec, printable(restart))
		}
		if err := tw.Flush(); err != nil {
			return fmt.Errorf("write: %w", err)
		}
	}
	var after []string
	if len(l.Restart) > 0 {
		after = append(after, "restart "+listUpTo(l.Restart, 8))
	}
	if l.Reboot {
		after = append(after, "reboot (a new kernel)")
	}
	if len(after) > 0 {
		fmt.Fprintf(out, "\nAfterwards: %s.\n", printable(strings.Join(after, "; ")))
	}
	outdated := ""
	if l.ListsOutdated != "" {
		outdated = l.ListsOutdated + ": more updates may be pending; refresh package lists, then scan again"
	}
	for _, note := range []string{outdated, l.RestartUnknown, l.Incomplete} {
		if note != "" {
			fmt.Fprintf(out, "Note: %s.\n", printable(note))
		}
	}
	return nil
}

// phasedCount counts the updates whose candidate is a phased update.
func phasedCount(us []match.Update) int {
	n := 0
	for _, u := range us {
		if u.Phased != nil {
			n++
		}
	}
	return n
}

func lowerFirstRune(s string) string {
	if s == "" || len(s) > 1 && s[1] >= 'A' && s[1] <= 'Z' {
		return s // an acronym ("OS", "APT")
	}
	return strings.ToLower(s[:1]) + s[1:]
}
