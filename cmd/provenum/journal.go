package main

import (
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/client"
)

func newJournalCmd() *cobra.Command {
	var q client.JournalQuery
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "journal",
		Short: "Show what changed on hosts: packages, units, containers, OS and kernel",
		Long: "Lists observed inventory changes, newest first. The first successful scan of a host\n" +
			"records a baseline (for example \"1532 packages\"), not one entry per package.\n" +
			"Data from collectors that failed is kept and never shows up as removed.",
		Example: "  provenum journal --since 24h\n" +
			"  provenum journal --host web-01\n" +
			"  provenum journal --name openssl:amd64 --since 720h",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			entries, err := c.Journal(cmd.Context(), q)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), map[string]any{"entries": entries})
			}
			if len(entries) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No changes recorded.")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "OBSERVED\tHOST\tCHANGE\tSUBJECT\tNAME\tVERSION")
			for _, e := range entries {
				name := e.Name
				if e.Workload != "" {
					name = e.Workload + ": " + name
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.ObservedAt.Local().Format(time.DateTime), e.Host, e.Change,
					e.Subject, name, values(e.Old, e.New))
			}
			if err := tw.Flush(); err != nil {
				return fmt.Errorf("write: %w", err)
			}
			if q.Limit == 0 && len(entries) == 100 {
				fmt.Fprintln(cmd.ErrOrStderr(), "Showing the latest 100 entries; use --limit or --since for more.")
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&q.Host, "host", "", "only this host")
	f.StringVar(&q.Name, "name", "", "only this name, e.g. a package as name:arch")
	f.StringVar(&q.Since, "since", "", "only changes since this RFC 3339 time or duration (e.g. 24h)")
	f.IntVar(&q.Limit, "limit", 0, "at most this many entries (default 100, at most 10000)")
	f.BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func values(old, now string) string {
	switch {
	case old == "":
		return now
	case now == "":
		return old
	default:
		return strings.Join([]string{old, now}, " → ")
	}
}
