package main

import (
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/feeds/bundle"
)

func newFeedsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "feeds",
		Short: "Show how fresh the vulnerability and EOL data is",
		Long: "Lists every feed the server syncs: its state (ok, stale, no data), the date of the\n" +
			"data at the source, when it was last checked, and the records imported. A failed\n" +
			"fetch never replaces the last good data; it is shown with its error. See docs/feeds.md.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			resp, err := c.Feeds(cmd.Context())
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), resp)
			}
			return printFeeds(cmd.OutOrStdout(), resp, time.Now())
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.AddCommand(newFeedsSyncCmd(), newFeedsExportCmd(), newFeedsImportCmd())
	return cmd
}

func printFeeds(out io.Writer, resp api.FeedsResponse, now time.Time) error {
	if resp.Offline {
		fmt.Fprintln(out, "Offline mode (feeds.offline): this server fetches no feeds.")
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FEED\tSTATE\tDATA FROM\tCHECKED\tRECORDS")
	for _, f := range resp.Feeds {
		state := f.State
		if f.Syncing {
			state += " (syncing)"
		}
		from, checked, records := "-", "never", "-"
		if f.SourceModified != nil {
			from = f.SourceModified.UTC().Format("2006-01-02 15:04") + " UTC"
		}
		if f.LastSuccess != nil {
			checked = ago(now.Sub(*f.LastSuccess))
		}
		if f.Records > 0 {
			records = fmt.Sprint(f.Records)
			if f.Dropped > 0 {
				records += fmt.Sprintf(" (%d invalid skipped)", f.Dropped)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.Name, state, from, checked, records)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	for _, f := range resp.Feeds {
		if f.LastError == "" {
			continue
		}
		when := ""
		if f.LastErrorAt != nil {
			when = " " + ago(now.Sub(*f.LastErrorAt))
		}
		keep := "the last good data stays"
		if f.State == "no data" {
			keep = "no data yet"
		}
		fmt.Fprintf(out, "%s: last attempt failed%s (%s): %s\n", f.Name, when, keep, printable(f.LastError))
	}
	for _, f := range resp.Feeds {
		for _, r := range slices.Sorted(maps.Keys(f.FrozenReleases)) {
			fmt.Fprintf(out, "%s: release %s missing from the source since %s UTC (%s); its last good data is kept, out of date\n",
				f.Name, printable(r), f.FrozenReleases[r].UTC().Format("2006-01-02 15:04"), ago(now.Sub(f.FrozenReleases[r])))
		}
	}
	for _, f := range resp.Feeds {
		if f.Note != "" {
			fmt.Fprintf(out, "%s: %s\n", f.Name, printable(f.Note))
		}
	}
	return printAttribution(out, resp.Feeds)
}

// printAttribution names where each feed's data comes from. Provenum credits
// its sources wherever it shows their data (docs/feeds.md).
func printAttribution(out io.Writer, fs []api.FeedInfo) error {
	if len(fs) == 0 {
		return nil
	}
	fmt.Fprintln(out, "\nData sources:")
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, f := range fs {
		fmt.Fprintf(tw, "  %s\t%s\n", f.Name, printable(f.Attribution))
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

func newFeedsSyncCmd() *cobra.Command {
	var noWait, force bool
	poll := time.Second
	cmd := &cobra.Command{
		Use:   "sync [FEED…]",
		Short: "Fetch feeds now (all if none are named)",
		Long: "Asks the server to fetch and import the feeds now, also if they are not due, and\n" +
			"waits for the result. An unchanged feed is not imported again. An import that is\n" +
			"malformed, too large, or fails a plausibility rule is rejected and the last good\n" +
			"data stays.\n\n" +
			"--force accepts an import that fails only a plausibility rule (far fewer records\n" +
			"than before, or a release missing), for example after a distribution release was\n" +
			"retired at the source. It needs the feeds named and is recorded in the audit log.\n" +
			"Malformed data and exceeded size limits are never accepted.",
		Example: "  provenum feeds sync\n  provenum feeds sync --force kev",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			if force && len(args) == 0 {
				return fmt.Errorf("--force needs the feeds named")
			}
			ctx := cmd.Context()
			before, err := c.Feeds(ctx)
			if err != nil {
				return err
			}
			want := args
			if len(want) == 0 {
				for _, f := range before.Feeds {
					want = append(want, f.Name)
				}
			}
			if _, err := c.SyncFeeds(ctx, api.FeedSyncRequest{Feeds: args, Force: force}); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if noWait {
				fmt.Fprintf(out, "Sync started: %s.\n", strings.Join(want, ", "))
				return nil
			}
			prev := map[string]api.FeedInfo{}
			for _, f := range before.Feeds {
				prev[f.Name] = f
			}
			reported := map[string]bool{}
			// idle counts polls that showed a feed not syncing; a sync that
			// finished within the second of the previous attempt changes no
			// timestamp, so after a few idle polls the state is reported.
			idle := map[string]int{}
			failed := 0
			for len(reported) < len(want) {
				select {
				case <-ctx.Done():
					return fmt.Errorf("stopped waiting; the sync continues on the server")
				case <-time.After(poll):
				}
				now, err := c.Feeds(ctx)
				if err != nil {
					return err
				}
				for _, f := range now.Feeds {
					if !slices.Contains(want, f.Name) || reported[f.Name] {
						continue
					}
					if f.Syncing {
						idle[f.Name] = 0
						continue
					}
					if idle[f.Name]++; sameTime(f.LastAttempt, prev[f.Name].LastAttempt) && idle[f.Name] < 3 {
						continue
					}
					reported[f.Name] = true
					switch {
					case f.LastError != "":
						failed++
						fmt.Fprintf(out, "failed     %s: %s\n", f.Name, printable(f.LastError))
					case !sameTime(f.LastChange, prev[f.Name].LastChange):
						fmt.Fprintf(out, "updated    %s: %d records\n", f.Name, f.Records)
					default:
						fmt.Fprintf(out, "unchanged  %s\n", f.Name)
					}
				}
			}
			if failed > 0 {
				return fmt.Errorf("%d of %d feeds failed; their last good data stays", failed, len(want))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "start the sync and return")
	cmd.Flags().BoolVar(&force, "force", false, "accept an import that fails only a plausibility rule (audited)")
	return cmd
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// printable replaces control characters in text that may come from a feed.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

func newFeedsExportCmd() *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Write an offline bundle of the server's feed data",
		Long: "Downloads the last good data of every feed from the server as one bundle file, for\n" +
			"a server without internet access (feeds.offline: true), which imports it with\n" +
			"`provenum feeds import`. The bundle holds each feed exactly as it was downloaded,\n" +
			"with a manifest of SHA-256 sums; the file is verified before it is kept. Feeds\n" +
			"without data, and the Debian Security Tracker until the licence of its data is\n" +
			"clarified, are left out and listed. See docs/feeds.md.",
		Example: "  provenum feeds export -o feeds.tar",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			if output == "" {
				output = "provenum-feeds-" + time.Now().UTC().Format("20060102-150405") + ".tar"
			}
			if _, err := os.Lstat(output); err == nil {
				return fmt.Errorf("%s exists; choose another file with -o", output)
			}
			partial := output + ".partial"
			f, err := os.OpenFile(partial, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return fmt.Errorf("create %s: %w", partial, err)
			}
			keep := false
			defer func() {
				_ = f.Close()
				if !keep {
					_ = os.Remove(partial)
				}
			}()
			if err := c.ExportFeeds(cmd.Context(), f); err != nil {
				return err
			}
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return fmt.Errorf("verify %s: %w", partial, err)
			}
			m, err := feeds.VerifyBundle(f)
			if err != nil {
				return fmt.Errorf("the downloaded bundle is incomplete or damaged: %w", err)
			}
			size, _ := f.Seek(0, io.SeekEnd)
			if err := f.Close(); err != nil {
				return fmt.Errorf("write %s: %w", partial, err)
			}
			if err := os.Rename(partial, output); err != nil {
				return fmt.Errorf("rename %s: %w", partial, err)
			}
			keep = true
			return printManifest(cmd.OutOrStdout(), output, size, m)
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "bundle file to create (default provenum-feeds-<UTC time>.tar)")
	return cmd
}

func printManifest(out io.Writer, path string, size int64, m bundle.Manifest) error {
	fmt.Fprintf(out, "Wrote %s (%d bytes, created %s).\n", path, size, m.Created.UTC().Format("2006-01-02 15:04 UTC"))
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, f := range m.Feeds {
		from := "-"
		if !f.SourceModified.IsZero() {
			from = f.SourceModified.UTC().Format("2006-01-02 15:04 UTC")
		}
		fmt.Fprintf(tw, "  %s\t%d records\tdata from %s\tchecked %s\n", f.Name, f.Records, from, f.Checked.UTC().Format("2006-01-02 15:04 UTC"))
	}
	for _, o := range m.Omitted {
		fmt.Fprintf(tw, "  %s\tleft out: %s\n", o.Name, printable(o.Reason))
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

func newFeedsImportCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "import FILE",
		Short: "Import an offline bundle written by provenum feeds export",
		Long: "Uploads a bundle to the server, which verifies it completely (manifest, sizes,\n" +
			"SHA-256 sums) before it imports anything, and then imports each feed with the same\n" +
			"checks as a download. Data older than the server's current data is rejected. A\n" +
			"feed that is rejected keeps its last good data.\n\n" +
			"--force accepts a feed that fails only a plausibility rule (far fewer records, a\n" +
			"release missing, older data); it is recorded in the audit log. A damaged bundle is\n" +
			"never accepted. Freshness starts when the exporting server last checked the data,\n" +
			"so an old bundle shows as stale.",
		Example: "  provenum feeds import provenum-feeds-20261207-120000.tar",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			f, err := os.Open(args[0])
			if err != nil {
				return fmt.Errorf("open bundle: %w", err)
			}
			defer func() { _ = f.Close() }()
			res, err := c.ImportFeeds(cmd.Context(), f, force)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			version := ""
			if res.Provenum != "" {
				version = ", provenum " + printable(res.Provenum)
			}
			fmt.Fprintf(out, "Bundle created %s%s.\n", res.Created.UTC().Format("2006-01-02 15:04 UTC"), version)
			failed := 0
			for _, r := range res.Feeds {
				switch r.Outcome {
				case feeds.OutcomeUpdated:
					fmt.Fprintf(out, "updated    %s: %d records\n", r.Name, r.Records)
				case feeds.OutcomeUnchanged:
					if r.Reason != "" {
						fmt.Fprintf(out, "unchanged  %s: %s\n", r.Name, printable(r.Reason))
					} else {
						fmt.Fprintf(out, "unchanged  %s\n", r.Name)
					}
				default:
					failed++
					fmt.Fprintf(out, "failed     %s: %s\n", r.Name, printable(r.Error))
				}
			}
			for _, o := range res.Omitted {
				fmt.Fprintf(out, "left out   %s: %s\n", o.Name, printable(o.Reason))
			}
			if failed > 0 {
				return fmt.Errorf("%d of %d feeds not imported; their last good data stays", failed, len(res.Feeds))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "accept a feed that fails only a plausibility rule, or older than the current data (audited)")
	return cmd
}
