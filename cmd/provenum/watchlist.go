package main

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/api"
)

func newWatchlistCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "watchlist",
		Short: "Watch CVEs, packages and images: their open findings are alerts",
		Long: "The watchlist holds what you watch: a CVE you just read about, a package or an image.\n" +
			"A watched item with an open finding is an alert (P1, P0 when in CISA KEV), on every host,\n" +
			"whether the package is in use or not. The list is shared by all users of the server;\n" +
			"changing it needs the plan scope, and every change is in the audit log.\n\n" +
			"Not to be confused with \"No fix yet\" (provenum actions --no-fix), which this name\n" +
			"meant before, or with the later terminal client provenum watch.",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newWatchlistAddCmd(), newWatchlistListCmd(), newWatchlistRemoveCmd())
	return cmd
}

func newWatchlistAddCmd() *cobra.Command {
	var pkg, binary, image string
	cmd := &cobra.Command{
		Use:   "add [CVE] [--package NAME | --binary NAME | --image PATTERN]",
		Short: "Watch a CVE, a package or an image",
		Long: "Watch one item: a CVE ID, a package (any version) or an image reference pattern.\n\n" +
			"A package is watched as its source package, with every binary package built from it, so\n" +
			"one entry holds across releases that rename them (libssl3 on Debian 12, libssl3t64 on 13).\n" +
			"A binary package name is turned into its source (libssl3 → openssl); --binary watches\n" +
			"that one binary package only. * and ? are wildcards (php*); a pattern is not turned into\n" +
			"a source. An image entry watches every open finding in the containers of a matching\n" +
			"image, by the rules of provenum where: a name (nginx: any registry and tag), a reference\n" +
			"or tag pattern (php:*, nginx:1.27*) or a digest (sha256:…).",
		Example: "  provenum watchlist add CVE-2024-4577\n" +
			"  provenum watchlist add --package openssl\n" +
			"  provenum watchlist add --package libssl3      # watches source openssl\n" +
			"  provenum watchlist add --binary libssl3       # only the binary package libssl3\n" +
			"  provenum watchlist add --image 'php:*'",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var kind, value string
			n := 0
			if len(args) == 1 {
				kind, value, n = "cve", args[0], n+1
			}
			if pkg != "" {
				kind, value, n = "package", pkg, n+1
			}
			if binary != "" {
				kind, value, n = "binary", binary, n+1
			}
			if image != "" {
				kind, value, n = "image", image, n+1
			}
			if n != 1 {
				return errors.New("name exactly one item: a CVE, --package NAME, --binary NAME or --image PATTERN")
			}
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			e, err := c.AddWatch(cmd.Context(), kind, value)
			if err != nil {
				return err
			}
			if e.Note != "" {
				fmt.Fprintln(cmd.OutOrStdout(), printable(e.Note))
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Watching %s (entry %d). Where it stands: provenum watchlist list\n", printable(e.Label), e.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&pkg, "package", "", "a package, watched as its source package (openssl, libssl3, php*)")
	cmd.Flags().StringVar(&binary, "binary", "", "one binary package name or pattern only (libssl3)")
	cmd.Flags().StringVar(&image, "image", "", "an image name, reference pattern or digest (nginx, php:*)")
	return cmd
}

func newWatchlistListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the watchlist and where each item stands",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			l, err := c.Watchlist(cmd.Context())
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), l)
			}
			return printWatchlist(cmd.OutOrStdout(), l)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func printWatchlist(out io.Writer, l api.WatchlistResponse) error {
	if len(l.Entries) == 0 {
		fmt.Fprintln(out, "The watchlist is empty. Watch a CVE: provenum watchlist add CVE-2024-4577")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tWATCHING\tSTATUS\tADDED\tBY")
	for _, e := range l.Entries {
		label := e.Label
		if e.Also != "" {
			label += ", " + e.Also
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", e.ID, printable(label), printable(e.Status),
			e.AddedAt.Local().Format(time.DateOnly), printable(e.AddedBy))
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	fmt.Fprintln(out, "\nAlerts: provenum actions · no fix yet: provenum actions --no-fix · unconfirmed: provenum actions --unconfirmed")
	return nil
}

func newWatchlistRemoveCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "remove ID",
		Short:   "Stop watching an item",
		Example: "  provenum watchlist remove 3",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil || id <= 0 {
				return fmt.Errorf("%q is not an entry ID: see provenum watchlist list", args[0])
			}
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			e, err := c.RemoveWatch(cmd.Context(), id)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "No longer watching %s (entry %d).\n", printable(e.Label), e.ID)
			return nil
		},
	}
}
