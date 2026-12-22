package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/ropslabs/provenum/internal/client"
	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/hostsetup"
)

func newHostsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hosts",
		Short: "Manage the hosts Provenum collects from",
		Long: "Hosts are collected over SSH. A host is scanned only after its SSH host key was\n" +
			"confirmed: with --fingerprint (from `ssh-keygen -lf` on the host itself), from a\n" +
			"known_hosts file (--known-hosts), or interactively. There is no trust on first use.",
	}
	cmd.AddCommand(newHostsAddCmd(), newHostsListCmd(), newHostsShowCmd(), newHostsRemoveCmd(), newHostsRestoreCmd(), newHostsPurgeCmd(),
		newHostsConfirmKeyCmd(), newHostsImportCmd(), newHostsPackagesCmd(), newHostsWorkloadsCmd(), newHostsUpdatesCmd(), newHostsIngestTokenCmd())
	return cmd
}

// keyFlags are the ways to confirm a host key.
type keyFlags struct {
	fingerprint string
	knownHosts  []string
}

func (k *keyFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&k.fingerprint, "fingerprint", "", "confirm the host key with this fingerprint (SHA256:…, from `ssh-keygen -lf` on the host)")
	cmd.Flags().StringArrayVar(&k.knownHosts, "known-hosts", nil, "confirm the host key if this known_hosts file lists it (repeatable)")
}

func newHostsAddCmd() *cobra.Command {
	var req api.HostRequest
	var keys keyFlags
	cmd := &cobra.Command{
		Use:   "add NAME",
		Short: "Add a host; the server fetches its SSH host keys (not for --mode upload)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			req.Name = args[0]
			var kh *client.KnownHosts
			if len(keys.knownHosts) > 0 {
				if keys.fingerprint != "" {
					return errors.New("use either --fingerprint or --known-hosts")
				}
				if kh, err = client.LoadKnownHosts(keys.knownHosts...); err != nil {
					return err
				}
			}
			req.Fingerprint = keys.fingerprint
			h, err := c.CreateHost(cmd.Context(), req)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if h.Mode == "upload" {
				fmt.Fprintf(out, "Added %s (upload: it sends its own snapshots; the server never connects to it).\n", h.Name)
				fmt.Fprintf(out, "Create its ingest token: provenum hosts ingest-token %s --output FILE\n", h.Name)
				return nil
			}
			fmt.Fprintf(out, "Added %s (%s:%d, user %s, %s).\n", h.Name, h.Address, h.Port, h.User, h.Mode)
			return confirmKey(cmd, c, h, kh)
		},
	}
	f := cmd.Flags()
	f.StringVar(&req.Address, "address", "", "DNS name or IP to connect to (default: NAME)")
	f.IntVar(&req.Port, "port", 22, "SSH port")
	f.StringVar(&req.User, "user", hostsetup.User, "SSH user")
	f.StringVar(&req.Mode, "mode", "ssh-installed", "collection mode: ssh-installed, ssh-temporary or upload")
	f.StringArrayVar(&req.Labels, "label", nil, "label (repeatable)")
	keys.register(cmd)
	return cmd
}

// confirmKey brings a pending host to a confirmed key if the operator gave a
// way to: known_hosts, or a terminal to answer on.
func confirmKey(cmd *cobra.Command, c *client.Client, h api.HostInfo, kh *client.KnownHosts) error {
	out := cmd.OutOrStdout()
	switch {
	case h.KeyStatus == "confirmed":
		fmt.Fprintf(out, "Host key confirmed: %s (%s).\n", h.HostKey.Fingerprint, h.HostKey.Type)
		return nil
	case len(h.OfferedKeys) == 0:
		fmt.Fprintf(out, "Host key not confirmed: %s could not be reached: %s\n", h.Name, h.KeyError)
		fmt.Fprintf(out, "Confirm it later with `provenum hosts confirm-key %s`.\n", h.Name)
		return nil
	}
	fp := ""
	if kh != nil {
		var err error
		if fp, err = kh.Match(h); err != nil {
			return err
		}
		if fp == "" {
			fmt.Fprintf(out, "Host key not confirmed: the known_hosts files do not list %s.\n", h.Name)
		}
	} else if interactive(cmd) {
		ok, err := askTrust(cmd.InOrStdin(), cmd.ErrOrStderr(), h)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(out, "Host key not confirmed.")
			return nil
		}
		fp = h.OfferedKeys[0].Fingerprint
	}
	if fp == "" {
		printOffered(out, h)
		fmt.Fprintf(out, "Check one of them on the host itself (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub), then run\n")
		fmt.Fprintf(out, "  provenum hosts confirm-key %s --fingerprint SHA256:…\n", h.Name)
		return nil
	}
	h, err := c.ConfirmHostKey(cmd.Context(), h.Name, fp)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Host key confirmed: %s (%s).\n", h.HostKey.Fingerprint, h.HostKey.Type)
	return nil
}

func printOffered(w io.Writer, h api.HostInfo) {
	fmt.Fprintf(w, "%s (%s:%d) offers these host keys:\n", h.Name, h.Address, h.Port)
	for _, k := range h.OfferedKeys {
		fmt.Fprintf(w, "  %s  %s\n", k.Fingerprint, k.Type)
	}
}

func interactive(cmd *cobra.Command) bool {
	f, ok := cmd.InOrStdin().(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// askTrust shows the offered keys and asks whether to trust the best one.
func askTrust(in io.Reader, w io.Writer, h api.HostInfo) (bool, error) {
	printOffered(w, h)
	k := h.OfferedKeys[0]
	fmt.Fprintf(w, "Compare with `ssh-keygen -lf /etc/ssh/ssh_host_%s_key.pub` run on the host itself\n", keyFileType(k.Type))
	fmt.Fprintf(w, "(console or an already trusted session), not over a new connection.\n")
	fmt.Fprintf(w, "Trust %s (%s)? [y/N] ", k.Fingerprint, k.Type)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read answer: %w", err)
	}
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes", nil
}

func keyFileType(t string) string {
	switch {
	case t == "ssh-ed25519":
		return "ed25519"
	case strings.HasPrefix(t, "ecdsa-"):
		return "ecdsa"
	default:
		return "rsa"
	}
}

func newHostsListCmd() *cobra.Command {
	var asJSON, archived bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List hosts with their key status, last scan and coverage",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			hosts, err := c.ListHosts(cmd.Context(), archived)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), map[string]any{"hosts": hosts})
			}
			if archived {
				return printArchived(cmd.OutOrStdout(), hosts)
			}
			if len(hosts) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No hosts yet: provenum hosts add NAME, or provenum hosts import --ansible FILE")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tADDRESS\tUSER\tMODE\tHOST KEY\tLAST SCAN\tCOVERAGE\tOS\tLABELS")
			for _, h := range hosts {
				last := "never"
				if h.LastScan != nil {
					last = h.LastScan.Status + " " + ago(time.Since(h.LastScan.FinishedAt))
				}
				osName := "-"
				if h.Asset != nil && h.Asset.OS != "" {
					osName = h.Asset.OS
				}
				fmt.Fprintf(tw, "%s\t%s:%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", h.Name, h.Address, h.Port, h.User, h.Mode, h.KeyStatus,
					last, coverageText(h), osName, strings.Join(h.Labels, ","))
			}
			if err := tw.Flush(); err != nil {
				return fmt.Errorf("write: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.Flags().BoolVar(&archived, "archived", false, "list the archived hosts instead")
	return cmd
}

func printArchived(w io.Writer, hosts []api.HostInfo) error {
	if len(hosts) == 0 {
		fmt.Fprintln(w, "No archived hosts.")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tMODE\tARCHIVED\tLAST SEEN\tOS")
	for _, h := range hosts {
		archivedAt, seen, osName := "-", "never", "-"
		if h.ArchivedAt != nil {
			archivedAt = h.ArchivedAt.Format(time.DateOnly)
		}
		if h.Asset != nil {
			seen = h.Asset.LastSeen.Format(time.DateOnly)
			if h.Asset.OS != "" {
				osName = h.Asset.OS
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", h.Name, h.Mode, archivedAt, seen, osName)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// coverageText sums up what is known about a host: "ok", "2 failed",
// "1 stale", or "host stale" when it has not been collected for too long.
func coverageText(h api.HostInfo) string {
	if h.CoverageSummary == nil {
		return "-"
	}
	var parts []string
	if h.Asset != nil && h.Asset.Stale {
		parts = append(parts, "host stale")
	}
	if n := h.CoverageSummary.Stale; n > 0 {
		parts = append(parts, fmt.Sprintf("%d stale", n))
	}
	if n := h.CoverageSummary.Failed; n > 0 {
		parts = append(parts, fmt.Sprintf("%d failed", n))
	}
	if sk := h.CoverageSummary.ClockSkew; sk != 0 {
		parts = append(parts, clockText(time.Duration(sk)*time.Second))
	}
	if len(parts) == 0 {
		return "ok"
	}
	return strings.Join(parts, ", ")
}

// clockText formats a host clock skew (collected_at - receipt) for tables:
// "clock 2h ahead", "clock 7m behind".
func clockText(skew time.Duration) string {
	dir := "ahead"
	if skew < 0 {
		skew, dir = -skew, "behind"
	}
	var d string
	switch {
	case skew < time.Hour:
		d = fmt.Sprintf("%dm", int(skew.Minutes()))
	case skew < 48*time.Hour:
		d = fmt.Sprintf("%dh", int(skew.Hours()))
	default:
		d = fmt.Sprintf("%dd", int(skew.Hours()/24))
	}
	return "clock " + d + " " + dir
}

// ago formats an age for tables: "12s ago", "5m ago", "3h ago", "2d ago".
func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", max(0, int(d.Seconds())))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func newHostsShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show NAME",
		Short: "Show a host and its keys",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			h, err := c.GetHost(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return writeJSONTo(cmd.OutOrStdout(), h)
		},
	}
}

func newHostsRemoveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "remove NAME",
		Short: "Archive a host: no more scans or uploads; its inventory and journal are kept",
		Long: "The host is no longer collected, its ingest tokens are revoked, and it leaves\n" +
			"`hosts list` (see `hosts list --archived`). Its inventory and journal stay as\n" +
			"evidence. `hosts restore` makes it active again; `hosts purge` deletes it for good.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			if _, err := c.ArchiveHost(cmd.Context(), args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Archived %s: it is no longer collected; its inventory and journal are kept.\n"+
				"Restore it with `provenum hosts restore %s`, or delete it for good with `provenum hosts purge %s`.\n",
				args[0], args[0], args[0])
			return nil
		},
	}
}

func newHostsRestoreCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "restore NAME",
		Short: "Make an archived host active again",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			h, err := c.RestoreHost(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Restored %s; it is collected again.\n", h.Name)
			if h.Mode == "upload" {
				fmt.Fprintf(cmd.OutOrStdout(), "Its ingest tokens were revoked when it was archived: create one with `provenum hosts ingest-token %s`.\n", h.Name)
			}
			return nil
		},
	}
}

func newHostsPurgeCmd() *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "purge NAME",
		Short: "Delete an archived host for good, with its inventory and journal",
		Long: "Only an archived host can be purged (`hosts remove` first). Its inventory, journal,\n" +
			"scan history and stored snapshot are deleted; this cannot be undone. The audit log\n" +
			"records the purge with what was deleted. On a terminal you confirm by typing the\n" +
			"host's name; elsewhere --yes is required.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if !yes {
				if !interactive(cmd) {
					return errors.New("purge deletes the host's journal for good: pass --yes when not on a terminal")
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "This deletes %s with its inventory and journal for good. Type its name to confirm: ", name)
				line, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				if err != nil && !errors.Is(err, io.EOF) {
					return fmt.Errorf("read answer: %w", err)
				}
				if strings.TrimSpace(line) != name {
					return errors.New("not confirmed; nothing was deleted")
				}
			}
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			p, err := c.PurgeHost(cmd.Context(), name)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Purged %s: %d journal entries, %d workloads, %d packages and %d scan runs deleted.\n",
				p.Host, p.JournalEntries, p.Workloads, p.Packages, p.ScanRuns)
			return nil
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask for confirmation")
	return cmd
}

func newHostsConfirmKeyCmd() *cobra.Command {
	var keys keyFlags
	cmd := &cobra.Command{
		Use:   "confirm-key NAME",
		Short: "Confirm a host's SSH host key (new host, or after a key change)",
		Long: "Without --fingerprint or --known-hosts, the server fetches the keys the host offers\n" +
			"now and asks on the terminal. A confirmed key replaces the previous one; the\n" +
			"change is written to the audit log.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			if keys.fingerprint != "" {
				if len(keys.knownHosts) > 0 {
					return errors.New("use either --fingerprint or --known-hosts")
				}
				h, err := c.ConfirmHostKey(cmd.Context(), args[0], keys.fingerprint)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Host key confirmed: %s (%s).\n", h.HostKey.Fingerprint, h.HostKey.Type)
				return nil
			}
			var kh *client.KnownHosts
			if len(keys.knownHosts) > 0 {
				if kh, err = client.LoadKnownHosts(keys.knownHosts...); err != nil {
					return err
				}
			}
			h, err := c.Keyscan(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if h.KeyStatus == "confirmed" {
				h.KeyStatus = "pending_host_key" // ask anyway: the operator wants to re-confirm
			}
			return confirmKey(cmd, c, h, kh)
		},
	}
	keys.register(cmd)
	return cmd
}

func writeJSONTo(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}
