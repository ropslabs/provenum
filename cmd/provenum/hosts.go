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
)

func newHostsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hosts",
		Short: "Manage the hosts Provenum collects from",
		Long: "Hosts are collected over SSH. A host is scanned only after its SSH host key was\n" +
			"confirmed: with --fingerprint (from `ssh-keygen -lf` on the host itself), from a\n" +
			"known_hosts file (--known-hosts), or interactively. There is no trust on first use.",
	}
	cmd.AddCommand(newHostsAddCmd(), newHostsListCmd(), newHostsShowCmd(), newHostsRemoveCmd(), newHostsConfirmKeyCmd(), newHostsImportCmd(),
		newHostsPackagesCmd(), newHostsWorkloadsCmd(), newHostsIngestTokenCmd())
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
	f.StringVar(&req.User, "user", "provenum", "SSH user")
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
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List hosts with their key status, last scan and coverage",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			hosts, err := c.ListHosts(cmd.Context())
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), map[string]any{"hosts": hosts})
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
	return cmd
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
	if len(parts) == 0 {
		return "ok"
	}
	return strings.Join(parts, ", ")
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
		Short: "Remove a host",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			if err := c.DeleteHost(cmd.Context(), args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed %s.\n", args[0])
			return nil
		},
	}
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
