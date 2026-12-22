package main

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/client"
	"github.com/ropslabs/provenum/internal/inventory"
	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/hostsetup"
)

// labelRe mirrors the server's label rule, to skip unusable group names with
// a warning instead of failing the whole import.
var labelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:=/-]{0,99}$`)

const keyscanWorkers = 8

func newHostsImportCmd() *cobra.Command {
	var file, user, mode string
	var useAnsibleUser bool
	var knownHosts []string
	cmd := &cobra.Command{
		Use:   "import --ansible FILE",
		Short: "Create or update hosts from an Ansible inventory (INI or YAML)",
		Long: "Reads a static Ansible inventory: hosts (ranges like web[01:20] expanded),\n" +
			"ansible_host and ansible_port, and groups, which become labels. Existing hosts are\n" +
			"updated; confirmed host keys are kept. Dynamic inventories, templates and vault\n" +
			"values are not supported (export with `ansible-inventory --list -y`).\n\n" +
			"The SSH user is --user (default provenum-collect, the user the provenum_target\n" +
			"role and the setup command create), not ansible_user, which is usually an admin\n" +
			"account; --ansible-user takes ansible_user where it is set. An existing host keeps\n" +
			"its user unless --user or --ansible-user is given.\n\n" +
			"Afterwards the server fetches the host keys of every host without a confirmed\n" +
			"key; with --known-hosts, keys listed there are confirmed. Hosts without a\n" +
			"confirmed key stay pending_host_key and are not scanned.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if file == "" {
				return errors.New("name the inventory with --ansible FILE")
			}
			hosts, err := inventory.ParseFile(file)
			if err != nil {
				return err
			}
			if len(hosts) == 0 {
				return fmt.Errorf("%s lists no hosts", file)
			}
			var kh *client.KnownHosts
			if len(knownHosts) > 0 {
				if kh, err = client.LoadKnownHosts(knownHosts...); err != nil {
					return err
				}
			}
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			out, warn := cmd.OutOrStdout(), warnf(cmd)
			reqs := make([]api.HostRequest, 0, len(hosts))
			fromInventory := map[string]int{}
			for _, h := range hosts {
				r := api.HostRequest{Name: h.Name, Address: h.Address, Port: h.Port, Mode: mode}
				if cmd.Flags().Changed("user") {
					r.User = user // otherwise new hosts get the default and existing ones keep theirs
				}
				if useAnsibleUser && h.User != "" {
					r.User = h.User
					fromInventory[h.User]++
				}
				for _, g := range h.Groups {
					if labelRe.MatchString(g) {
						r.Labels = append(r.Labels, g)
					} else {
						warn(fmt.Sprintf("host %s: group %q cannot be a label and is skipped", h.Name, g))
					}
				}
				reqs = append(reqs, r)
			}
			if len(fromInventory) > 0 {
				warn(ansibleUserWarning(fromInventory, mode))
			}
			res, err := c.ImportHosts(cmd.Context(), reqs)
			if err != nil {
				return err
			}
			counts := map[string]int{}
			var scan []api.HostInfo
			for _, r := range res {
				counts[r.Result]++
				if r.Result != "archived" && r.Host.KeyStatus != "confirmed" && r.Host.KeyStatus != "none" { // none: upload hosts
					scan = append(scan, r.Host)
				}
			}
			fmt.Fprintf(out, "Imported %d hosts from %s: %d created, %d updated, %d unchanged.\n",
				len(res), file, counts["created"], counts["updated"], counts["unchanged"])
			if n := counts["archived"]; n > 0 {
				warn(fmt.Sprintf("%d hosts of the inventory are archived and were left as they are; `provenum hosts restore NAME` collects one again", n))
			}
			if len(scan) == 0 {
				return nil
			}
			fmt.Fprintf(out, "Fetching host keys of %d hosts without a confirmed key…\n", len(scan))
			confirmed, pending, unreachable := scanAndConfirm(cmd, c, scan, kh)
			fmt.Fprintf(out, "Host keys: %d confirmed, %d pending, %d unreachable.\n", len(confirmed), len(pending), len(unreachable))
			for _, h := range unreachable {
				fmt.Fprintf(out, "  unreachable  %s: %s\n", h.Name, h.KeyError)
			}
			for _, h := range pending {
				if len(h.OfferedKeys) > 0 {
					fmt.Fprintf(out, "  pending      %s: %s (%s)\n", h.Name, h.OfferedKeys[0].Fingerprint, h.OfferedKeys[0].Type)
				}
			}
			if len(pending)+len(unreachable) > 0 {
				fmt.Fprintln(out, "Confirm pending keys with `provenum hosts confirm-key NAME` (interactive, --fingerprint or --known-hosts).")
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&file, "ansible", "", "Ansible inventory file (INI, or YAML with .yml/.yaml)")
	f.StringVar(&user, "user", hostsetup.User, "SSH user for all imported hosts")
	f.BoolVar(&useAnsibleUser, "ansible-user", false, "use ansible_user where the inventory sets it")
	f.StringVar(&mode, "mode", "ssh-installed", "collection mode: ssh-installed, ssh-temporary or upload")
	f.StringArrayVar(&knownHosts, "known-hosts", nil, "confirm host keys listed in this known_hosts file (repeatable)")
	return cmd
}

// scanAndConfirm fetches the keys of hosts in parallel and confirms those
// known_hosts lists. A host known_hosts lists with other keys is never
// confirmed and is reported.
func scanAndConfirm(cmd *cobra.Command, c *client.Client, hosts []api.HostInfo, kh *client.KnownHosts) (confirmed, pending, unreachable []api.HostInfo) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, keyscanWorkers)
	warn := warnf(cmd)
	for _, h := range hosts {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			name := h.Name
			h, err := c.Keyscan(cmd.Context(), name)
			if err == nil && len(h.OfferedKeys) > 0 && kh != nil {
				var fp string
				if fp, err = kh.Match(h); err == nil && fp != "" {
					var ch api.HostInfo
					if ch, err = c.ConfirmHostKey(cmd.Context(), name, fp); err == nil {
						h = ch
					}
				}
			}
			h.Name = name
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				if msg := err.Error(); strings.Contains(msg, name) {
					warn(msg)
				} else {
					warn(name + ": " + msg)
				}
				pending = append(pending, h)
			case h.KeyStatus == "confirmed":
				confirmed = append(confirmed, h)
			case len(h.OfferedKeys) == 0:
				unreachable = append(unreachable, h)
			default:
				pending = append(pending, h)
			}
		})
	}
	wg.Wait()
	for _, s := range [][]api.HostInfo{confirmed, pending, unreachable} {
		slices.SortFunc(s, func(a, b api.HostInfo) int { return strings.Compare(a.Name, b.Name) })
	}
	return confirmed, pending, unreachable
}

// ansibleUserWarning says what --ansible-user hands the server's SSH key:
// ansible_user is usually an admin account, not the restricted provenum-collect user.
func ansibleUserWarning(users map[string]int, mode string) string {
	names := slices.Sorted(maps.Keys(users))
	parts := make([]string, len(names))
	n := 0
	for i, u := range names {
		parts[i] = fmt.Sprintf("%s (%s)", u, hostCount(users[u]))
		n += users[u]
	}
	msg := fmt.Sprintf("--ansible-user: %s use the SSH user from the inventory: %s. "+
		"That is usually an admin account: once its authorized_keys lists the server's key, the server "+
		"key can do everything that account can, not only run provenum-collect.", hostCount(n), strings.Join(parts, ", "))
	if mode == "ssh-temporary" {
		msg += " In SSH temporary mode that account needs sudo without a password, so the server key is root on these hosts."
	}
	return msg
}

func hostCount(n int) string {
	if n == 1 {
		return "1 host"
	}
	return fmt.Sprintf("%d hosts", n)
}
