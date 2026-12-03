package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/collect"
	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/version"
)

func newCollectCmd() *cobra.Command {
	opts := collect.DefaultOptions()
	var pretty bool
	budgetMiB := opts.ContainerBudget >> 20
	cmd := &cobra.Command{
		Use:   "collect",
		Short: "Inventory this host and print a JSON snapshot to stdout",
		Long: "Collect inventories this host (OS, kernel, packages, apt lists, systemd units,\n" +
			"containers and their packages, files in use by running processes) and prints\n" +
			"one JSON snapshot to stdout. It only reads; it never changes the system.\n\n" +
			"This is the single collector entry point for every collection mode (SSH,\n" +
			"upload, agent). Run it as root for a complete inventory: reading other\n" +
			"processes' memory maps and container filesystems requires it.\n\n" +
			"Every collector reports its status in \"collectors\"; a section whose\n" +
			"collector did not succeed is omitted, never sent empty.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			root := os.Geteuid() == 0
			if !root {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning: not running as root; collectors that need root (containerpkgs, procmaps) will report failures. Run with sudo for a complete inventory.")
			}
			if budgetMiB <= 0 {
				return fmt.Errorf("--container-budget-mib must be positive, got %d", budgetMiB)
			}
			opts.ContainerBudget = budgetMiB << 20
			runner, closer, err := collect.NewDefaultRunner(opts)
			if err != nil {
				return fmt.Errorf("set up collectors: %w", err)
			}
			defer func() { _ = closer.Close() }()

			info := version.Get()
			snap := runner.Snapshot(cmd.Context(), model.Agent{
				Name: "provenum", Version: info.Version, Commit: info.Commit, BuildDate: info.Date, Root: root,
			})
			snap.Runtime = processRuntime()

			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			if pretty {
				enc.SetIndent("", "  ")
			}
			if err := enc.Encode(snap); err != nil {
				return fmt.Errorf("write snapshot: %w", err)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&pretty, "pretty", false, "indent the JSON output")
	f.StringVar(&opts.RootPath, "root", opts.RootPath, "filesystem root to inventory")
	f.StringVar(&opts.ProcPath, "proc", opts.ProcPath, "procfs mount of the host")
	f.StringVar(&opts.DockerSocket, "docker-socket", opts.DockerSocket, "Docker Engine API socket")
	f.StringVar(&opts.PodmanSocket, "podman-socket", opts.PodmanSocket, "Podman API socket (Docker-compatible)")
	f.DurationVar(&opts.Timeout, "timeout", opts.Timeout, "hard time limit per collector")
	f.Int64Var(&budgetMiB, "container-budget-mib", budgetMiB, "dpkg data read from all container roots together, in MiB")
	return cmd
}
