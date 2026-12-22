package main

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/version"
)

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "provenum",
		Short: "Provenum tells Linux operators what to do today to keep their fleet secure and current",
		Long: "Provenum inventories Linux hosts, systemd units and containers, matches them against\n" +
			"vulnerability, end-of-life and version data, and turns the results into a short,\n" +
			"prioritised queue of actions.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newVersionCmd(), newServerCmd(), newInitCmd(), newLoginCmd(), newWhoamiCmd(), newHostsCmd(), newScanCmd(), newJournalCmd(), newFeedsCmd(), newActionsCmd(), newWatchlistCmd(), newWhereCmd(), newContainersCmd(), newSSHKeyCmd(), newHealthcheckCmd(), newTokensCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print version, commit and build date",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			info := version.Get()
			out := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				if err := enc.Encode(info); err != nil {
					return fmt.Errorf("encode version: %w", err)
				}
				return nil
			}
			_, err := fmt.Fprintf(out, "provenum %s\ncommit:  %s\nbuilt:   %s\ngo:      %s\nplatform: %s\n",
				info.Version, info.Commit, info.Date, info.GoVersion, info.Platform)
			if err != nil {
				return fmt.Errorf("write version: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print build information as JSON")
	return cmd
}
