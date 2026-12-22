package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/config"
	"github.com/ropslabs/provenum/internal/server/secrets"
	"github.com/ropslabs/provenum/internal/server/setup"
	"github.com/ropslabs/provenum/internal/server/store"
)

func newSSHKeyCmd() *cobra.Command {
	cfgPath := config.DefaultPath
	var lineOnly bool
	cmd := &cobra.Command{
		Use:   "ssh-key",
		Short: "Show the public SSH key the server uses to reach hosts",
		Long: "Prints the server's public SSH key and the line for the hosts' authorized_keys\n" +
			"in SSH installed mode. It reads the database in the data directory, so it runs\n" +
			"on the server (also while the server runs; with Docker Compose:\n" +
			"docker compose exec provenum provenum ssh-key). The private key stays sealed\n" +
			"in the database and is never shown; the master key is not needed.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd, cfgPath)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			// Never create a database here.
			if _, err := os.Stat(cfg.DatabasePath()); errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("no database in %s: %s", cfg.DataDir, setup.InitHint)
			} else if err != nil {
				return fmt.Errorf("database: %w", err)
			}
			st, err := store.OpenSQLite(ctx, cfg.DatabasePath())
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			k, err := st.SSHKeyByName(ctx, "default")
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%s holds no SSH key: %s", cfg.DataDir, setup.InitHint)
			}
			if err != nil {
				return fmt.Errorf("server SSH key: %w", err)
			}
			out := cmd.OutOrStdout()
			if lineOnly {
				_, err = fmt.Fprintln(out, secrets.AuthorizedKeysLine(k))
			} else {
				_, err = fmt.Fprintf(out, "Public key of the server:\n\n  %s\n\n"+
					"SSH installed mode: add this line to ~provenum-collect/.ssh/authorized_keys on each host\n"+
					"(the Ansible role provenum_target does this):\n\n  %s\n",
					k.PublicKey, secrets.AuthorizedKeysLine(k))
			}
			if err != nil {
				return fmt.Errorf("write: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", cfgPath, "configuration file (for data_dir)")
	cmd.Flags().BoolVar(&lineOnly, "authorized-keys", false, "print only the authorized_keys line")
	return cmd
}
