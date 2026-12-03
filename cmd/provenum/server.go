package main

import (
	"fmt"
	"net"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/config"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/secrets"
	"github.com/ropslabs/provenum/internal/server/store"
	"github.com/ropslabs/provenum/internal/version"
)

func newServerCmd() *cobra.Command {
	cfgPath := config.DefaultPath
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run the Provenum server (API, storage, collection)",
		Long: "Runs the Provenum server until SIGINT or SIGTERM, then shuts down gracefully.\n\n" +
			"Configuration comes from " + config.DefaultPath + " (if present) and PROVENUM_*\n" +
			"environment variables; see docs/server.md. Run `provenum init` once first.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd, cfgPath)
			if err != nil {
				return err
			}
			log, err := newLogger(cmd.ErrOrStderr(), cfg.Log)
			if err != nil {
				return err
			}
			ctx := cmd.Context()

			if _, err := os.Stat(cfg.DatabasePath()); err != nil {
				return fmt.Errorf("no database at %s: run `provenum init` first", cfg.DatabasePath())
			}
			st, err := store.OpenSQLite(ctx, cfg.DatabasePath())
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			if ok, err := st.Initialised(ctx); err != nil {
				return err
			} else if !ok {
				return fmt.Errorf("%s is not initialised: run `provenum init` first", cfg.DataDir)
			}
			// The master key is needed to open the SSH key; check it now
			// instead of at the first scan.
			_, keySource, err := secrets.LoadMasterKey(cfg.MasterKeyFile, os.Getenv("CREDENTIALS_DIRECTORY"))
			if err != nil {
				return err
			}

			ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Listen)
			if err != nil {
				return fmt.Errorf("listen: %w", err)
			}
			if err := cfg.CheckListener(ln.Addr()); err != nil {
				_ = ln.Close()
				return err
			}
			scheme := "http"
			if cfg.TLS() {
				scheme = "https"
			}
			info := version.Get()
			log.Info("provenum server starting", "version", info.Version, "commit", info.Commit,
				"listen", scheme+"://"+ln.Addr().String(), "data_dir", cfg.DataDir, "master_key", keySource)
			if !cfg.TLS() && cfg.InsecureHTTP {
				log.Warn("serving plain HTTP on a non-loopback address (insecure_http: true); tokens travel unencrypted unless a TLS proxy terminates in front")
			}
			log.Info("the web UI is not included in this build; serving the API only")
			err = api.Serve(ctx, log, api.New(st, log, api.Options{Keys: sshprov.Scanner{Timeout: 10 * time.Second}}).Handler(), api.ServeOptions{
				Listener: ln, TLSCert: cfg.TLSCert, TLSKey: cfg.TLSKey, ShutdownTimeout: 15 * time.Second,
			})
			if err != nil {
				return err
			}
			log.Info("provenum server stopped")
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", cfgPath, "configuration file")
	return cmd
}
