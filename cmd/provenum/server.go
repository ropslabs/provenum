package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/config"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/match"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/scan"
	"github.com/ropslabs/provenum/internal/server/secrets"
	"github.com/ropslabs/provenum/internal/server/setup"
	"github.com/ropslabs/provenum/internal/server/store"
	"github.com/ropslabs/provenum/internal/version"
	"github.com/ropslabs/provenum/web"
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

			// Checked before anything else starts: a certificate the
			// browsers refuse would otherwise show only in the web UI.
			var cert *tls.Certificate
			if cfg.TLS() {
				if cert, err = api.LoadCertificate(cfg.TLSCert, cfg.TLSKey); err != nil {
					return err
				}
			}
			// The database and the master key belong together: neither is
			// ever created here, and a missing half is named.
			credsDir := os.Getenv("CREDENTIALS_DIRECTORY")
			if err := setup.Check(ctx, cfg.DataDir, cfg.MasterKeyFile, credsDir); err != nil {
				return err
			}
			st, err := store.OpenSQLite(ctx, cfg.DatabasePath())
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			// The master key opens the server's SSH key; both are needed
			// for scans, so a problem shows at start, not at the first scan.
			masterKey, keySource, err := secrets.LoadMasterKey(cfg.MasterKeyFile, credsDir)
			if err != nil {
				return err
			}
			sshKey, err := st.SSHKeyByName(ctx, "default")
			if err != nil {
				return fmt.Errorf("server SSH key: %w", err)
			}
			signer, err := secrets.SSHSigner(masterKey, sshKey)
			if err != nil {
				return fmt.Errorf("server SSH key: %w (the master key from %s does not open it: does it belong to the data in %s?)", err, keySource, cfg.DataDir)
			}
			// Verified again before every temporary-mode scan: replacing
			// the collectors needs no restart.
			coll := sshprov.Collector{Signer: signer, TempDir: cfg.SSHTempDir, Binaries: sshprov.NewBinaries(cfg.CollectorsDir)}
			if arches, err := coll.Binaries.Arches(); err != nil {
				log.Warn("SSH temporary mode is unavailable until the collectors are in place; hosts in that mode fail meanwhile", "err", err)
			} else {
				log.Info("collectors for SSH temporary mode", "dir", cfg.CollectorsDir, "arches", arches)
			}
			ingester := ingest.New(st, log, ingest.Options{JournalRetention: cfg.JournalRetention,
				ClockSkewTolerance: cfg.ClockSkewTolerance})
			staleAfter := map[string]time.Duration{}
			for _, src := range feeds.Defaults() {
				staleAfter[src.Name] = src.StaleAfter
			}
			policy := actions.Policy{EPSSMin: cfg.Alerts.EPSSMin, StaleAfter: staleAfter}
			actionSvc := actions.New(st, log, actions.Options{Policy: policy, OwnImages: cfg.Images.Own,
				Causes: actions.Causes{Fix: match.FixCause, Unconfirmed: match.UnconfirmedCause}})
			matcher, err := match.New(st, log, match.Options{AptListsMaxAge: cfg.AptListsMaxAge, Matched: actionSvc.Matched,
				Alerts: actionSvc.KernelAlerts})
			if err != nil {
				return err
			}
			scans := scan.New(ctx, st, coll, log, scan.Options{
				Workers: cfg.ScanWorkers, Interval: cfg.ScanInterval, History: cfg.ScanHistory, Ingest: ingester,
				Changed: matcher.HostChanged, CLI: cfg.CLICommand,
			})

			info := version.Get()
			overrides := map[string]feeds.Override{}
			for name, o := range cfg.Feeds.Sources {
				overrides[name] = feeds.Override{Interval: o.Interval, MaxDownload: o.MaxDownloadMiB << 20, MaxSize: o.MaxSizeMiB << 20, Releases: o.Releases}
			}
			feedSvc, err := feeds.New(ctx, st, log, feeds.Defaults(), feeds.Options{
				Dir: cfg.FeedsDir(), Offline: cfg.Feeds.Offline, Contact: cfg.Feeds.Contact,
				Version: info.Version, Overrides: overrides, Changed: func(feed string) { matcher.FeedChanged(feed); actionSvc.FeedChanged(feed) },
			})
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
			log.Info("provenum server starting", "version", info.Version, "commit", info.Commit,
				"listen", scheme+"://"+ln.Addr().String(), "data_dir", cfg.DataDir, "master_key", keySource)
			if !cfg.TLS() && cfg.InsecureHTTP {
				log.Warn("serving plain HTTP on a non-loopback address (insecure_http: true); tokens travel unencrypted unless a TLS proxy terminates in front")
			}
			ui := web.UI()
			if ui != nil {
				log.Info("web UI", "url", scheme+"://"+ln.Addr().String()+"/")
			} else {
				log.Info("the web UI is not included in this build (make web); serving the API only")
			}
			if cfg.ScanInterval > 0 {
				log.Info("scanning every host on a schedule", "interval", cfg.ScanInterval, "workers", cfg.ScanWorkers)
			} else {
				log.Info("scheduled scans are off (scan_interval: 0); scans run only on request")
			}
			// Every background loop ends with ctx; the server returns only
			// after they have, so none uses the store or logs afterwards.
			var loops sync.WaitGroup
			loops.Go(func() { scans.Run(ctx) })
			loops.Go(func() { ingester.Maintain(ctx) })
			loops.Go(func() { matcher.Run(ctx) })
			loops.Go(func() { actionSvc.Run(ctx) })
			feedsDone := make(chan struct{})
			go func() { feedSvc.Run(ctx); close(feedsDone) }()
			err = api.Serve(ctx, log, api.New(st, log, api.Options{
				Keys: sshprov.Scanner{Timeout: 10 * time.Second}, Scans: scans,
				StaleAfterRuns: cfg.StaleAfterRuns, AssetStaleAfter: cfg.AssetStaleAfter,
				ClockSkewTolerance: cfg.ClockSkewTolerance, Ingest: ingester, ScanHistory: cfg.ScanHistory,
				Feeds: feedSvc, HostChanged: matcher.HostChanged, HostsChanged: actionSvc.Changed, WatchlistChanged: matcher.AlertsChanged, UI: ui, Alerts: policy,
				CLI: cfg.CLICommand,
			}).Handler(), api.ServeOptions{
				Listener: ln, TLS: cert, ShutdownTimeout: 15 * time.Second,
			})
			scans.Wait() // running collections end with the context
			<-feedsDone
			feedSvc.Wait()
			loops.Wait()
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
