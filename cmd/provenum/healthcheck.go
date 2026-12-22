package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/config"
)

func newHealthcheckCmd() *cobra.Command {
	cfgPath := config.DefaultPath
	timeout := 5 * time.Second
	cmd := &cobra.Command{
		Use:   "healthcheck",
		Short: "Check that the server on this machine answers (for container health checks)",
		Long: "Asks the server at its listen address (from the configuration; 0.0.0.0 and ::\n" +
			"become loopback) for GET /healthz and exits 0 if it answers ok. It sends no\n" +
			"token. The Docker image uses it as its HEALTHCHECK, as the image holds no curl.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd, cfgPath)
			if err != nil {
				return err
			}
			url, err := healthURL(cfg)
			if err != nil {
				return err
			}
			client := &http.Client{Timeout: timeout, Transport: &http.Transport{
				// It sends nothing and reads only the status of the server on
				// this machine, whose certificate need not name the loopback
				// address.
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: see above
			}}
			req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, url, nil)
			if err != nil {
				return fmt.Errorf("health check: %w", err)
			}
			resp, err := client.Do(req)
			if err != nil {
				return fmt.Errorf("health check: %w", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("health check: %s answered %s", url, resp.Status)
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), "ok"); err != nil {
				return fmt.Errorf("write: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", cfgPath, "configuration file (for listen and TLS)")
	cmd.Flags().DurationVar(&timeout, "timeout", timeout, "how long to wait for the answer")
	return cmd
}

// healthURL is the /healthz URL of the server configured in cfg, on this
// machine.
func healthURL(cfg config.Config) (string, error) {
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return "", fmt.Errorf("listen %q: %w", cfg.Listen, err)
	}
	if port == "0" {
		return "", errors.New("listen has port 0: the server's port is not known in advance")
	}
	switch a, err := netip.ParseAddr(host); {
	case host == "":
		host = "127.0.0.1"
	case err == nil && a.IsUnspecified() && a.Is4():
		host = "127.0.0.1"
	case err == nil && a.IsUnspecified():
		host = "::1"
	}
	scheme := "http"
	if cfg.TLS() {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + "/healthz", nil
}
