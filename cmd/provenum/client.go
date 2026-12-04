package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/ropslabs/provenum/internal/client"
	"github.com/ropslabs/provenum/internal/server/auth"
)

// loadClient returns a client for commands that call the server: server URL
// and token from PROVENUM_SERVER / PROVENUM_TOKEN, else cli.yaml.
func loadClient(cmd *cobra.Command) (*client.Client, error) {
	path, err := client.DefaultPath(os.Getenv)
	if err != nil && os.Getenv("PROVENUM_TOKEN") == "" {
		return nil, err
	}
	cfg, err := client.Load(path, os.Getenv, warnf(cmd))
	if err != nil {
		return nil, err
	}
	if cfg.Token == "" {
		return nil, client.ErrNoToken
	}
	return client.New(cfg)
}

func warnf(cmd *cobra.Command) func(string) {
	return func(msg string) { _, _ = fmt.Fprintln(cmd.ErrOrStderr(), "warning: "+msg) }
}

func newLoginCmd() *cobra.Command {
	var server, caFile string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Store the server address and an API token for the CLI",
		Long: "Reads an API token (from the terminal without echo, or the first line of standard\n" +
			"input), checks it against the server and stores server and token in\n" +
			"~/.config/provenum/cli.yaml with mode 0600. PROVENUM_SERVER and PROVENUM_TOKEN\n" +
			"override the file.\n\n" +
			"Plain http:// is accepted only for a loopback server; use https:// otherwise.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := client.DefaultPath(os.Getenv)
			if err != nil {
				return err
			}
			cfg, err := client.Load(path, os.Getenv, warnf(cmd))
			if err != nil {
				return err
			}
			if server != "" {
				cfg.Server = server
			}
			if caFile != "" {
				if cfg.CAFile, err = filepath.Abs(caFile); err != nil {
					return fmt.Errorf("ca-file: %w", err)
				}
			}
			token, err := readToken(cmd)
			if err != nil {
				return err
			}
			if _, ok := auth.ParseToken(token); !ok {
				return errors.New("this is not a Provenum API token (pvn_usr_…, pvn_ai_…; check for a copy error)")
			}
			cfg.Token = token
			c, err := client.New(cfg)
			if err != nil {
				return err
			}
			who, err := c.WhoAmI(cmd.Context())
			if err != nil {
				return err
			}
			if err := client.Save(path, client.Config{Server: c.Server(), Token: token, CAFile: cfg.CAFile}); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Logged in to %s as %s. Saved to %s (0600).\n", c.Server(), describe(who), path)
			if err != nil {
				return fmt.Errorf("write: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "server URL (default: PROVENUM_SERVER, cli.yaml or "+client.DefaultServer+")")
	cmd.Flags().StringVar(&caFile, "ca-file", "", "CA certificate for a server with a private certificate (stored as ca_file)")
	return cmd
}

// readToken reads a token without echo from a terminal, else the first line
// of standard input.
func readToken(cmd *cobra.Command) (string, error) {
	if f, ok := cmd.InOrStdin().(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		_, _ = fmt.Fprint(cmd.ErrOrStderr(), "API token: ")
		b, err := term.ReadPassword(int(f.Fd()))
		_, _ = fmt.Fprintln(cmd.ErrOrStderr())
		if err != nil {
			return "", fmt.Errorf("read token: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	sc := bufio.NewScanner(cmd.InOrStdin())
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return "", fmt.Errorf("read token: %w", err)
		}
		return "", errors.New("no token on standard input")
	}
	return strings.TrimSpace(sc.Text()), nil
}

func describe(w client.WhoAmI) string {
	who := "token " + w.Token.Name
	if w.User != nil {
		who = w.User.Name + " (token " + w.Token.Name + ")"
	}
	return fmt.Sprintf("%s, %s token, scopes %s", who, w.Token.Kind, strings.Join(w.Token.Scopes, ", "))
}

func newWhoamiCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show which server the CLI talks to and who its token belongs to",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			who, err := c.WhoAmI(cmd.Context())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s at %s\n", describe(who), c.Server())
			if err != nil {
				return fmt.Errorf("write: %w", err)
			}
			return nil
		},
	}
}
