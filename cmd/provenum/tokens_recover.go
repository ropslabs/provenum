package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/config"
	"github.com/ropslabs/provenum/internal/server/setup"
	"github.com/ropslabs/provenum/internal/server/store"
)

// recoverTerm is how `tokens recover` reaches the operator: the password is
// read and the token shown only on a terminal.
type recoverTerm interface {
	// Interactive reports whether standard input and standard output are
	// both a terminal.
	Interactive(in io.Reader, out io.Writer) bool
	// ReadPassword reads one line from in without echo.
	ReadPassword(in io.Reader) ([]byte, error)
}

// osTerm is the process's terminal.
type osTerm struct{}

func (osTerm) Interactive(in io.Reader, out io.Writer) bool {
	f, ok := in.(*os.File)
	return ok && term.IsTerminal(int(f.Fd())) && isTerminal(out)
}

func (osTerm) ReadPassword(in io.Reader) ([]byte, error) {
	f, ok := in.(*os.File)
	if !ok {
		return nil, errors.New("standard input is not a terminal")
	}
	b, err := term.ReadPassword(int(f.Fd()))
	if err != nil {
		return nil, fmt.Errorf("terminal: %w", err)
	}
	return b, nil
}

// recoverActor names `tokens recover` in the audit log: a command run on the
// server, not a token or session.
const recoverActor = "local"

// recoverScopes are the scopes of the init token, which a recovered token
// replaces.
var recoverScopes = []auth.Scope{auth.ScopeRead, auth.ScopePlan, auth.ScopeAdmin}

func newTokensRecoverCmd(tt recoverTerm) *cobra.Command {
	cfgPath := config.DefaultPath
	var user, name string
	cmd := &cobra.Command{
		Use:   "recover",
		Short: "Create a new admin token with the admin password (runs on the server)",
		Long: "Creates a new API token with the scopes of the init token (read, plan, admin)\n" +
			"after checking the admin password, for when no token with the admin scope is\n" +
			"left. It writes to the database in the data directory, so it runs on the server\n" +
			"(also while the server runs; with Docker Compose:\n" +
			"docker compose exec provenum provenum tokens recover), not through the API.\n\n" +
			"The password is read from the terminal without echo, never from an argument,\n" +
			"a file or the environment. The token is shown once on the terminal and stored\n" +
			"nowhere in clear; without a terminal on standard input and output the command\n" +
			"stops before it asks or creates anything. The new token and every wrong\n" +
			"password are written to the audit log. Older tokens stay valid: check them\n" +
			"with `provenum tokens list` and revoke lost ones with `provenum tokens revoke`.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd, cfgPath)
			if err != nil {
				return err
			}
			// Checked first: without a terminal, nothing is asked or created.
			if !tt.Interactive(cmd.InOrStdin(), cmd.OutOrStdout()) {
				return fmt.Errorf("tokens recover reads the admin password from a terminal and shows the new token only there, "+
					"and standard input or output is not one: run `%s tokens recover` in a terminal (with Docker: without -T)", cfg.CLICommand)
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
			u, err := st.UserByName(ctx, user)
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("no user %q (--user names the admin user; init creates %q)", printable(user), "admin")
			}
			if err != nil {
				return fmt.Errorf("user: %w", err)
			}
			if !u.IsAdmin {
				return fmt.Errorf("user %s is not an admin", printable(u.Name))
			}

			errOut := cmd.ErrOrStderr()
			_, _ = fmt.Fprintf(errOut, "Password of %s (the web UI login): ", u.Name)
			pw, err := tt.ReadPassword(cmd.InOrStdin())
			_, _ = fmt.Fprintln(errOut)
			if err != nil {
				return fmt.Errorf("read password: %w", err)
			}
			now := time.Now().UTC()
			if err := auth.VerifyPassword(string(pw), u.PasswordHash); err != nil {
				if !errors.Is(err, auth.ErrMismatch) {
					return fmt.Errorf("password check: %w", err)
				}
				detail, _ := json.Marshal(map[string]any{"reason": "wrong password", "uid": os.Getuid()})
				if aerr := st.AppendAudit(ctx, store.AuditEntry{At: now, Actor: recoverActor, Action: "token.recover.denied",
					Target: "user:" + u.Name, Detail: string(detail)}); aerr != nil {
					return fmt.Errorf("wrong password; writing the audit log failed: %w", aerr)
				}
				return errors.New("wrong password: no token created (the attempt is in the audit log)")
			}

			tok, secret, err := auth.NewToken(auth.NewTokenRequest{Name: name, Kind: store.TokenUser, UserID: u.ID, Scopes: recoverScopes}, now)
			if err != nil {
				return err
			}
			detail, _ := json.Marshal(map[string]any{"name": tok.Name, "user": u.Name, "scopes": tok.Scopes, "uid": os.Getuid()})
			if err := st.CreateToken(ctx, tok, store.AuditEntry{At: now, Actor: recoverActor, Action: "token.recover",
				Target: "token:" + tok.ID, Detail: string(detail)}); err != nil {
				return err
			}
			return printRecovered(cmd.OutOrStdout(), cfg.CLICommand, u.Name, tok, secret)
		},
	}
	f := cmd.Flags()
	f.StringVar(&cfgPath, "config", cfgPath, "configuration file (for data_dir)")
	f.StringVar(&user, "user", "admin", "the admin user whose password is checked")
	f.StringVar(&name, "name", "recovered", "name of the new token")
	return cmd
}

// printRecovered shows the new token once; cli starts the CLI where the
// server runs (cli_command).
func printRecovered(w io.Writer, cli, user string, tok store.Token, secret string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "New token %s (ID %s) for %s, scopes: %s.\n", printable(tok.Name), tok.ID, printable(user), strings.Join(tok.Scopes, ", "))
	fmt.Fprintf(&b, "Shown only now and stored nowhere in clear: write it down now, in a password manager.\n\n")
	fmt.Fprintf(&b, "  Admin token:     %s\n\n", secret)
	fmt.Fprintf(&b, "For the CLI: run `%s login` and paste it.\n\n", cli)
	fmt.Fprintf(&b, "Older tokens stay valid. List them with `%s tokens list`, and revoke\n", cli)
	fmt.Fprintf(&b, "the ones that are lost or exposed with `%s tokens revoke ID`.\n", cli)
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}
