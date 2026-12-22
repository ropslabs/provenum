package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/config"
	"github.com/ropslabs/provenum/internal/server/secrets"
	"github.com/ropslabs/provenum/internal/server/setup"
)

func newInitCmd() *cobra.Command {
	cfgPath := config.DefaultPath
	var dataDir, keyFile, credsFile, tokenFile, admin, passwordFile, keyMode, serviceUser string
	var askPassword, terminalOnly bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up a new Provenum server: data directory, master key, admin, token, SSH key",
		Long: "Creates the data directory (0700), the database, the server's master key, the\n" +
			"admin user (argon2id), a bootstrap API token and the SSH key the server uses\n" +
			"to reach hosts.\n\n" +
			"The admin password (unless chosen) and the token are written once to a new\n" +
			"file with mode 0600 (--credentials-file, default ~/provenum-init-credentials.txt)\n" +
			"and printed only if standard output is a terminal. The token alone also goes\n" +
			"into its own file with mode 0600 (--token-file, default provenum-init-token.txt\n" +
			"next to the credentials file), for `provenum login < FILE`. --ask-password reads the\n" +
			"password from the terminal without echo instead of generating one.\n\n" +
			"Master key (--master-key auto picks the first that works):\n" +
			"  systemd-encrypted  systemd-creds encrypt → " + "/" + setup.EncryptedCredPath + ",\n" +
			"                     unit drop-in with LoadCredentialEncrypted= (root, systemd ≥ 250)\n" +
			"  systemd            /" + setup.PlainCredPath + " (0600 root), drop-in with LoadCredential=\n" +
			"  file               " + secrets.DefaultKeyFile + " (root:<service group> 0640 as root,\n" +
			"                     0600 otherwise; --master-key-file), never in the data directory\n\n" +
			"Run it as root with --service-user provenum on a server, or as yourself with\n" +
			"--data-dir and --master-key-file for a development setup. It refuses to run\n" +
			"twice on the same data, and never replaces an existing master key.\n\n" +
			"--terminal-only (default from PROVENUM_INIT_TERMINAL_ONLY, set in the Docker\n" +
			"image) writes no credentials or token file: the password and the token are\n" +
			"shown once on the terminal and stored nowhere in clear. It refuses to run\n" +
			"when standard output is not a terminal.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd, cfgPath)
			if err != nil {
				return err
			}
			for _, o := range []struct {
				flag string
				val  string
				dst  *string
			}{{"--data-dir", dataDir, &cfg.DataDir}, {"--master-key-file", keyFile, &cfg.MasterKeyFile}} {
				if o.val == "" {
					continue
				}
				abs, err := filepath.Abs(o.val)
				if err != nil {
					return fmt.Errorf("%s: %w", o.flag, err)
				}
				*o.dst = abs
			}
			if err := cfg.Validate(); err != nil {
				return fmt.Errorf("configuration: %w", err)
			}
			if terminalOnly {
				if credsFile != "" || tokenFile != "" {
					return errors.New("--terminal-only writes no files: leave out --credentials-file and --token-file")
				}
				// Checked before anything is created: the secrets go
				// nowhere else.
				if !isTerminal(cmd.OutOrStdout()) {
					return errors.New("--terminal-only shows the admin password and token on the terminal only, and standard output is not one: " +
						"run init with a terminal (docker compose run --rm provenum init, without -T)")
				}
			} else if credsFile == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return fmt.Errorf("no home directory for the credentials file; name one with --credentials-file: %w", err)
				}
				credsFile = filepath.Join(home, "provenum-init-credentials.txt")
			} else if credsFile, err = filepath.Abs(credsFile); err != nil {
				return fmt.Errorf("--credentials-file: %w", err)
			}
			switch {
			case terminalOnly: // no files
			case tokenFile == "":
				tokenFile = filepath.Join(filepath.Dir(credsFile), "provenum-init-token.txt")
			default:
				if tokenFile, err = filepath.Abs(tokenFile); err != nil {
					return fmt.Errorf("--token-file: %w", err)
				}
			}
			var password string
			switch {
			case passwordFile != "" && askPassword:
				return errors.New("use either --admin-password-file or --ask-password")
			case passwordFile != "":
				b, err := os.ReadFile(passwordFile)
				if err != nil {
					return fmt.Errorf("--admin-password-file: %w", err)
				}
				password = strings.TrimRight(string(b), "\r\n")
			case askPassword:
				fd := int(os.Stdin.Fd())
				if !term.IsTerminal(fd) {
					return errors.New("--ask-password needs a terminal on standard input; use --admin-password-file in scripts")
				}
				password, err = promptPassword(cmd.ErrOrStderr(), func() ([]byte, error) { return term.ReadPassword(fd) })
				if err != nil {
					return err
				}
			}
			res, err := setup.Init(cmd.Context(), setup.Options{
				DataDir: cfg.DataDir, KeyFile: cfg.MasterKeyFile, CredentialsFile: credsFile, TokenFile: tokenFile,
				AdminName: admin, AdminPassword: password,
				MasterKey: setup.MasterKeyMode(keyMode), ServiceUser: serviceUser,
				Argon2: auth.DefaultArgon2, Sys: setup.HostSystem(),
			})
			if errors.Is(err, setup.ErrAlreadyInitialised) {
				return err
			}
			if err != nil {
				return fmt.Errorf("init: %w", err)
			}
			return printInit(cmd.OutOrStdout(), cfg.DataDir, cfg.CLICommand, res, isTerminal(cmd.OutOrStdout()))
		},
	}
	f := cmd.Flags()
	f.StringVar(&cfgPath, "config", cfgPath, "configuration file (for data_dir and master_key_file)")
	f.StringVar(&dataDir, "data-dir", "", "data directory (overrides the configuration)")
	f.StringVar(&keyFile, "master-key-file", "", "master key file for --master-key file (overrides the configuration; never inside the data directory)")
	f.StringVar(&credsFile, "credentials-file", "", "new file (0600) for the admin password and token (default ~/provenum-init-credentials.txt)")
	f.StringVar(&tokenFile, "token-file", "", "new file (0600) for the admin token alone, for provenum login < FILE (default provenum-init-token.txt next to the credentials file)")
	f.StringVar(&admin, "admin", "admin", "name of the admin user")
	f.StringVar(&passwordFile, "admin-password-file", "", "read the admin password from this file instead of generating one")
	f.BoolVar(&askPassword, "ask-password", false, "read the admin password from the terminal without echo instead of generating one")
	f.StringVar(&keyMode, "master-key", string(setup.KeyAuto), "where to store the master key: auto, systemd-encrypted, systemd, file")
	f.StringVar(&serviceUser, "service-user", "", "when run as root: the user the server runs as, which gets the data directory")
	f.BoolVar(&terminalOnly, "terminal-only", false, "show the password and token on the terminal only, write no credentials or token file (default from PROVENUM_INIT_TERMINAL_ONLY)")
	cmd.PreRunE = func(cmd *cobra.Command, _ []string) error {
		if cmd.Flags().Changed("terminal-only") {
			return nil
		}
		if v := os.Getenv("PROVENUM_INIT_TERMINAL_ONLY"); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("PROVENUM_INIT_TERMINAL_ONLY: %w", err)
			}
			terminalOnly = b
		}
		return nil
	}
	return cmd
}

// promptPassword asks for the admin password twice; read reads one line
// without echo.
func promptPassword(w io.Writer, read func() ([]byte, error)) (string, error) {
	ask := func(prompt string) (string, error) {
		_, _ = fmt.Fprint(w, prompt)
		b, err := read()
		_, _ = fmt.Fprintln(w)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return string(b), nil
	}
	pw, err := ask(fmt.Sprintf("Admin password (at least %d characters): ", auth.MinPasswordLen))
	if err != nil {
		return "", err
	}
	if len(pw) < auth.MinPasswordLen {
		return "", fmt.Errorf("password must be at least %d characters", auth.MinPasswordLen)
	}
	again, err := ask("Repeat the password: ")
	if err != nil {
		return "", err
	}
	if again != pw {
		return "", errors.New("the passwords do not match")
	}
	return pw, nil
}

// isTerminal reports whether w is a terminal; secrets are printed only there,
// never into pipes, files or logs.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// printInit reports what init made. cli starts the CLI where the server
// runs (cli_command), for the login and ssh-key commands it names.
func printInit(w io.Writer, dataDir, cli string, r setup.Result, showSecrets bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Provenum is initialised.\n\n")
	fmt.Fprintf(&b, "  Data directory:  %s\n", dataDir)
	fmt.Fprintf(&b, "  Master key:      %s (%s)\n", r.MasterKeyLocation, r.MasterKey)
	if r.DropIn != "" {
		fmt.Fprintf(&b, "  Unit drop-in:    %s\n", r.DropIn)
		fmt.Fprintf(&b, "                   run `systemctl daemon-reload` before starting provenum.service\n")
	}
	fmt.Fprintf(&b, "                   back it up separately from the data directory: without it the\n")
	fmt.Fprintf(&b, "                   stored secrets (SSH key) cannot be opened (docs/server.md, Backup)\n")
	fmt.Fprintf(&b, "\n  Admin user:      %s\n", r.AdminName)
	what := "admin token"
	if r.GeneratedPassword != "" {
		what = "generated admin password and admin token"
	}
	if r.CredentialsFile != "" {
		fmt.Fprintf(&b, "  Credentials:     %s (0600)\n", r.CredentialsFile)
		fmt.Fprintf(&b, "                   holds the %s: write them down now, in a\n", what)
		fmt.Fprintf(&b, "                   password manager, then delete the file\n")
	} else {
		fmt.Fprintf(&b, "  Credentials:     the %s below are shown only now\n", what)
		fmt.Fprintf(&b, "                   and stored nowhere in clear: write both down now, in a password manager\n")
	}
	if r.GeneratedPassword != "" {
		fmt.Fprintf(&b, "  Password:        for the web UI: log in as %s\n", r.AdminName)
	} else {
		fmt.Fprintf(&b, "  Password:        the one you chose, for the web UI: log in as %s\n", r.AdminName)
	}
	if r.TokenFile != "" {
		fmt.Fprintf(&b, "  Token:           for the CLI, also in %s (0600):\n", r.TokenFile)
		fmt.Fprintf(&b, "                   run `%s login --server URL < FILE`, then delete the file\n", cli)
	} else {
		fmt.Fprintf(&b, "  Token:           for the CLI: run `%s login` and paste it\n", cli)
	}
	fmt.Fprintf(&b, "                   (token scopes: %s)\n", strings.Join(r.TokenScopes, ", "))
	if showSecrets {
		fmt.Fprintf(&b, "\nShown because this is a terminal:\n\n")
		if r.GeneratedPassword != "" {
			fmt.Fprintf(&b, "  Admin password:  %s\n", r.GeneratedPassword)
		}
		fmt.Fprintf(&b, "  Admin token:     %s\n", r.Token)
	}
	fmt.Fprintf(&b, "\nSSH installed mode: add this line to ~provenum-collect/.ssh/authorized_keys on each host\n")
	fmt.Fprintf(&b, "(the Ansible role provenum_target does this):\n\n  %s\n", r.AuthorizedKeys)
	fmt.Fprintf(&b, "\nShown again at any time by `%s ssh-key`.\n", cli)
	_, err := io.WriteString(w, b.String())
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}
