package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/config"
	"github.com/ropslabs/provenum/internal/server/setup"
)

func newInitCmd() *cobra.Command {
	cfgPath := config.DefaultPath
	var dataDir, admin, passwordFile, keyMode, serviceUser string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up a new Provenum server: data directory, master key, admin, token, SSH key",
		Long: "Creates the data directory (0700), the database, the server's master key, the\n" +
			"admin user (argon2id), a bootstrap API token and the SSH key the server uses\n" +
			"to reach hosts. The admin password (unless given), the token and the SSH\n" +
			"public key are printed once.\n\n" +
			"Master key (--master-key auto picks the first that works):\n" +
			"  systemd-encrypted  systemd-creds encrypt → " + "/" + setup.EncryptedCredPath + ",\n" +
			"                     unit drop-in with LoadCredentialEncrypted= (root, systemd ≥ 250)\n" +
			"  systemd            /" + setup.PlainCredPath + " (0600 root), drop-in with LoadCredential=\n" +
			"  file               <data dir>/master.key (0600)\n\n" +
			"Run it as root with --service-user provenum on a server, or as yourself with\n" +
			"--data-dir for a development setup. It refuses to run twice on the same data.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cmd, cfgPath)
			if err != nil {
				return err
			}
			if dataDir != "" {
				abs, err := filepath.Abs(dataDir)
				if err != nil {
					return fmt.Errorf("--data-dir: %w", err)
				}
				cfg.DataDir = abs
			}
			var password string
			if passwordFile != "" {
				b, err := os.ReadFile(passwordFile)
				if err != nil {
					return fmt.Errorf("--admin-password-file: %w", err)
				}
				password = strings.TrimRight(string(b), "\r\n")
			}
			res, err := setup.Init(cmd.Context(), setup.Options{
				DataDir: cfg.DataDir, AdminName: admin, AdminPassword: password,
				MasterKey: setup.MasterKeyMode(keyMode), ServiceUser: serviceUser,
				Argon2: auth.DefaultArgon2, Sys: setup.HostSystem(),
			})
			if errors.Is(err, setup.ErrAlreadyInitialised) {
				return err
			}
			if err != nil {
				return fmt.Errorf("init: %w", err)
			}
			return printInit(cmd.OutOrStdout(), cfg.DataDir, res)
		},
	}
	f := cmd.Flags()
	f.StringVar(&cfgPath, "config", cfgPath, "configuration file (for data_dir)")
	f.StringVar(&dataDir, "data-dir", "", "data directory (overrides the configuration)")
	f.StringVar(&admin, "admin", "admin", "name of the admin user")
	f.StringVar(&passwordFile, "admin-password-file", "", "read the admin password from this file instead of generating one")
	f.StringVar(&keyMode, "master-key", string(setup.KeyAuto), "where to store the master key: auto, systemd-encrypted, systemd, file")
	f.StringVar(&serviceUser, "service-user", "", "when run as root: the user the server runs as, which gets the data directory")
	return cmd
}

func printInit(w io.Writer, dataDir string, r setup.Result) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Provenum is initialised.\n\n")
	fmt.Fprintf(&b, "  Data directory:  %s\n", dataDir)
	fmt.Fprintf(&b, "  Master key:      %s (%s)\n", r.MasterKeyLocation, r.MasterKey)
	if r.DropIn != "" {
		fmt.Fprintf(&b, "  Unit drop-in:    %s\n", r.DropIn)
		fmt.Fprintf(&b, "                   run `systemctl daemon-reload` before starting provenum.service\n")
	}
	if r.MasterKey == setup.KeyFile {
		fmt.Fprintf(&b, "                   back it up separately from the database: without it the stored\n")
		fmt.Fprintf(&b, "                   secrets (SSH key) cannot be opened\n")
	}
	fmt.Fprintf(&b, "\nShown only now. Store these in your password manager:\n\n")
	fmt.Fprintf(&b, "  Admin user:      %s\n", r.AdminName)
	if r.GeneratedPassword != "" {
		fmt.Fprintf(&b, "  Admin password:  %s\n", r.GeneratedPassword)
	}
	fmt.Fprintf(&b, "  Admin token:     %s\n", r.Token)
	fmt.Fprintf(&b, "                   scopes: %s; use it as PROVENUM_TOKEN\n", strings.Join(r.TokenScopes, ", "))
	fmt.Fprintf(&b, "\nSSH installed mode: add this line to ~provenum/.ssh/authorized_keys on each host\n")
	fmt.Fprintf(&b, "(the Ansible role provenum_target does this):\n\n  %s\n", r.AuthorizedKeys)
	_, err := io.WriteString(w, b.String())
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}
