package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func newHostsIngestTokenCmd() *cobra.Command {
	var output string
	var asHeader bool
	cmd := &cobra.Command{
		Use:   "ingest-token NAME",
		Short: "Create the token an upload host sends its snapshots with",
		Long: "Creates a new ingest token for an upload host (--mode upload). It can only upload\n" +
			"snapshots for this host. Any previous ingest token of the host stops working.\n\n" +
			"The token is written to --output (created with mode 0600; an existing file is not\n" +
			"overwritten). Without --output it is printed, but only on a terminal. With\n" +
			"--as-header the file holds the line \"Authorization: Bearer <token>\" for curl -H @FILE,\n" +
			"which keeps the token out of process arguments (visible to every local user).",
		Example: "  provenum hosts ingest-token db-01 --as-header --output db-01.header\n" +
			"  # copy it to db-01 as /etc/provenum/ingest.header (root:root 0600), then as root:\n" +
			"  provenum-collect | gzip | curl --fail-with-body --retry 5 -H @/etc/provenum/ingest.header \\\n" +
			"    -H 'Content-Type: application/json' -H 'Content-Encoding: gzip' --data-binary @- https://provenum.example/api/v1/snapshots",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if asHeader && output == "" {
				return errors.New("--as-header needs --output FILE")
			}
			if output == "" && !isTerminal(cmd.OutOrStdout()) {
				return errors.New("stdout is not a terminal: write the token to a file with --output FILE")
			}
			var f *os.File
			if output != "" {
				var err error
				// Created before the token exists, so a bad path costs no token.
				if f, err = os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err != nil {
					return fmt.Errorf("token file: %w", err)
				}
				defer func() { _ = f.Close() }()
			}
			c, err := loadClient(cmd)
			if err != nil {
				return removeOnError(f, err)
			}
			res, err := c.IngestToken(cmd.Context(), args[0])
			if err != nil {
				return removeOnError(f, err)
			}
			out := cmd.OutOrStdout()
			if f == nil {
				fmt.Fprintln(out, res.Secret)
				fmt.Fprintln(out, "Shown only this once. Store it on the host as root:root 0600.")
				return nil
			}
			line := res.Secret
			if asHeader {
				line = "Authorization: Bearer " + res.Secret
			}
			if _, err := fmt.Fprintln(f, line); err != nil {
				return fmt.Errorf("token file: %w", err)
			}
			if err := f.Close(); err != nil {
				return fmt.Errorf("token file: %w", err)
			}
			fmt.Fprintf(out, "Ingest token for %s written to %s (0600). Copy it to the host as root:root 0600, then delete this copy.\n", args[0], output)
			return nil
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "write the token to this new file (mode 0600)")
	cmd.Flags().BoolVar(&asHeader, "as-header", false, "write it as an HTTP header line for curl -H @FILE (needs --output)")
	return cmd
}

// removeOnError removes the prepared token file when no token was written.
func removeOnError(f *os.File, err error) error {
	if f != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}
	return err
}
