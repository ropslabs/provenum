package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/api"
)

func newTokensCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tokens",
		Short: "List and revoke API tokens (admin scope); recover an admin token on the server",
	}
	cmd.AddCommand(newTokensListCmd(), newTokensRevokeCmd(), newTokensRecoverCmd(osTerm{}))
	return cmd
}

func newTokensListCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the API tokens, without their secrets",
		Long: "Lists every API token with its ID, name, kind, scopes, dates and status, never\n" +
			"its secret or a part of it (--json has the API's hint). The token the CLI uses is\n" +
			"marked with *.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			toks, err := c.Tokens(cmd.Context())
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), map[string]any{"tokens": toks})
			}
			who, err := c.WhoAmI(cmd.Context())
			if err != nil {
				return err
			}
			return printTokens(cmd.OutOrStdout(), toks, who.Token.ID)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func printTokens(out io.Writer, toks []api.TokenInfo, mine string) error {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\tID\tNAME\tKIND\tSCOPES\tCREATED\tLAST USED\tSTATUS")
	day := func(t *time.Time) string {
		if t == nil {
			return "-"
		}
		return t.Local().Format(time.DateOnly)
	}
	for _, t := range toks {
		mark := ""
		if t.ID == mine {
			mark = "*"
		}
		status := "active"
		switch {
		case t.RevokedAt != nil:
			status = "revoked " + day(t.RevokedAt)
		case t.ExpiresAt != nil && !t.ExpiresAt.After(time.Now()):
			status = "expired " + day(t.ExpiresAt)
		case t.ExpiresAt != nil:
			status = "expires " + day(t.ExpiresAt)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", mark, printable(t.ID), printable(t.Name), printable(t.Kind),
			printable(strings.Join(t.Scopes, ",")), day(&t.CreatedAt), day(t.LastUsedAt), status)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if mine != "" {
		fmt.Fprintln(out, "\n(*: the token this CLI uses)")
	}
	return nil
}

func newTokensRevokeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "revoke ID",
		Short: "Revoke an API token; it stops working at once",
		Long: "Revokes the token with this ID (from `provenum tokens list`). The revocation is\n" +
			"written to the audit log. Revoking the token the CLI itself uses leaves the CLI\n" +
			"without a working token until it logs in with another one.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			who, err := c.WhoAmI(cmd.Context())
			if err != nil {
				return err
			}
			if err := c.RevokeToken(cmd.Context(), args[0]); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Revoked token %s.\n", printable(args[0]))
			if args[0] == who.Token.ID {
				fmt.Fprintln(out, "It was the token this CLI uses: the CLI has no working token now. Log in with another one (provenum login).")
			}
			return nil
		},
	}
	return cmd
}
