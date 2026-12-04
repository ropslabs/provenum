package main

import (
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

func newHostsPackagesCmd() *cobra.Command {
	var container string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "packages NAME",
		Short: "List the packages of a host, or of one of its containers",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			pkgs, err := c.Packages(cmd.Context(), args[0], container)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), map[string]any{"packages": pkgs})
			}
			if len(pkgs) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No packages known (not scanned yet, or the package collector has not succeeded).")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tARCH\tVERSION\tSOURCE\tSTATUS")
			for _, p := range pkgs {
				src := p.SourceName
				if p.SourceVersion != p.Version {
					src += " " + p.SourceVersion
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.Arch, p.Version, src, p.Status)
			}
			if err := tw.Flush(); err != nil {
				return fmt.Errorf("write: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&container, "container", "", "a container of the host (name or ID prefix)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func newHostsWorkloadsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "workloads NAME",
		Short: "List the systemd units and containers of a host",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			list, err := c.Workloads(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), map[string]any{"workloads": list})
			}
			if len(list) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No workloads known.")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "KIND\tNAME\tSTATE\tPACKAGE / IMAGE\tPACKAGES")
			for _, w := range list {
				what, pkgs := w.Package, ""
				state := w.State
				if w.SubState != "" {
					state += "/" + w.SubState
				}
				if w.Kind == "container" {
					what = w.Image
					pkgs = w.InventoryStatus
					if w.OS != "" {
						pkgs += " (" + w.OS + ")"
					}
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", w.Kind, w.Name, state, what, pkgs)
			}
			if err := tw.Flush(); err != nil {
				return fmt.Errorf("write: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}
