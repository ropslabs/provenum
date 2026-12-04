package main

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/scan"
)

func newScanCmd() *cobra.Command {
	var noWait bool
	poll := 500 * time.Millisecond
	cmd := &cobra.Command{
		Use:   "scan [HOST…]",
		Short: "Collect from hosts now (all hosts if none are named)",
		Long: "Asks the server to run provenum-collect on the hosts over SSH and waits for the\n" +
			"result. Hosts without a confirmed host key are skipped with the reason. Exits\n" +
			"with an error if any host failed.",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			job, err := c.StartScan(cmd.Context(), args)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if len(job.Hosts) == 0 {
				fmt.Fprintln(out, "No hosts to scan.")
				return nil
			}
			if noWait {
				fmt.Fprintf(out, "Scan %s started for %d hosts.\n", job.ID, len(job.Hosts))
				return nil
			}
			reported := map[string]bool{}
			for {
				for _, h := range job.Hosts {
					if reported[h.Name] || h.Status == scan.StatusQueued || h.Status == scan.StatusRunning {
						continue
					}
					reported[h.Name] = true
					switch h.Status {
					case scan.StatusOK:
						fmt.Fprintf(out, "ok       %s (%.1fs, %s)\n", h.Name, float64(h.Duration)/1000, changes(h.Changes))
					default:
						fmt.Fprintf(out, "%-8s %s: %s\n", h.Status, h.Name, h.Error)
					}
				}
				if job.Done {
					break
				}
				select {
				case <-cmd.Context().Done():
					return fmt.Errorf("stopped waiting; the scan continues on the server (id %s)", job.ID)
				case <-time.After(poll):
				}
				if job, err = c.Scan(cmd.Context(), job.ID); err != nil {
					return err
				}
			}
			counts := map[string]int{}
			for _, h := range job.Hosts {
				counts[h.Status]++
			}
			fmt.Fprintf(out, "%d ok, %d failed, %d skipped.\n", counts[scan.StatusOK], counts[scan.StatusFailed], counts[scan.StatusSkipped])
			if counts[scan.StatusFailed] > 0 {
				return fmt.Errorf("%d of %d hosts failed", counts[scan.StatusFailed], len(job.Hosts))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "start the scan and return")
	return cmd
}

func changes(n int) string {
	switch n {
	case 0:
		return "no changes"
	case 1:
		return "1 change"
	}
	return fmt.Sprintf("%d changes", n)
}
