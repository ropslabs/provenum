package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/declared"
	"github.com/ropslabs/provenum/internal/server/store"
)

func newContainersCmd() *cobra.Command {
	var host string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "containers [--host NAME]",
		Short: "List the containers and their images",
		Long: "Lists the containers of every active host by image: where each runs (host, compose\n" +
			"project and service), its base OS from its own os-release and that release's support,\n" +
			"what it holds (packages, those not from the distribution by origin) and where its\n" +
			"open findings stand, with its container alert. A container whose packages are not\n" +
			"assessed says why: its findings are unknown, not absent.",
		Example: "  provenum containers\n" +
			"  provenum containers --host web-01\n" +
			"  provenum containers show web-01 app",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			list, err := c.Containers(cmd.Context(), host)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), list)
			}
			printContainers(cmd.OutOrStdout(), list)
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "", "only the containers of this host")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	cmd.AddCommand(newContainerShowCmd())
	return cmd
}

func newContainerShowCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "show HOST CONTAINER",
		Short:   "Show one container: image, base OS, and its open findings per source package",
		Example: "  provenum containers show web-01 app",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			d, err := c.Container(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), d)
			}
			printContainer(cmd.OutOrStdout(), d)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func printContainers(out io.Writer, list []api.ContainerItem) {
	if len(list) == 0 {
		fmt.Fprintln(out, "No containers.")
		return
	}
	image := "\x00"
	for _, c := range list {
		if key := c.Image + "\x00" + c.ImageID; key != image {
			image = key
			n, running := 0, 0
			for _, o := range list {
				if o.Image == c.Image && o.ImageID == c.ImageID {
					n++
					if o.Running {
						running++
					}
				}
			}
			fmt.Fprintf(out, "%s  %s · %d %s, %d running\n", printable(c.Image), shortID(c.ImageID), n, plural(n, "container", "containers"), running)
		}
		fmt.Fprintf(out, "  %s/%s  %s", printable(c.Host), printable(c.Name), printable(c.State))
		if c.ComposeProject != "" {
			fmt.Fprintf(out, " · compose %s/%s", printable(c.ComposeProject), printable(c.ComposeService))
		}
		fmt.Fprintln(out)
		fmt.Fprintf(out, "    %s\n", containerFacts(c, true))
		if len(c.Declared) > 0 {
			fmt.Fprintf(out, "    declares %s\n", declaredText(c.Declared))
		}
		for _, a := range c.Actions {
			fmt.Fprintf(out, "    P%d  %s · %s\n", a.Priority, printable(a.Title), a.ID)
		}
		if a := c.Alert; a != nil {
			fmt.Fprintf(out, "    P%d  %s\n", a.Priority, printable(a.Title))
		}
	}
}

// containerFacts says in one line what a container runs on and holds:
// "debian 12 (bookworm), supported until 2028-06-30 · 120 packages, 3 not
// from Debian (nginx 3) · 29 advisories open: 27 fixed in Debian".
func containerFacts(c api.ContainerItem, withOS bool) string {
	var parts []string
	if withOS && c.OS != "" {
		parts = append(parts, printable(c.OS)+", "+supportText(c.Support))
	}
	if !c.Collected {
		return strings.Join(append(parts, "packages not collected: "+printable(cmpOr(c.NotAssessed, "unknown"))), " · ")
	}
	pk := fmt.Sprintf("%d %s", c.Packages, plural(c.Packages, "package", "packages"))
	if n := originCount(c.Origins); n > 0 {
		var os []string
		for _, o := range c.Origins {
			os = append(os, fmt.Sprintf("%s %d", printable(o.Origin), o.Packages))
		}
		pk += fmt.Sprintf(", %d not from the distribution (%s)", n, strings.Join(os, ", "))
	}
	parts = append(parts, pk)
	switch {
	case c.NotAssessed != "":
		parts = append(parts, "not assessed: "+printable(c.NotAssessed))
	case c.Advisories == 0 && c.Unconfirmed == 0:
		parts = append(parts, "no open finding")
	default:
		f := fmt.Sprintf("%d %s open: %d fixed in %s (pull or rebuild the image)", c.Advisories, plural(c.Advisories, "advisory", "advisories"), c.Fixed,
			distribution(c))
		if c.Unconfirmed > 0 {
			f += fmt.Sprintf(", %d unconfirmed", c.Unconfirmed)
		}
		parts = append(parts, f)
	}
	return strings.Join(parts, " · ")
}

// distribution names the distribution whose data matches a container's
// packages (Debian, Ubuntu), as the server gives it.
func distribution(c api.ContainerItem) string {
	return printable(cmpOr(c.Distribution, "the distribution"))
}

func originCount(os []api.OriginCount) int {
	n := 0
	for _, o := range os {
		n += o.Packages
	}
	return n
}

func printContainer(out io.Writer, d api.ContainerDetail) {
	c := d.ContainerItem
	fmt.Fprintf(out, "%s/%s  %s  %s\n", printable(c.Host), printable(c.Name), printable(c.State), c.ID)
	fmt.Fprintf(out, "  image   %s  %s\n", printable(c.Image), shortID(c.ImageID))
	for _, dg := range c.RepoDigests {
		fmt.Fprintf(out, "          %s\n", printable(dg))
	}
	if c.ComposeProject != "" {
		fmt.Fprintf(out, "  compose %s/%s\n", printable(c.ComposeProject), printable(c.ComposeService))
	}
	if c.Support != nil {
		fmt.Fprintf(out, "  base OS %s, %s\n", printable(c.OS), supportText(c.Support))
		if c.Support.Reason != "" {
			fmt.Fprintf(out, "          %s\n", printable(c.Support.Reason))
		}
	}
	fmt.Fprintf(out, "  holds   %s\n", containerFacts(c, false))
	if len(c.Declared) > 0 {
		fmt.Fprintf(out, "  declares %s\n          (versions the image declares, not confirmed by the distributor: no advisory is matched against them)\n",
			declaredText(c.Declared))
	}
	for _, a := range c.Actions {
		fmt.Fprintf(out, "\nP%d  %s\n    %s · provenum actions show %s\n", a.Priority, printable(a.Title), printable(a.Effect), a.ID)
	}
	if a := c.Alert; a != nil {
		fmt.Fprintf(out, "\nP%d  %s\n    %s\n", a.Priority, printable(a.Title), printable(strings.Join(a.Why, " · ")))
	}
	if len(d.Sources) > 0 {
		fmt.Fprintf(out, "\nOpen findings by source package (evidence: provenum where SOURCE):\n")
		for _, s := range d.Sources {
			line := fmt.Sprintf("  %-24s %s: %d %s", printable(s.Source), printable(s.Ecosystem), s.Advisories, plural(s.Advisories, "advisory", "advisories"))
			if s.Fixed > 0 {
				line += fmt.Sprintf(", %d fixed in %s", s.Fixed, distribution(c))
			}
			if s.Unconfirmed > 0 {
				line += fmt.Sprintf(", %d unconfirmed", s.Unconfirmed)
			}
			fmt.Fprintln(out, line)
		}
	}
	fmt.Fprintf(out, "\nPackages: provenum hosts packages %s --container %s\n", printable(c.Host), printable(c.Name))
}

// declaredText lists the versions an image declares: "java jdk-21.0.5+11
// (JAVA_VERSION), tomcat 10.1.34 (TOMCAT_VERSION)".
func declaredText(ds []declared.Decl) string {
	parts := make([]string, 0, len(ds))
	for _, d := range ds {
		parts = append(parts, printable(d.Product+" "+d.Version+" ("+d.Source+")"))
	}
	return strings.Join(parts, ", ")
}

// supportText: "supported until 2028-06-30", "support ends 2027-03-01",
// "support ended 2026-08-31", "support unknown".
func supportText(s *store.OSSupport) string {
	if s == nil {
		return "support unknown"
	}
	switch s.Status {
	case store.SupportSupported:
		if s.Ends != "" {
			return "supported until " + s.Ends
		}
		return "supported"
	case store.SupportEnding:
		return "support ends " + s.Ends
	case store.SupportEnded:
		return "support ended " + s.Ends
	case store.SupportExtended:
		return "extended support until " + s.Ends
	}
	return "support unknown"
}

func shortID(id string) string {
	if len(id) > 19 {
		return id[:19] + "…"
	}
	return id
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
