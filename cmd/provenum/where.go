package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/where"
)

func newWhereCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "where QUERY [VERSION | RANGE]",
		Short: "Where does it run, am I affected? Search hosts and containers",
		Long: "Search every host and container by package, image, unit or process name, by image\n" +
			"reference or digest, or by CVE. Each match says where (host, container), what matched,\n" +
			"the version, whether it is in use and whether a fix is available. For a CVE each host\n" +
			"and container gets one state: affected (fix installable, not installable, no fix yet),\n" +
			"fixed, fixed but restart needed, not affected per Debian, unconfirmed or unknown.\n" +
			"Hosts without a match are counted; hosts that cannot be told are named, never counted\n" +
			"as clean. * and ? are wildcards. With a version, installed versions are compared with it;\n" +
			"with a range (operators <, <=, >, >=, =, bounds separated by a comma; quote it for the\n" +
			"shell) each match says whether its version is in it. Packages compare by Debian's rules,\n" +
			"versions an image declares (PHP_VERSION, NODE_VERSION, JAVA_VERSION, …) by upstream's.",
		Example: "  provenum where php\n" +
			"  provenum where openssl 3.0.15\n" +
			"  provenum where php '<8.3.11'\n" +
			"  provenum where java '>=21,<21.0.6'\n" +
			"  provenum where 'nginx:1.27*'\n" +
			"  provenum where CVE-2024-4577",
		Args: cobra.RangeArgs(1, 5),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := loadClient(cmd)
			if err != nil {
				return err
			}
			r, err := c.Where(cmd.Context(), strings.Join(args, " "))
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSONTo(cmd.OutOrStdout(), r)
			}
			printWhere(cmd.OutOrStdout(), r)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}

func printWhere(out io.Writer, r api.WhereResponse) {
	p := func(format string, a ...any) { fmt.Fprintf(out, format, a...) }
	if c := r.CVE; c != nil {
		head := c.ID
		if c.KEV != nil {
			head += " · in CISA KEV since " + c.KEV.DateAdded
			if c.KEV.Ransomware {
				head += " (used by ransomware)"
			}
		}
		if c.EPSS != nil {
			head += fmt.Sprintf(" · EPSS %.2f", c.EPSS.Score)
		}
		p("%s\n", printable(head))
		if r.Answer != nil {
			p("%s\n", printable(r.Answer.Text))
		}
		for _, n := range c.NotListed {
			p("%s.\n", printable(n))
		}
		for _, d := range c.Debian {
			line := "  Debian " + d.Release + " " + d.Source + ": " + d.Status
			switch {
			case d.Status == "resolved" && d.FixedVersion == "0":
				line += " (never affected)"
			case d.FixedVersion != "":
				line += ", fixed in " + d.FixedVersion
			}
			p("%s\n", printable(line))
		}
		for _, u := range c.Ubuntu {
			line := "  Ubuntu " + u.Release
			if u.Pro {
				line += " Pro"
			}
			line += " " + u.Source + ": "
			if u.FixedVersion != "" {
				line += "fixed in " + u.FixedVersion
			} else {
				line += "no fix yet"
			}
			if u.Priority != "" {
				line += " (priority " + u.Priority + ")"
			}
			p("%s\n", printable(line))
		}
		for _, rel := range c.UbuntuKernel {
			p("%s\n", printable("  Ubuntu "+rel+" kernel: listed, by kernel variant"))
		}
		p("\n")
	}
	hosts := map[string]bool{}
	for _, m := range r.Matches {
		hosts[m.Host] = true
	}
	if r.Range != nil {
		p("%s\n", printable(r.Range.Text))
	}
	p("%s: %d %s on %d %s · not installed on %d %s · unknown on %d\n", printable(r.Query), len(r.Matches),
		plural(len(r.Matches), "match", "matches"), len(hosts), plural(len(hosts), "host", "hosts"),
		r.NotInstalled, plural(r.NotInstalled, "host", "hosts"), unknownCount(r.Unknown))
	last := ""
	for _, m := range r.Matches {
		loc := m.Host
		if m.Container != "" {
			loc += " / container " + m.Container
			if m.Image != "" && m.What != where.WhatImage {
				loc += " (" + m.Image + ")"
			}
		}
		if loc != last {
			p("\n%s\n", printable(loc))
			last = loc
		}
		p("  %s\n", printable(whereLine(m, &r)))
		for _, d := range whereDetails(m) {
			p("      %s\n", printable(d))
		}
	}
	for _, g := range r.Declared {
		p("\n%s declared in images (not assessed; %s):\n", printable(g.Name), printable(declaredSources(g)))
		for _, m := range g.Matches {
			p("  %s / container %s (%s): %s\n", printable(m.Host), printable(m.Container), printable(m.Image), printable(whereLine(m, nil)))
			for _, d := range whereDetails(m) {
				p("      %s\n", printable(d))
			}
		}
	}
	if len(r.Unknown) > 0 {
		p("\nUnknown (never counted as not installed or not affected):\n")
		for _, u := range r.Unknown {
			p("  %s: %s\n", printable(u.Reason), printable(listUpTo(u.Where, 5)))
		}
	}
	p("\nLimits:\n")
	for _, l := range r.Limits {
		p("  - %s\n", printable(l))
	}
}

// whereLine is a match's first line; r, when given, is the search it
// belongs to (a range search marks matches without a version).
func whereLine(m where.Match, r *api.WhereResponse) string {
	var b strings.Builder
	switch {
	case m.State != "":
		b.WriteString(m.Name + " " + m.Version)
		if bins := packageNames(m); bins != m.Name {
			b.WriteString(" (" + bins + ")")
		}
		b.WriteString(originOf(m) + ": " + m.State)
		return b.String()
	case m.What == where.WhatPackage:
		b.WriteString(m.Name + " " + m.Version)
		if bins := packageNames(m); bins != m.Name {
			b.WriteString(" (" + bins + ")")
		}
		b.WriteString(originOf(m))
	case m.What == where.WhatDeclared:
		b.WriteString(m.Name + " " + m.Version + " (declared by the image)")
	default:
		b.WriteString(m.What + " " + m.Name)
	}
	if m.Compare != "" {
		b.WriteString("  [" + m.Compare + " searched version]")
	}
	switch {
	case m.InRange != nil && *m.InRange:
		b.WriteString("  [in range]")
	case m.InRange != nil:
		b.WriteString("  [outside the range]")
	case r != nil && r.Range != nil:
		b.WriteString("  [version not known]")
	}
	return b.String()
}

// declaredSources names the CVE's sources a declared product stands for,
// with the distributions whose data names them: "Debian's php8.2",
// "Debian's and Ubuntu's php8.3".
func declaredSources(g where.DeclaredGroup) string {
	srcs := strings.Join(g.Sources, ", ")
	if len(g.From) == 0 {
		return srcs
	}
	return strings.Join(g.From, "'s and ") + "'s " + srcs
}

// originOf names the repositories of a match's packages not from Debian:
// " from nginx" ("php8.2 8.2.36-5+debsuryorg12.1+1 from deb.sury.org").
func originOf(m where.Match) string {
	var from []string
	for _, p := range m.Packages {
		if p.Origin != "" && !slices.Contains(from, p.Origin) {
			from = append(from, p.Origin)
		}
	}
	if len(from) == 0 {
		return ""
	}
	return " from " + strings.Join(from, ", ")
}

// packageNames lists the binary packages of a package match.
func packageNames(m where.Match) string {
	names := make([]string, 0, len(m.Packages))
	for _, p := range m.Packages {
		names = append(names, p.Name)
	}
	return listUpTo(names, 4)
}

func whereDetails(m where.Match) []string {
	var out []string
	if m.State != "" && m.Detail != "" {
		out = append(out, m.Detail)
	}
	switch m.InUse {
	case where.UseYes:
		if len(m.UsedBy) > 0 {
			out = append(out, "in use: "+listUpTo(m.UsedBy, 5))
		} else {
			out = append(out, "in use: "+m.UseNote)
		}
	case where.UseNo:
		out = append(out, m.UseNote)
	case where.UseUnknown:
		out = append(out, "use unknown: "+m.UseNote)
	}
	if m.Fix != "" {
		out = append(out, m.Fix)
	}
	if m.State == "" && m.Detail != "" {
		out = append(out, m.Detail)
	}
	if m.Basis != "" {
		out = append(out, m.Basis)
	}
	for _, a := range m.Actions {
		out = append(out, fmt.Sprintf("%s → P%d %s: provenum actions show %s", a.For, a.Priority, a.Title, a.ID))
	}
	return out
}

func unknownCount(gs []where.UnknownGroup) int {
	n := 0
	for _, g := range gs {
		n += len(g.Where)
	}
	return n
}

// listUpTo lists up to n items and counts the rest.
func listUpTo(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:n], ", ") + fmt.Sprintf(" and %d more", len(items)-n)
}
