package match

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Packages not from Debian (ADR 0015, section 2). PostgreSQL from PGDG,
// nginx from nginx.org, PHP from deb.sury.org or Docker from Docker's
// repository have versions that are not Debian's: comparing them with the
// tracker's fixed versions can say "fixed" where Debian's data does not
// apply. Such a package is "not from Debian, not assessed": it gets no
// finding.
//
// The decision rests on the version, never on the apt lists alone: a
// company mirror of Debian may publish its own Origin, and taking that as
// "not from Debian" would hide every finding of its hosts. A package is not
// from Debian when
//
//   - its version carries the marker of another repository (pgdg,
//     debsuryorg, nodesource, ~debian.12~bookworm, a ~bookworm suffix), or
//   - its source version is newer than Debian's newest version of the
//     source in the release (the tracker's repository versions), it carries
//     no Debian stable update marker (+deb12u3, ~deb12u1: stable and
//     security updates always do), and no Debian list of the host offers
//     exactly that version (the tracker can lag behind bookworm-security).
//
// Debian's backports (~bpo12) are an origin of their own, "Debian backports
// (no security support)": Debian's, but neither covered by the release's
// data nor by Debian's security support. They are not assessed either. The
// backports lists have the Origin "Debian Backports" (checked 2026-12-15),
// and their versions can carry an update marker of the next release
// (curl 8.14.1-2+deb13u2~bpo13+1, systemd 254.26-1~bpo12+1).
//
// Kernel packages are left out: the running kernel is matched on its own
// (kernel.go), and their source versions (linux-signed-amd64 6.1.192+3)
// are not the tracker's (linux 6.1.192-3).
//
// The apt lists only name the repository: the Origin of the lists that hold
// the installed version (its Release file; never the URI, which can carry
// credentials). Without them, a known marker names it, otherwise "another
// repository". Checked on 2026-12-15 against the Packages and Release files
// of apt.postgresql.org (Origin apt.postgresql.org, 17.12-1.pgdg12+1),
// nginx.org (Origin nginx, 1.31.9-1~bookworm), packages.sury.org (Origin
// deb.sury.org, 8.2.36-5+debsuryorg12.1+1; earlier 8.2.20-1+0~20240607.43
// +debian12~1.gbp…), download.docker.com (Origin Docker,
// 5:29.9.3-1~debian.12~bookworm) and deb.nodesource.com (22.9.0-1nodesource1).
//
// Ubuntu hosts (ADR 0012) follow the same rules with Ubuntu's data, which
// names no repository versions: a version newer than Ubuntu's cannot be
// told, so the markers and the lists decide. Checked on 2026-12-19 for
// noble: download.docker.com (5:29.9.3-1~ubuntu.24.04~noble), nginx.org
// (1.30.9-1~noble), apt.postgresql.org (17.12-1.pgdg24.04+1), the
// ondrej/php PPA (Origin LP-PPA-ondrej-php, 8.3.37-2+ubuntu24.04.1+deb.sury.org+1),
// deb.nodesource.com (now 22.24.0-ns6.3.11, on Debian too) and Launchpad
// PPAs in general (~ppa1). No version in noble-updates or noble-security
// (main, universe) has one of these markers; several have Debian's update
// markers (0.1.7-1+deb13u1build0.24.04.1), which on Ubuntu say nothing.

// Origin says where an installed package comes from when it is not the
// release's own.
type Origin struct {
	Kind  string // store.OriginOther or store.OriginBackports
	Name  string // the repository, e.g. "nginx", "apt.postgresql.org"
	Basis string // how it was told, e.g. "version marker ~bookworm"
}

// OtherRepository names a repository that no list or marker names.
const OtherRepository = "another repository"

// Backports names Debian's backports (~bpo12).
const Backports = "Debian backports (no security support)"

// backportsMarker is the marker of Debian's backports.
var backportsMarker = regexp.MustCompile(`~bpo[0-9]+`)

var (
	// Debian's stable and security updates: +deb12u3, ~deb12u1.
	debianUpdate = regexp.MustCompile(`[+~]deb[0-9]+u[0-9]+`)
	// Markers of other repositories, in the version's Debian revision.
	markers = []struct {
		re   *regexp.Regexp
		name string
	}{
		{regexp.MustCompile(`pgdg`), "apt.postgresql.org"},
		{regexp.MustCompile(`debsuryorg|\+0~[0-9]{8}\.[0-9]+\+debian[0-9]+~1\.gbp|\+deb\.sury\.org`), "deb.sury.org"},
		{regexp.MustCompile(`nodesource|^ns[0-9]+\.[0-9]`), "deb.nodesource.com"},
		{regexp.MustCompile(`~(debian\.[0-9]+|ubuntu\.[0-9]+\.[0-9]+)~`), "download.docker.com"},
		// nginx.org and many vendors: 1.31.9-1~bookworm, 1.30.9-1~noble.
		{regexp.MustCompile(`[~+](buster|bullseye|bookworm|trixie|forky|duke|bionic|focal|jammy|noble|oracular|plucky|questing|resolute)[0-9.+]*$`), ""},
		// Launchpad PPAs: the list names the PPA.
		{regexp.MustCompile(`~ppa[0-9]*`), ""},
	}
)

// marker returns the marker of another repository in a version: its text
// and the repository it names ("" if the marker names none).
func marker(version string) (text, name string, ok bool) {
	rev, found := debianRevision(version)
	if !found {
		return "", "", false
	}
	for _, m := range markers {
		if t := m.re.FindString(rev); t != "" {
			return t, m.name, true
		}
	}
	return "", "", false
}

// debianRevision returns a Debian version's revision: what follows its
// last hyphen; false when it has none.
func debianRevision(version string) (string, bool) {
	i := strings.LastIndexByte(version, '-')
	if i < 0 {
		return "", false
	}
	return version[i+1:], true
}

// origins decides the origin of installed binary packages.
type origins struct {
	distro Distro
	apt    *Apt // nil: no lists (unknown, or a container)
	// listOrigin: list ID -> its Release Origin (Label if none), cleaned.
	listOrigin map[string]string
	// distribution: list ID -> the list is the distribution's: its Origin
	// starts with "Debian", or it holds a version of at least a quarter of
	// the installed packages, and of mirrorMin (a mirror, whatever Origin
	// it publishes; another repository holds a few).
	distribution map[string]bool
	// debian: Debian's newest version of a source in the release, from the
	// tracker; "" when it names none (always for Ubuntu).
	debian func(source string) string
}

// mirrorMin is the fewest installed packages a mirror's lists hold: a
// minimal Debian container has about 90.
const mirrorMin = 20

// newOrigins prepares the decision for a scope with installed packages
// installed (the share a mirror's lists hold is counted against it).
func newOrigins(d Distro, apt *Apt, debian func(source string) string, installed int) origins {
	o := origins{distro: d, apt: apt, debian: debian}
	if apt == nil {
		return o
	}
	o.listOrigin = make(map[string]string, len(apt.Lists))
	o.distribution = make(map[string]bool, len(apt.Lists))
	for _, l := range apt.Lists {
		name := cleanOrigin(l.Origin)
		if name == "" {
			name = cleanOrigin(l.Label)
		}
		o.listOrigin[l.ID] = name
		o.distribution[l.ID] = d.distributionOrigin(name)
	}
	held := map[string]int{} // list ID -> installed packages it has a version of
	for _, vs := range apt.Available {
		seen := map[string]bool{}
		for _, v := range vs {
			for _, id := range v.Lists {
				if !seen[id] {
					seen[id] = true
					held[id]++
				}
			}
		}
	}
	for id, n := range held {
		if n >= mirrorMin && n*4 >= installed {
			o.distribution[id] = true
		}
	}
	return o
}

// cleanOrigin makes a Release Origin fit to show: printable, without the
// dots some repositories lead it with (". nodistro"), at most 64 bytes.
func cleanOrigin(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	s = strings.Trim(s, ". ")
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// debianBackportsOrigin is the Origin of Debian's backports lists: not the
// release's own.
const debianBackportsOrigin = "Debian Backports"

// Kinds of origin.
const (
	originDebian    = iota
	originOther     // not the release's own (another repository, backports): not assessed
	originUncertain // cannot be told: its findings are unconfirmed
)

// of returns the origin of an installed binary package and its kind.
// Uncertain: the installed version is offered only by the lists of another
// repository, without a marker or a version newer than Debian's; Debian's
// data may or may not apply, so its findings are unconfirmed, never fixed.
func (o origins) of(c store.Component) (Origin, int) {
	src := AdvisorySource(c.SourceName)
	if kernelSource(src) {
		return Origin{}, originDebian
	}
	// Before the update markers: backports carry them too
	// (curl 8.14.1-2+deb13u2~bpo13+1 in bookworm-backports, 2026-12-15).
	if t := o.distro.backportsMarker(c.Version); t != "" {
		return Origin{Kind: store.OriginBackports, Name: o.distro.Backports(), Basis: "version marker " + t}, originOther
	}
	if !o.distro.Ubuntu() && (debianUpdate.MatchString(c.Version) || debianUpdate.MatchString(c.SourceVersion)) {
		return Origin{}, originDebian
	}
	other, distribution := o.listed(c)
	name := other
	if name == "" {
		name = OtherRepository
	}
	if text, known, ok := marker(c.Version); ok {
		if other == "" && known != "" {
			name = known
		}
		return Origin{Kind: store.OriginOther, Name: name, Basis: "version marker " + text}, originOther
	}
	if dv := o.debian(src); dv != "" && !distribution {
		// Newer than the tracker knows, and no Debian list offers it.
		installed, okI := parseVersion(c.SourceVersion)
		newest, okD := parseVersion(dv)
		if okI && okD && less(newest, installed) {
			return Origin{Kind: store.OriginOther, Name: name, Basis: "newer than Debian's " + dv}, originOther
		}
	}
	if other != "" && !distribution {
		return Origin{Kind: store.OriginOther, Name: other, Basis: "offered only by its package lists"}, originUncertain
	}
	return Origin{}, originDebian
}

// listed names the repository of the other lists that hold the installed
// version ("" if none does), and whether a list of the distribution
// (Debian's backports aside) holds it too.
func (o origins) listed(c store.Component) (other string, distribution bool) {
	if o.apt == nil {
		return "", false
	}
	var names []string
	for _, v := range o.apt.Available[c.Ref()] {
		if v.Version != c.Version {
			continue
		}
		for _, id := range v.Lists {
			if o.distribution[id] {
				distribution = true
			} else if n := o.listOrigin[id]; n != "" {
				names = append(names, n)
			}
		}
	}
	if len(names) == 0 {
		return "", distribution
	}
	slices.Sort(names)
	return names[0], distribution
}

// splitOrigins removes the binary packages not from Debian from installed
// (by source) and returns them with their origin, by "name:arch", and the
// binary packages whose origin cannot be told, with the reason their
// findings are unconfirmed.
func splitOrigins(o origins, installed map[string][]store.Component) (other map[string]Origin, uncertain map[string]string) {
	newer := " or a version newer than " + o.distro.Name() + "'s"
	if o.distro.Ubuntu() {
		newer = "" // Ubuntu's data names no repository versions
	}
	other, uncertain = map[string]Origin{}, map[string]string{}
	for src, bins := range installed {
		kept := bins[:0:0]
		for _, b := range bins {
			org, kind := o.of(b)
			switch kind {
			case originOther:
				other[b.Ref()] = org
				continue
			case originUncertain:
				uncertain[b.Ref()] = unconfirmedOrigin + b.Name + " " + b.Version + " is offered only by the package lists of " +
					org.Name + ", without a marker" + newer
			}
			kept = append(kept, b)
		}
		if len(kept) == 0 {
			delete(installed, src)
		} else {
			installed[src] = kept
		}
	}
	return other, uncertain
}

// unconfirmedOrigin starts the reason of a finding whose package's origin
// cannot be told.
const unconfirmedOrigin = "origin unknown: "

// notFromDebian returns the sources all of whose installed binaries are
// not from Debian, with a reason naming the repository:
// "packages from nginx (version marker ~bookworm): not from Debian, not
// assessed with Debian's data".
func notFromDebian(d Distro, all map[string][]store.Component, foreign map[string]Origin) map[string]string {
	out := map[string]string{}
	for src, bins := range all {
		var orgs []Origin
		for _, b := range bins {
			org, ok := foreign[b.Ref()]
			if !ok {
				orgs = nil
				break
			}
			orgs = append(orgs, org)
		}
		if len(orgs) > 0 {
			out[src] = OriginReason(d, orgs[0])
		}
	}
	return out
}

// OriginReason says why a package is not assessed.
func OriginReason(d Distro, o Origin) string {
	if o.Kind == store.OriginBackports {
		return "from " + o.Name + " (" + o.Basis + "): not assessed with the release's data"
	}
	return "from " + o.Name + " (" + o.Basis + "): not from " + d.Name() + ", not assessed with " + d.Name() + "'s data"
}

// newestDebian returns Debian's newest version of a source in the release
// from its tracker rows ("" if they name none).
func newestDebian(sr *sourceRows) string {
	if sr == nil {
		return ""
	}
	return sr.debian
}

// newestRepoVersion is the newest of the rows' RepoVersion.
func newestRepoVersion(rows []store.DebianAdvisory) string {
	var best *Version
	for _, r := range rows {
		if v, ok := parseVersion(r.RepoVersion); ok && (best == nil || less(best.v, v)) {
			best = &Version{s: r.RepoVersion, v: v}
		}
	}
	if best == nil {
		return ""
	}
	return best.s
}

// originsOf lists the origins for the store.
func originsOf(scope int64, m map[string]Origin) []store.PackageOrigin {
	out := make([]store.PackageOrigin, 0, len(m))
	for ref, o := range m {
		name, arch, _ := strings.Cut(ref, ":")
		out = append(out, store.PackageOrigin{Scope: scope, Name: name, Arch: arch, Kind: o.Kind, Origin: o.Name, Basis: o.Basis})
	}
	slices.SortFunc(out, func(a, b store.PackageOrigin) int { return strings.Compare(a.Name+":"+a.Arch, b.Name+":"+b.Arch) })
	return out
}
