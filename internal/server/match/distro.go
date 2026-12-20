package match

import (
	"regexp"
	"strings"

	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Distro is what differs between the distributions whose hosts Provenum
// matches: Debian with the Debian Security Tracker, Ubuntu with Canonical's
// OSV data (ADR 0012). The zero value is Debian, so that inputs built
// without it (containers, tests) stay Debian's.
type Distro struct {
	ID string // os-release ID: "" or debian, ubuntu
}

// Distributions Provenum matches.
var (
	DistroDebian = Distro{ID: "debian"}
	DistroUbuntu = Distro{ID: "ubuntu"}
)

// DistroOf returns the distribution of an os-release ID, false if Provenum
// does not match it.
func DistroOf(osID string) (Distro, bool) {
	switch osID {
	case "debian":
		return DistroDebian, true
	case "ubuntu":
		return DistroUbuntu, true
	}
	return Distro{}, false
}

// DistroOfEcosystem returns the distribution of a finding's ecosystem
// ("Debian:bookworm", "Ubuntu:24.04").
func DistroOfEcosystem(ecosystem string) Distro {
	if strings.HasPrefix(ecosystem, "Ubuntu:") {
		return DistroUbuntu
	}
	return DistroDebian
}

// Ubuntu reports whether d is Ubuntu.
func (d Distro) Ubuntu() bool { return d.ID == "ubuntu" }

// Name is the distribution's name: Debian, Ubuntu.
func (d Distro) Name() string {
	if d.Ubuntu() {
		return "Ubuntu"
	}
	return "Debian"
}

// Feed is the advisory feed of the distribution.
func (d Distro) Feed() string {
	if d.Ubuntu() {
		return feeds.UbuntuFeed
	}
	return TrackerFeed
}

// DataName names the advisory data in sentences.
func (d Distro) DataName() string {
	if d.Ubuntu() {
		return "Canonical's OSV data"
	}
	return "the Debian Security Tracker"
}

// Release is the asset's release as the advisory data names it: the
// codename for Debian (bookworm), VERSION_ID for Ubuntu (24.04).
func (d Distro) Release(a *store.Asset) string {
	if d.Ubuntu() {
		return a.OSVersionID
	}
	return a.OSCodename
}

// Ecosystem names a release of the distribution for findings:
// "Debian:bookworm", "Ubuntu:24.04".
func (d Distro) Ecosystem(release string) string {
	if d.Ubuntu() {
		return UbuntuEcosystem(release)
	}
	return Ecosystem(release)
}

// UbuntuEcosystem names an Ubuntu release (VERSION_ID) for findings.
func UbuntuEcosystem(release string) string { return "Ubuntu:" + release }

// Backports names the distribution's backports as an origin.
func (d Distro) Backports() string {
	if d.Ubuntu() {
		return UbuntuBackports
	}
	return Backports
}

// UbuntuBackports names Ubuntu's backports (~bpo24.04.1).
const UbuntuBackports = "Ubuntu backports (no security support)"

// Ubuntu's backports carry ~bpo<release> in the Debian revision
// (1.2-1~bpo24.04.1, noble-backports, checked 2026-12-19). The version as a
// whole is not checked: Ubuntu's own rustc in noble-security has ~bpo2 in
// its upstream part (1.83.0+dfsg0ubuntu1~bpo2-0ubuntu0.24.04.1).
var ubuntuBackportsMarker = regexp.MustCompile(`~bpo[0-9]{2}\.[0-9]{2}`)

// backportsMarker returns the backports marker in a version, "" if none.
func (d Distro) backportsMarker(version string) string {
	if !d.Ubuntu() {
		return backportsMarker.FindString(version)
	}
	if rev, ok := debianRevision(version); ok {
		return ubuntuBackportsMarker.FindString(rev)
	}
	return ""
}

// Release file Origins of Ubuntu's own lists (checked 2026-12-19 against
// the InRelease files of archive.ubuntu.com and esm.ubuntu.com): the
// archive, and Ubuntu Pro's esm-infra and esm-apps. Ubuntu's backports
// have the Origin "Ubuntu" too; their versions tell them apart. FIPS
// (UbuntuFIPSUpdates) and PPAs (LP-PPA-…) are not the release's own.
var ubuntuOrigins = map[string]bool{"Ubuntu": true, "UbuntuESM": true, "UbuntuESMApps": true}

// distributionOrigin reports whether a list's Origin (Label if none) is the
// distribution's own.
func (d Distro) distributionOrigin(name string) bool {
	if name == "" {
		return true
	}
	if d.Ubuntu() {
		return ubuntuOrigins[name]
	}
	return strings.HasPrefix(name, "Debian") && name != debianBackportsOrigin
}
