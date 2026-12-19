package where

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// originIndex holds the packages not from Debian (ADR 0015, section 2) by
// "hostID\x00scope\x00name:arch".
type originIndex map[string]store.PackageOrigin

// origins loads the origins of the named binary packages.
func (s *search) origins(ctx context.Context, names []string) (originIndex, error) {
	byHost, err := s.st.WherePackageOrigins(ctx, names)
	if err != nil {
		return nil, err
	}
	out := originIndex{}
	for h, list := range byHost {
		for _, o := range list {
			out[originKey(h, o.Scope, o.Name, o.Arch)] = o
		}
	}
	return out, nil
}

func originKey(host string, scope int64, name, arch string) string {
	return fmt.Sprintf("%s\x00%d\x00%s:%s", host, scope, name, arch)
}

// pkg describes an installed package, with its origin when it is not
// Debian's.
func (o originIndex) pkg(c store.HostComponent) Package {
	p := Package{Name: c.Name, Version: c.Version}
	if org, ok := o[originKey(c.HostID, c.Scope, c.Name, c.Arch)]; ok {
		p.Origin, p.OriginBasis, p.OriginKind = org.Origin, org.Basis, org.Kind
	}
	return p
}

// notOwn says why a source's packages are not assessed when none of
// them is the release's own, with the state for a CVE: "not from Debian,
// not assessed: from nginx (version marker ~bookworm)", or "Debian
// backports (no security support), not assessed: version marker ~bpo12"
// when all are backports; "" when one is the release's own. from names the
// repositories, for backports how they were told.
func notOwn(d match.Distro, ps []Package) (why, state, from string) {
	if len(ps) == 0 {
		return "", "", ""
	}
	backports := true
	var parts, bases []string
	for _, p := range ps {
		if p.Origin == "" {
			return "", "", ""
		}
		backports = backports && p.OriginKind == store.OriginBackports
		if f := "from " + p.Origin + " (" + p.OriginBasis + ")"; !slices.Contains(parts, f) {
			parts = append(parts, f)
		}
		if !slices.Contains(bases, p.OriginBasis) {
			bases = append(bases, p.OriginBasis)
		}
	}
	from = strings.Join(parts, ", ")
	switch {
	case backports && d.Ubuntu():
		return match.UbuntuBackports + ", not assessed: " + strings.Join(bases, ", "), StateUbuntuBackports, strings.Join(bases, ", ")
	case backports:
		return match.Backports + ", not assessed: " + strings.Join(bases, ", "), StateBackports, strings.Join(bases, ", ")
	case d.Ubuntu():
		return "not from Ubuntu, not assessed: " + from, StateNotUbuntu, from
	}
	return "not from Debian, not assessed: " + from, StateNotDebian, from
}
