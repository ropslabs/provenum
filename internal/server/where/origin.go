package where

import (
	"context"
	"fmt"
	"strings"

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
		p.Origin, p.OriginBasis = org.Origin, org.Basis
	}
	return p
}

// notDebian says why a source's packages are not assessed when none of
// them is Debian's: "not from Debian, not assessed: from nginx (version
// marker ~bookworm)"; "" when one is.
func notDebian(ps []Package) string {
	if len(ps) == 0 {
		return ""
	}
	var from []string
	for _, p := range ps {
		if p.Origin == "" {
			return ""
		}
		f := "from " + p.Origin + " (" + p.OriginBasis + ")"
		if !strings.Contains(strings.Join(from, "\x00"), f) {
			from = append(from, f)
		}
	}
	return "not from Debian, not assessed: " + strings.Join(from, ", ")
}
