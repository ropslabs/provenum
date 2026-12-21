package actions

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/imageref"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Image actions (ROADMAP M3b PR 7, decided 2026-12-21; they replace the
// container alerts for what an image fixes):
//   - They come from the open, confirmed findings of running containers of
//     active hosts that their distribution has fixed (pull or rebuild the
//     image: container packages are not upgraded in place).
//   - One action per image: image-refresh:<repository>:<tag> for an
//     upstream image (pull it again and recreate its containers),
//     image-rebuild:<repository> for an own image, every tag together
//     (rebuild it in the operator's pipeline). An image is own when its
//     reference matches images.own, or when it has no repository digest
//     (built locally, never pulled or pushed). The reasons say which.
//   - Their targets are containers. A container's priority: in CISA KEV P0
//     (P1 when the distribution rates it unimportant or negligible), on the
//     watchlist at least P1, rated unimportant by the distribution P3,
//     otherwise P2 (rateContainer).
//   - Whether the registry has a newer image is not known before ROADMAP
//     M5: the digests are the ones the hosts report (local image data).
//   - Advisories without a fix in a public image are not closed; those in
//     CISA KEV or on the watchlist stay a container alert ("Mitigate in
//     image …", containers.go).

// ImageRules tell own images from upstream ones (images.own).
type ImageRules struct {
	own []ownImage
}

type ownImage struct {
	pattern string
	p       imageref.Pattern
}

// NewImageRules compiles the patterns of images.own, in the syntax of the
// watchlist's image entries.
func NewImageRules(own []string) ImageRules {
	var r ImageRules
	for _, p := range own {
		r.own = append(r.own, ownImage{pattern: p, p: imageref.Compile(p)})
	}
	return r
}

// image is what an image action is about: its kind, key and name, and why
// the image counts as own or upstream.
type image struct {
	kind, key, name, origin string
	pinned                  bool // the reference names a digest: pulling brings the same image
}

// imageRef is the normalised reference of a container's image, split
// into repository and tag; the short image ID when it has none.
func imageRef(c ContainerInfo) (repo, tag string) {
	ref := imageref.Normalise(c.Image)
	if ref == "" {
		ref = imageref.ShortDigest(c.ImageID)
	}
	return imageref.Split(ref)
}

// imageOf tells which image action a container's image belongs to.
func (r ImageRules) imageOf(c ContainerInfo) image {
	repo, tag := imageRef(c)
	own := ""
	for _, o := range r.own {
		if o.p.Match(c.Image, c.ImageID, c.RepoDigests) {
			own = "own image: matches images.own " + o.pattern
			break
		}
	}
	if own == "" && len(c.RepoDigests) == 0 {
		own = "own image: built locally (no repository digest)"
	}
	if own != "" {
		return image{kind: store.ActionImageRebuild, key: store.ActionImageRebuild + ":" + repo, name: repo, origin: own}
	}
	if tag == "" {
		tag = ":latest"
	}
	return image{kind: store.ActionImageRefresh, key: store.ActionImageRefresh + ":" + repo + tag, name: repo + tag,
		origin: "upstream image (not in images.own)", pinned: strings.HasPrefix(tag, "@")}
}

// digestOf is the image digest a host reports for a container: its
// repository digest when it has one, else its image ID, shortened.
func digestOf(c ContainerInfo) string {
	repo, _ := imageref.Split(imageref.Normalise(c.Image))
	for _, d := range c.RepoDigests {
		if r, dg, ok := strings.Cut(d, "@"); ok && imageref.Normalise(r) == repo {
			return "digest " + imageref.ShortDigest(dg)
		}
	}
	if len(c.RepoDigests) > 0 {
		if _, dg, ok := strings.Cut(c.RepoDigests[0], "@"); ok {
			return "digest " + imageref.ShortDigest(dg)
		}
	}
	if c.ImageID != "" {
		return "image ID " + imageref.ShortDigest(c.ImageID)
	}
	return ""
}

// rateContainer decides the priority of an advisory in a container
// (decided 2026-12-21, M3b PR 7): in CISA KEV P0 (P1 when the
// distribution rates it unimportant or negligible, as on hosts), on the
// watchlist at least P1 (watch is the reason, "" when not watched), rated
// unimportant by the distribution P3, otherwise P2. The use of a package
// in a container is not recorded: an EPSS score is a reason only
// (containers alert only by CISA KEV and the watchlist, decided
// 2026-12-15), and nothing is lowered by use.
func rateContainer(adv, ecosystem, urgency, watch string, d Data) rated {
	r := rated{f: store.Finding{Advisory: adv, Ecosystem: ecosystem, Urgency: urgency}, p: P2}
	urgency = strings.TrimRight(urgency, "*")
	if k, ok := d.KEV[adv]; ok {
		r.p, r.inUse, r.kev, r.weight = P0, true, true, 2
		why := "in CISA KEV since " + k.DateAdded
		if k.Ransomware {
			why += ", known ransomware use"
			r.weight = 3
		}
		r.basis = append(r.basis, why)
		if unimportant(urgency) {
			r.p = P1
			if strings.HasPrefix(ecosystem, "Ubuntu:") {
				r.basis = append(r.basis, KEVNegligibleBasis)
			} else {
				r.basis = append(r.basis, KEVUnimportantBasis)
			}
		}
	} else {
		if e, ok := d.EPSS[adv]; ok {
			r.weight = e.EPSS
			why := epssReason(e.EPSS, d.EPSSDate)
			if d.epssMin() < 1 && e.EPSS >= d.epssMin() && !d.EPSSStale {
				why += ", no alert in a container (use not recorded)"
			}
			r.basis = append(r.basis, why)
		} else if strings.HasPrefix(adv, "CVE-") {
			r.basis = append(r.basis, "no EPSS score")
		}
		switch {
		case unimportant(urgency):
			r.p = P3
			r.basis = append(r.basis, severityName(ecosystem)+": "+urgency+" (capped at P3)")
		case strings.HasPrefix(ecosystem, "Ubuntu:") && urgency == "":
			r.basis = append(r.basis, "no severity from Ubuntu (no priority assigned)")
		case urgency == "", urgency == "not yet assigned":
			r.basis = append(r.basis, "no severity from Debian (urgency not yet assigned)")
		default:
			r.basis = append(r.basis, severityName(ecosystem)+": "+urgency)
		}
	}
	if watch != "" {
		r.basis = append(r.basis, watch)
		r.weight = max(r.weight, watchWeight)
		if r.p > P1 {
			r.p, r.inUse, r.brief = P1, true, []string{watch}
		}
	}
	return r
}

// ExplainContainer gives a container finding's own priority and its
// reasons, with the rules of the image actions (evidence, level 3).
func ExplainContainer(f store.Finding, d Data, c ContainerInfo) (int, []string) {
	watch := ""
	if w := d.Watch.MatchContainer(f, c); len(w) > 0 {
		watch = watchReason(w)
	}
	r := rateContainer(f.Advisory, f.Ecosystem, f.Urgency, watch, d)
	return r.p, append(slices.Clone(r.basis), "in a container: the use of its packages is not recorded")
}

// imageAction collects one image action.
type imageAction struct {
	img     image
	a       store.Action
	advs    map[string]*advCount // the advisories it closes
	hosts   []string
	digests []string
	distros []string
	// updated: its other running containers whose packages were read and
	// have none of its fixes pending; unassessed: those whose packages
	// were not read or not matched (unknown, principle 8).
	updated, unassessed int
}

// advCount is an advisory an image action closes, with its rating and in
// how many of its containers.
type advCount struct {
	r rated
	n int
}

// imageTarget collects one container of an image action.
type imageTarget struct {
	x       *imageAction
	t       store.ActionTarget
	sources []fixedCount // per source package with fixes
	open    int          // advisories without a fix in a public image
	pro     int          // of open: fixed only in Ubuntu Pro
}

// fixedCount counts a container's fixed advisories of one source package.
type fixedCount struct {
	source string // "openssl (Debian bookworm)"
	n      int
	nonCVE bool // one of them is not a CVE ("advisories", not "CVEs")
}

// maxSourceDetail is how many source packages a target's detail names.
const maxSourceDetail = 3

// imageActions makes the image actions of the running containers from the
// groups' parts: first which containers have a fix (they are the targets),
// then what each closes and leaves open.
func imageActions(in Input, parts map[store.Group]*part) []store.Action {
	groups := sortedGroups(parts)
	targets := map[int64]*imageTarget{}
	byKey := map[string]*imageAction{}
	for _, g := range groups {
		for scope, c := range parts[g].containers {
			if len(c.fixed) == 0 || targets[scope] != nil {
				continue
			}
			info, ok := running(in, scope, c.hostID)
			if !ok {
				continue
			}
			img := in.Images.imageOf(info)
			x := byKey[img.key]
			if x == nil {
				x = &imageAction{img: img, a: store.Action{Key: img.key, Kind: img.kind, Priority: P3}, advs: map[string]*advCount{}}
				byKey[img.key] = x
			}
			x.hosts = appendUnique(x.hosts, info.HostID)
			t := &imageTarget{x: x, t: store.ActionTarget{HostID: info.HostID, Container: info.Name, Priority: P3}}
			if dg := digestOf(info); dg != "" {
				t.t.Detail = append(t.t.Detail, dg)
				x.digests = appendUnique(x.digests, dg)
			}
			targets[scope] = t
		}
	}
	progress(in, targets, byKey)
	for _, g := range groups {
		p := parts[g]
		d := match.DistroOfEcosystem(g.Ecosystem)
		source := g.Source + " (" + ecosystemLabel(g.Ecosystem) + ")"
		for scope, n := range p.containerOpen {
			if t := targets[scope]; t != nil {
				t.open += int(n.open)
				t.pro += int(n.pro)
			}
		}
		rates := map[string]*rated{} // an unwatched advisory's rating: the same in every container of the group
		for scope, c := range p.containers {
			t := targets[scope]
			if t == nil || len(c.fixed) == 0 {
				continue
			}
			x := t.x
			x.distros = appendUnique(x.distros, d.Name())
			fc := fixedCount{source: source}
			for _, adv := range c.fixed {
				var r *rated
				if a := c.alert[adv]; a != nil && a.watch != "" {
					rr := rateContainer(adv, g.Ecosystem, p.urgency[adv], a.watch, in.Data)
					r = &rr
				} else if r = rates[adv]; r == nil {
					rr := rateContainer(adv, g.Ecosystem, p.urgency[adv], "", in.Data)
					r = &rr
					rates[adv] = r
				}
				ac := x.advs[adv]
				switch {
				case ac == nil:
					x.advs[adv] = &advCount{r: *r, n: 1}
				case r.p < ac.r.p:
					ac.r = *r
					ac.n++
				default:
					ac.n++
				}
				t.t.Priority = min(t.t.Priority, r.p)
				fc.n++
				fc.nonCVE = fc.nonCVE || !strings.HasPrefix(adv, "CVE-")
			}
			t.sources = append(t.sources, fc)
			t.t.Findings = append(t.t.Findings, c.ids...)
		}
	}
	for _, scope := range slices.Sorted(maps.Keys(targets)) {
		t := targets[scope]
		slices.Sort(t.t.Findings)
		slices.SortFunc(t.sources, func(a, b fixedCount) int { return cmp.Or(cmp.Compare(b.n, a.n), strings.Compare(a.source, b.source)) })
		for i, fc := range t.sources {
			if i == maxSourceDetail {
				t.t.Detail = append(t.t.Detail, fmt.Sprintf("and %d more source packages with fixes", len(t.sources)-i))
				break
			}
			noun := "CVEs"
			switch {
			case fc.nonCVE && fc.n == 1:
				noun = "advisory"
			case fc.nonCVE:
				noun = "advisories"
			case fc.n == 1:
				noun = "CVE"
			}
			t.t.Detail = append(t.t.Detail, fmt.Sprintf("%s: %d %s fixed", fc.source, fc.n, noun))
		}
		t.x.a.Priority = min(t.x.a.Priority, t.t.Priority)
		t.x.a.Targets = append(t.x.a.Targets, t.t)
	}
	out := make([]store.Action, 0, len(byKey))
	for _, key := range slices.Sorted(maps.Keys(byKey)) {
		x := byKey[key]
		var open, pro []int
		for _, scope := range slices.Sorted(maps.Keys(targets)) {
			if t := targets[scope]; t.x == x {
				open, pro = append(open, t.open-t.pro), append(pro, t.pro)
			}
		}
		a := x.action(in)
		a.NotClosed = notClosedCounts(open, pro, strings.Join(x.distros, " and "))
		out = append(out, a)
	}
	return out
}

// progress counts the other running containers of each image action's
// image: a container counts as updated once its packages, read from the
// running container (not the tag it was started from), have none of the
// fixes pending; it then is no target. The action closes when no target
// is left.
func progress(in Input, targets map[int64]*imageTarget, byKey map[string]*imageAction) {
	repos := map[string]bool{}
	for scope := range targets {
		repo, _ := imageRef(in.Containers[scope])
		repos[repo] = true
	}
	for scope, info := range in.Containers {
		if targets[scope] != nil || !info.Running {
			continue
		}
		if repo, _ := imageRef(info); !repos[repo] {
			continue
		}
		if _, ok := in.Hosts[info.HostID]; !ok {
			continue
		}
		x := byKey[in.Images.imageOf(info).key]
		switch {
		case x == nil:
		case info.NotAssessed != "":
			x.unassessed++
		default:
			x.updated++
		}
	}
}

// notClosedCounts says what an image action leaves open in its
// containers, counted per container (the container's page lists them):
// "12 advisories: no fix in Debian yet", "up to 12 advisories per
// container: …" when the containers differ.
func notClosedCounts(open, pro []int, distro string) []string {
	var out []string
	for _, c := range []struct {
		ns  []int
		why string
	}{{open, "no fix in " + distro + " yet"}, {pro, "fix only in Ubuntu Pro (in no public image)"}} {
		hi, lo := slices.Max(c.ns), slices.Min(c.ns)
		noun := "advisories"
		if hi == 1 {
			noun = "advisory"
		}
		switch {
		case hi == 0:
		case len(c.ns) == 1:
			out = append(out, fmt.Sprintf("%d %s: %s", hi, noun, c.why))
		case hi == lo:
			out = append(out, fmt.Sprintf("%d %s in each container: %s", hi, noun, c.why))
		default:
			out = append(out, fmt.Sprintf("up to %d %s per container: %s", hi, noun, c.why))
		}
	}
	return out
}

func (x *imageAction) action(in Input) store.Action {
	a := x.a
	slices.SortFunc(a.Targets, func(p, q store.ActionTarget) int {
		return cmp.Or(cmp.Compare(p.Priority, q.Priority), strings.Compare(hostLabel(in, p.HostID), hostLabel(in, q.HostID)),
			strings.Compare(p.Container, q.Container))
	})
	acc := reasonAcc{unit: "containers"}
	kev := 0
	for _, ac := range x.advs {
		acc.addN(ac.r, ac.n)
		if ac.r.kev {
			kev++
		}
	}
	a.Closes, a.Advisories = len(x.advs), len(x.advs)
	a.Reasons = acc.reasons(a.Priority, len(a.Targets))
	distro := strings.Join(x.distros, " and ")
	switch {
	case x.img.pinned:
		a.Reasons = append(a.Reasons, "fixed in "+distro+"; the containers are pinned to a digest: pulling brings the same image, pin a newer one")
	case x.img.kind == store.ActionImageRefresh:
		a.Reasons = append(a.Reasons, "fixed in "+distro+": pull the image again and recreate the containers (container packages are not upgraded in place); whether the registry has a newer image is not checked yet")
	default:
		a.Reasons = append(a.Reasons, "fixed in "+distro+": rebuild the image on a freshly pulled base image with the packages upgraded, then redeploy; the next scan shows the result")
	}
	a.Reasons = append(a.Reasons, x.img.origin)
	if x.updated > 0 {
		a.Reasons = append(a.Reasons, fmt.Sprintf("%d of %d running containers of %s updated: their packages, read from the running container, have none of these fixes pending; the action closes when every container is",
			x.updated, x.updated+len(a.Targets), x.img.name))
	}
	switch {
	case x.unassessed == 1:
		a.Reasons = append(a.Reasons, "1 running container of "+x.img.name+" not assessed (packages not read or not matched): whether it needs it is unknown")
	case x.unassessed > 1:
		a.Reasons = append(a.Reasons, fmt.Sprintf("%d running containers of %s not assessed (packages not read or not matched): whether they need it is unknown",
			x.unassessed, x.img.name))
	}
	if len(x.digests) > 1 {
		a.Reasons = append(a.Reasons, fmt.Sprintf("its containers run %d digests of %s (local image data)", len(x.digests), x.img.name))
	}
	a.Reasons = append(a.Reasons, in.Notes...)
	verb := "Pull and recreate "
	if x.img.kind == store.ActionImageRebuild {
		verb = "Rebuild "
	}
	a.Title = verb + x.img.name + " · " + containersLabel(in, a.Targets, x.hosts)
	ids := make(map[string]bool, len(x.advs))
	for adv := range x.advs {
		ids[adv] = true
	}
	a.Effect = closesLabel(a.Closes, a.Advisories, ids)
	if kev > 0 {
		a.Effect += fmt.Sprintf(", %d known exploited", kev)
	}
	if x.updated > 0 {
		a.Effect += fmt.Sprintf(" · %d of %d containers updated", x.updated, x.updated+len(a.Targets))
	}
	return a
}

// containersLabel says where an image action's containers run: "web on
// web-01", "3 containers on web-01", "4 containers on 3 hosts".
func containersLabel(in Input, ts []store.ActionTarget, hosts []string) string {
	switch {
	case len(ts) == 1:
		return ts[0].Container + " on " + hostLabel(in, ts[0].HostID)
	case len(hosts) == 1:
		return fmt.Sprintf("%d containers on %s", len(ts), hostLabel(in, hosts[0]))
	}
	return fmt.Sprintf("%d containers on %d hosts", len(ts), len(hosts))
}
