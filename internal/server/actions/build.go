package actions

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Input is everything the actions are computed from: the open findings
// and match states of the active hosts, and the exploitation data.
type Input struct {
	Now    time.Time
	Hosts  map[string]store.Host  // active hosts by ID
	Assets map[string]store.Asset // by host ID
	States map[string]store.MatchState
	// Containers: the container workloads of the active hosts, by ID (a
	// container finding's scope).
	Containers map[int64]ContainerInfo
	// Images tell own images from upstream ones (images.own).
	Images ImageRules
	// Ubuntu is what "move to a newer base release" needs (variant
	// ubuntu-pro); nil: not loaded, the releases are not named.
	Ubuntu *UbuntuReleases
	// Previous: the targets of the open image-refresh actions as stored,
	// by host ID and container name (PreviousTargets).
	Previous map[string]PreviousTarget
	Findings []store.Finding // open
	Data     Data
	// Notes are added to the reasons of every vulnerability action: what
	// the priority could not be based on (e.g. "no CISA KEV data yet").
	Notes []string
}

// Build computes the actions (ARCHITECTURE §5.4) from in.Findings.
// Unconfirmed findings create none (ADR 0010); findings of archived hosts
// are not in Input. The service computes the same from findings read one
// at a time (recompute.go); Build feeds it in.Findings.
func Build(in Input) []store.Action {
	byGroup := map[store.Group]map[string][]store.Finding{}
	var groups []store.Group
	hostLevel := map[string][]rated{}
	for _, f := range in.Findings {
		if !actionable(in, f) {
			continue
		}
		g := store.Group{Ecosystem: f.Ecosystem, Source: f.Source}
		if byGroup[g] == nil {
			byGroup[g] = map[string][]store.Finding{}
			groups = append(groups, g)
		}
		byGroup[g][f.HostID] = append(byGroup[g][f.HostID], f)
		if hostLevelFinding(f) {
			hostLevel[f.HostID] = append(hostLevel[f.HostID], rate(f, in.Data))
		}
	}
	var out []store.Action
	for _, g := range groups {
		u := newUpgrade(g)
		for _, id := range slices.Sorted(maps.Keys(byGroup[g])) {
			u.host(id, rateAll(byGroup[g][id], in.Data))
		}
		if a, ok := u.action(in); ok {
			out = append(out, a)
		}
	}
	hostIDs := activeHosts(in)
	for id := range hostLevel {
		if !slices.Contains(hostIDs, id) {
			hostIDs = append(hostIDs, id)
		}
	}
	slices.Sort(hostIDs)
	for _, id := range hostIDs {
		out = append(out, hostActions(in, id, hostLevel[id])...)
	}
	out = append(out, migrations(in, hostIDs)...)
	out = append(out, imageActions(in, partsOf(in, Causes{}))...)
	sortActions(out)
	return out
}

// actionable: an open, confirmed finding of an active host's own packages
// (scope 0).
func actionable(in Input, f store.Finding) bool {
	if f.Unconfirmed != "" || !store.FindingOpen(f.State) || f.Scope != 0 {
		return false
	}
	_, ok := in.Hosts[f.HostID]
	return ok
}

// hostLevelFinding: what the actions of a host read (store.FindingQuery
// HostLevel): a fix waiting for a restart or a reboot, or a published fix
// that is not installable.
func hostLevelFinding(f store.Finding) bool {
	return len(f.Restart) > 0 || f.Reboot || f.State == store.FindingFixPublished
}

func rateAll(fs []store.Finding, d Data) []rated {
	out := make([]rated, 0, len(fs))
	for _, f := range fs {
		out = append(out, rate(f, d))
	}
	return out
}

// activeHosts are the active hosts with a match state, sorted.
func activeHosts(in Input) []string {
	var ids []string
	for id := range in.States {
		if _, ok := in.Hosts[id]; ok {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// hostActions are a host's service-restart, host-reboot and apt-sources
// actions, from its host-level findings (hostLevelFinding) and match state.
func hostActions(in Input, id string, rs []rated) []store.Action {
	var out []store.Action
	if a, ok := restart(in, id, rs); ok {
		out = append(out, a)
	}
	if a, ok := reboot(in, id, rs); ok {
		out = append(out, a)
	}
	return append(out, aptSources(in, id, rs)...)
}

func sortActions(out []store.Action) {
	slices.SortFunc(out, func(a, b store.Action) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(b.InUse, a.InUse),
			cmp.Compare(len(b.Targets), len(a.Targets)), strings.Compare(a.Key, b.Key))
	})
}

// upgradable: what a package upgrade closes. Fixes already installed that
// wait for a restart or a reboot are other actions.
func upgradable(f store.Finding) bool {
	return f.State == store.FindingFixAvailable && !f.Reboot && len(f.Restart) == 0
}

// upgrade builds one package-upgrade per ecosystem and source package
// (decided 2026-12-07) from the group's findings, one host at a time; its
// targets are the hosts where apt offers a fix. It keeps per host only the
// target, and per advisory only what the reasons need, so a group on many
// hosts (the kernel) needs little memory.
type upgrade struct {
	g         store.Group
	a         store.Action
	hosts     []string
	closes    map[string]bool
	kev       map[string]bool // closed advisories in CISA KEV
	open      map[string]bool
	notClosed map[string]string // advisory -> why
	impact    []string
	kernel    bool
	reasons   reasonAcc
}

func newUpgrade(g store.Group) *upgrade {
	return &upgrade{g: g, a: store.Action{Key: UpgradeKey(g), Kind: store.ActionPackageUpgrade, Priority: P3},
		closes: map[string]bool{}, kev: map[string]bool{}, open: map[string]bool{}, notClosed: map[string]string{}}
}

// UpgradeKey is the key of a group's package-upgrade action.
func UpgradeKey(g store.Group) string {
	return store.ActionPackageUpgrade + ":" + g.Ecosystem + ":" + g.Source
}

// host adds the group's actionable findings on one host.
func (u *upgrade) host(id string, rs []rated) {
	if !slices.ContainsFunc(rs, func(r rated) bool { return upgradable(r.f) }) {
		return
	}
	u.hosts = append(u.hosts, id)
	t := store.ActionTarget{HostID: id, Priority: P3}
	inUse := false
	for _, r := range rs {
		f := r.f
		if f.Reboot || len(f.Restart) > 0 {
			continue
		}
		u.open[f.Advisory] = true
		if !upgradable(f) {
			if _, ok := u.notClosed[f.Advisory]; !ok {
				u.notClosed[f.Advisory] = notClosedWhy(f)
			}
			continue
		}
		u.closes[f.Advisory] = true
		if r.kev {
			u.kev[f.Advisory] = true
		}
		u.reasons.add(r)
		t.Findings = append(t.Findings, f.ID)
		t.Priority = min(t.Priority, r.p)
		inUse = inUse || r.f.Usage.InUse == store.UsageYes || r.f.Usage.Privileged == store.UsageYes
		for _, b := range f.Binaries {
			// fix_available: every binary without the fix has a candidate
			// with it; one whose candidate is what is installed (the
			// running kernel image) is not upgraded.
			if b.Candidate == "" || b.Candidate == b.Version {
				continue
			}
			p := store.PackageUpgrade{Name: b.Name, Arch: b.Arch, From: b.Version, To: b.Candidate}
			if !slices.Contains(t.Packages, p) {
				t.Packages = append(t.Packages, p)
			}
		}
		if slices.Contains(f.Usage.By, store.UsageRunningKernel) {
			u.kernel = true
		} else {
			for _, by := range f.Usage.By {
				if !slices.Contains(u.impact, by) {
					u.impact = append(u.impact, by)
				}
			}
		}
	}
	slices.SortFunc(t.Packages, func(a, b store.PackageUpgrade) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Arch, b.Arch))
	})
	for _, p := range t.Packages {
		d := fmt.Sprintf("%s %s → %s", p.Name, p.From, p.To)
		if !slices.Contains(t.Detail, d) {
			t.Detail = append(t.Detail, d) // one line for all architectures
		}
	}
	if inUse {
		u.a.InUse++
	}
	u.a.Priority = min(u.a.Priority, t.Priority)
	u.a.Targets = append(u.a.Targets, t)
}

// action returns the package-upgrade, if a host has a fix to install.
func (u *upgrade) action(in Input) (store.Action, bool) {
	if len(u.hosts) == 0 {
		return store.Action{}, false
	}
	a := u.a
	sortTargets(in, a.Targets)
	for adv := range u.closes {
		delete(u.notClosed, adv) // closed on another host
	}
	a.Closes, a.Advisories = len(u.closes), len(u.open)
	a.Reasons = u.reasons.reasons(a.Priority, len(u.hosts))
	a.NotClosed = notClosedReasons(u.notClosed)
	a.Reasons = append(a.Reasons, in.Notes...)
	slices.Sort(u.impact)
	switch {
	case u.kernel:
		a.Impact = []string{"reboot needed after the upgrade"}
	case len(u.impact) > 0:
		a.Impact = []string{"restart after the upgrade: " + list(u.impact)}
	}
	// Several hosts: the release tells apart the actions of one source
	// package on two releases.
	where := hostLabel(in, u.hosts[0])
	if len(u.hosts) > 1 {
		where = fmt.Sprintf("%d %s hosts", len(u.hosts), ecosystemLabel(u.g.Ecosystem))
	}
	a.Title = fmt.Sprintf("Upgrade %s · %s", u.g.Source, where)
	a.Effect = closesLabel(a.Closes, a.Advisories, u.open)
	if n := len(u.kev); n > 0 {
		a.Effect += fmt.Sprintf(", %d known exploited", n)
	}
	return a, true
}

// notClosedWhy says why an open advisory is not closed by the upgrade.
func notClosedWhy(f store.Finding) string {
	switch f.State {
	case store.FindingAffected:
		return "no fix in " + distribution(f.Ecosystem) + " yet"
	case store.FindingFixPublished:
		if len(f.Reasons) > 0 {
			return "fix not installable: " + f.Reasons[0]
		}
		return "fix not installable from the configured package sources"
	}
	return f.State
}

// notClosedReasons counts the advisories the upgrade does not close, per
// cause, most first: "2 CVEs: no fix in Debian yet" (Action.NotClosed).
// Levels 0 to 2 name no single advisory (ADR 0014).
func notClosedReasons(m map[string]string) []string {
	byWhy := map[string][]string{}
	for a, why := range m {
		byWhy[why] = append(byWhy[why], a)
	}
	whys := slices.Collect(maps.Keys(byWhy))
	slices.SortFunc(whys, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(byWhy[b]), len(byWhy[a])), strings.Compare(a, b))
	})
	var out, rest []string
	for i, why := range whys {
		if i >= 3 {
			rest = append(rest, byWhy[why]...)
			continue
		}
		advs := byWhy[why]
		out = append(out, fmt.Sprintf("%d %s: %s", len(advs), advisoryNoun(advs), why))
	}
	if len(rest) > 0 {
		out = append(out, fmt.Sprintf("%d more %s for other reasons", len(rest), advisoryNoun(rest)))
	}
	return out
}

// advisoryNoun names a count of the advisories ids: "CVE"/"CVEs" when all
// are CVEs, else "advisory"/"advisories".
func advisoryNoun(ids []string) string {
	cve := !slices.ContainsFunc(ids, func(id string) bool { return !strings.HasPrefix(id, "CVE-") })
	switch {
	case cve && len(ids) == 1:
		return "CVE"
	case cve:
		return "CVEs"
	case len(ids) == 1:
		return "advisory"
	}
	return "advisories"
}

// topReasons explains an action's priority by the findings that have it:
// per advisory its basis, and how it is used on the targets.
func topReasons(rs []rated, p, hosts int) []string {
	var acc reasonAcc
	for _, r := range rs {
		acc.add(r)
	}
	return acc.reasons(p, hosts)
}

// reasonAcc keeps, per priority and advisory, what topReasons says: the
// basis, the distinct uses and on how many hosts. An advisory is counted
// once per finding; the findings of one group on one host are one per
// advisory.
type reasonAcc struct {
	byP [P3 + 1]map[string]*advReason
	// unit names what is counted: "hosts" when empty, "containers" for
	// image actions.
	unit string
}

type advReason struct {
	basis  []string
	uses   []string
	hosts  int
	weight float64
}

func (acc *reasonAcc) add(r rated) { acc.addN(r, 1) }

// addN adds a finding's advisory as found on n hosts (or containers).
func (acc *reasonAcc) addN(r rated, n int) {
	m := acc.byP[r.p]
	if m == nil {
		m = map[string]*advReason{}
		acc.byP[r.p] = m
	}
	a, ok := m[r.f.Advisory]
	if !ok {
		basis := r.basis
		if r.brief != nil {
			basis = r.brief
		}
		a = &advReason{basis: basis, weight: r.weight}
		m[r.f.Advisory] = a
	}
	a.hosts += n
	if r.shown != "" && !slices.Contains(a.uses, r.shown) {
		a.uses = append(a.uses, r.shown)
	}
}

// reasons explains priority p by the bases of the advisories that have it,
// up to three, the strongest first (KEV, then the highest EPSS score), then
// the most advisories: "2 CVEs: in CISA KEV since
// 2026-10-26 (490 of 490 hosts)", then how they are used. Levels 0 and 1
// name no single advisory (ADR 0014); the evidence does.
func (acc *reasonAcc) reasons(p, hosts int) []string {
	type group struct {
		basis      string
		ids        []string
		minH, maxH int
		uses       []string
		weight     float64
	}
	byBasis := map[string]*group{}
	for id, a := range acc.byP[p] {
		key := strings.Join(a.basis, "; ")
		g := byBasis[key]
		if g == nil {
			g = &group{basis: key, minH: a.hosts, maxH: a.hosts}
			byBasis[key] = g
		}
		g.ids = append(g.ids, id)
		g.minH, g.maxH, g.weight = min(g.minH, a.hosts), max(g.maxH, a.hosts), max(g.weight, a.weight)
		for _, u := range a.uses {
			if !slices.Contains(g.uses, u) {
				g.uses = append(g.uses, u)
			}
		}
	}
	groups := slices.Collect(maps.Values(byBasis))
	slices.SortFunc(groups, func(a, b *group) int {
		return cmp.Or(cmp.Compare(b.weight, a.weight), cmp.Compare(len(b.ids), len(a.ids)), cmp.Compare(b.maxH, a.maxH),
			strings.Compare(a.basis, b.basis))
	})
	var out []string
	add := func(line string) {
		if !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	var rest []string
	for i, g := range groups {
		if i >= 3 {
			rest = append(rest, g.ids...)
			continue
		}
		why := g.basis
		if len(g.ids) > 1 {
			why = fmt.Sprintf("%d %s: %s", len(g.ids), advisoryNoun(g.ids), why)
		}
		unit := cmp.Or(acc.unit, "hosts")
		switch {
		case hosts <= 1:
		case g.minH == g.maxH:
			why += fmt.Sprintf(" (%d of %d %s)", g.maxH, hosts, unit)
		default:
			why += fmt.Sprintf(" (%d to %d of %d %s)", g.minH, g.maxH, hosts, unit)
		}
		add(why)
		slices.Sort(g.uses)
		if len(g.uses) <= 2 {
			for _, u := range g.uses {
				add(u)
			}
		} else {
			add(fmt.Sprintf("use differs between %s (%d cases)", cmp.Or(acc.unit, "hosts"), len(g.uses)))
		}
	}
	if len(rest) > 0 {
		add(fmt.Sprintf("and %d more %s at P%d", len(rest), advisoryNoun(rest), p))
	}
	return out
}

// restart: one service-restart per host. It has the priority of the
// findings that wait for it (a KEV fix not restarted is P0); restarts
// without a finding are P3 (decided 2026-12-07), unless the version a
// target loaded is not known: its security relevance is unknown, and it is
// P2, never lowered to P3 (the restart gap, ADR 0010).
func restart(in Input, hostID string, rs []rated) (store.Action, bool) {
	pending := in.States[hostID].Pending
	var waiting []rated
	targets := map[string][]string{} // unit/process -> advisories
	for _, r := range rs {
		if len(r.f.Restart) == 0 {
			continue
		}
		waiting = append(waiting, r)
		for _, t := range r.f.Restart {
			if !slices.Contains(targets[t], r.f.Advisory) {
				targets[t] = append(targets[t], r.f.Advisory)
			}
		}
	}
	if len(waiting) == 0 && len(pending.Restarts) == 0 {
		return store.Action{}, false
	}
	a := store.Action{Key: store.ActionServiceRestart + ":" + hostID, Kind: store.ActionServiceRestart, Priority: P3, InUse: 1}
	t := store.ActionTarget{HostID: hostID, Priority: P3}
	var names []string
	for _, pr := range pending.Restarts {
		if _, ok := targets[pr.Target]; !ok {
			targets[pr.Target] = nil
		}
	}
	for name := range targets {
		names = append(names, name)
	}
	slices.Sort(names)
	pkgs := map[string][]string{}
	unknown := map[string]bool{} // targets whose loaded version is not known
	var unknownPkgs []string     // "libssl3:amd64 (why)"
	for _, pr := range pending.Restarts {
		pkgs[pr.Target] = pr.Packages
		for _, u := range pr.Unknown {
			unknown[pr.Target] = true
			if e := u.Package + " (" + u.Reason + ")"; !slices.Contains(unknownPkgs, e) {
				unknownPkgs = append(unknownPkgs, e)
			}
		}
	}
	slices.Sort(unknownPkgs)
	for _, name := range names {
		d := name
		if p := pkgs[name]; len(p) > 0 {
			d += ": replaced files of " + list(p)
		}
		switch advs := targets[name]; {
		case len(advs) > 0:
			d += fmt.Sprintf(" (%d %s)", len(advs), advisoryNoun(advs)) // level 2: counts (ADR 0014)
		case unknown[name]:
			d += " (security relevance unknown)"
		default:
			d += " (no open finding)"
		}
		t.Detail = append(t.Detail, d)
	}
	for _, r := range waiting {
		t.Findings = append(t.Findings, r.f.ID)
		t.Priority = min(t.Priority, r.p)
	}
	unknownReason := ""
	if len(unknownPkgs) > 0 {
		t.Priority = min(t.Priority, P2)
		unknownReason = "restart needed, security relevance unknown: version loaded not known for " + list(unknownPkgs) +
			"; not lowered to P3"
	}
	a.Priority, a.Targets = t.Priority, []store.ActionTarget{t}
	switch {
	case len(waiting) > 0:
		a.Reasons = topReasons(waiting, a.Priority, 1)
		if len(a.Reasons) == 0 && unknownReason != "" {
			a.Reasons = []string{unknownReason} // the findings are below P2
		}
		a.Reasons = append(a.Reasons, in.Notes...)
	case unknownReason != "":
		a.Reasons = []string{unknownReason}
	default:
		a.Reasons = []string{"no open finding waits for it: replaced files are still loaded (P3)"}
	}
	a.Impact = []string{"restart: " + list(names)}
	a.Title = fmt.Sprintf("Restart %s · %s", list(names), hostLabel(in, hostID))
	a.Effect = "still uses replaced files"
	if advs := advisoriesOf(waiting); len(advs) > 0 {
		a.Effect = fmt.Sprintf("activates installed fixes for %d %s", len(advs), advisoryNoun(advs))
	}
	return a, true
}

// reboot: one host-reboot per host, for a fixed kernel installed but not
// running (with the findings' priority), or another pending reboot (P3).
func reboot(in Input, hostID string, rs []rated) (store.Action, bool) {
	pending := in.States[hostID].Pending
	var waiting []rated
	for _, r := range rs {
		if r.f.Reboot {
			waiting = append(waiting, r)
		}
	}
	if len(waiting) == 0 && pending.Reboot == "" {
		return store.Action{}, false
	}
	a := store.Action{Key: store.ActionHostReboot + ":" + hostID, Kind: store.ActionHostReboot, Priority: P3, InUse: 1,
		Impact: []string{"reboot"}}
	t := store.ActionTarget{HostID: hostID, Priority: P3}
	why := pending.Reboot
	for _, r := range waiting {
		t.Findings = append(t.Findings, r.f.ID)
		t.Priority = min(t.Priority, r.p)
		if len(r.f.Reasons) > 0 && !slices.Contains(t.Detail, r.f.Reasons[0]) {
			t.Detail = append(t.Detail, r.f.Reasons[0])
			why = strings.TrimSuffix(r.f.Reasons[0], ": reboot needed")
		}
	}
	if len(waiting) == 0 {
		t.Detail = []string{pending.Reboot}
	}
	if lp := in.States[hostID].Kernel.Livepatches; len(lp) > 0 {
		// A live patch does not replace the reboot: what it covers is not
		// checked (ADR 0010, decided 2026-12-19).
		t.Detail = append(t.Detail, "Livepatch active, coverage not checked ("+strings.Join(lp, ", ")+")")
	}
	a.Priority, a.Targets = t.Priority, []store.ActionTarget{t}
	if len(waiting) > 0 {
		a.Reasons = append(topReasons(waiting, a.Priority, 1), in.Notes...)
	} else {
		a.Reasons = []string{"no open finding waits for it: " + pending.Reboot + " (P3)"}
	}
	a.Title = "Reboot · " + hostLabel(in, hostID)
	a.Effect = why
	if advs := advisoriesOf(waiting); len(advs) > 0 {
		a.Effect = fmt.Sprintf("activates installed fixes for %d %s", len(advs), advisoryNoun(advs))
	}
	return a, true
}

// migrations: one os-migration per OS release whose support has ended
// (P1) or ends within 90 days (P2).
func migrations(in Input, hostIDs []string) []store.Action {
	byKey := map[string]*store.Action{}
	var keys []string
	hosts := map[string][]string{}
	for _, id := range hostIDs {
		sup := in.States[id].OSSupport
		if sup.Status != store.SupportEnded && sup.Status != store.SupportEnding {
			continue
		}
		asset := in.Assets[id]
		key := store.ActionOSMigration + ":" + asset.OSID + ":" + asset.OSVersionID
		a, ok := byKey[key]
		if !ok {
			a = &store.Action{Key: key, Kind: store.ActionOSMigration, Priority: P3}
			byKey[key] = a
			keys = append(keys, key)
		}
		p := P2
		if sup.Status == store.SupportEnded {
			p = P1
		}
		a.Priority = min(a.Priority, p)
		a.Targets = append(a.Targets, store.ActionTarget{HostID: id, Priority: p, Detail: []string{sup.Reason}})
		if !slices.Contains(a.Reasons, sup.Reason) {
			a.Reasons = append(a.Reasons, sup.Reason)
		}
		hosts[key] = append(hosts[key], id)
	}
	out := make([]store.Action, 0, len(keys))
	for _, key := range keys {
		a := byKey[key]
		sortTargets(in, a.Targets)
		ids := hosts[key]
		name := in.Assets[ids[0]].OSPrettyName
		if name == "" {
			name = in.Assets[ids[0]].OSID + " " + in.Assets[ids[0]].OSVersionID
		}
		if a.Priority == P1 {
			a.Reasons = append(a.Reasons, "distribution support has ended: no more security updates (P1)")
			a.Title = fmt.Sprintf("Migrate off %s · %s", name, hostsLabel(in, ids))
			a.Effect = "support has ended"
		} else {
			a.Reasons = append(a.Reasons, "distribution support ends within 90 days (P2)")
			a.Title = fmt.Sprintf("Plan the migration off %s · %s", name, hostsLabel(in, ids))
			a.Effect = "support ends soon"
		}
		out = append(out, *a)
	}
	return out
}

// sortTargets orders targets by priority, then by host name.
func sortTargets(in Input, ts []store.ActionTarget) {
	slices.SortFunc(ts, func(a, b store.ActionTarget) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), strings.Compare(hostLabel(in, a.HostID), hostLabel(in, b.HostID)))
	})
}

func hostLabel(in Input, id string) string {
	if h, ok := in.Hosts[id]; ok && h.Name != "" {
		return h.Name
	}
	return id
}

func hostsLabel(in Input, ids []string) string {
	if len(ids) == 1 {
		return hostLabel(in, ids[0])
	}
	return fmt.Sprintf("%d hosts", len(ids))
}

// advisoriesOf are the distinct advisories of rs, sorted.
func advisoriesOf(rs []rated) []string {
	var out []string
	for _, r := range rs {
		if !slices.Contains(out, r.f.Advisory) {
			out = append(out, r.f.Advisory)
		}
	}
	slices.Sort(out)
	return out
}

// ecosystemLabel turns "Debian:bookworm" into "Debian bookworm".
func ecosystemLabel(e string) string { return strings.ReplaceAll(e, ":", " ") }

// closesLabel: "closes 1 CVE", "closes 3 CVEs", "closes 2 of 3 CVEs";
// never an ID (ADR 0014).
func closesLabel(n, m int, open map[string]bool) string {
	noun := advisoryNoun(slices.Collect(maps.Keys(open)))
	if n == m {
		return fmt.Sprintf("closes %d %s", n, noun)
	}
	return fmt.Sprintf("closes %d of %d %s", n, m, noun)
}
