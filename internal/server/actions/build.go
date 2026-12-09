package actions

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Input is everything the actions are computed from: the open findings
// and match states of the active hosts, and the exploitation data.
type Input struct {
	Now      time.Time
	Hosts    map[string]store.Host  // active hosts by ID
	Assets   map[string]store.Asset // by host ID
	States   map[string]store.MatchState
	Findings []store.Finding // open
	Data     Data
	// Notes are added to the reasons of every vulnerability action: what
	// the priority could not be based on (e.g. "no CISA KEV data yet").
	Notes []string
}

// Build computes the actions (ARCHITECTURE §5.4). Unconfirmed findings
// create none (ADR 0010); findings of archived hosts are not in Input.
func Build(in Input) []store.Action {
	byHost := map[string][]rated{}
	var hostIDs []string
	for _, f := range in.Findings {
		if f.Unconfirmed != "" || !store.FindingOpen(f.State) || f.Scope != 0 {
			continue
		}
		if _, ok := in.Hosts[f.HostID]; !ok {
			continue
		}
		if _, ok := byHost[f.HostID]; !ok {
			hostIDs = append(hostIDs, f.HostID)
		}
		byHost[f.HostID] = append(byHost[f.HostID], rate(f, in.Data))
	}
	for id := range in.States {
		if _, ok := in.Hosts[id]; ok && !slices.Contains(hostIDs, id) {
			hostIDs = append(hostIDs, id)
		}
	}
	slices.Sort(hostIDs)

	var out []store.Action
	out = append(out, upgrades(in, hostIDs, byHost)...)
	for _, id := range hostIDs {
		if a, ok := restart(in, id, byHost[id]); ok {
			out = append(out, a)
		}
		if a, ok := reboot(in, id, byHost[id]); ok {
			out = append(out, a)
		}
		out = append(out, aptSources(in, id, byHost[id])...)
	}
	out = append(out, migrations(in, hostIDs)...)
	slices.SortFunc(out, func(a, b store.Action) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(b.InUse, a.InUse),
			cmp.Compare(len(b.Targets), len(a.Targets)), strings.Compare(a.Key, b.Key))
	})
	return out
}

// upgradable: what a package upgrade closes. Fixes already installed that
// wait for a restart or a reboot are other actions.
func upgradable(f store.Finding) bool {
	return f.State == store.FindingFixAvailable && !f.Reboot && len(f.Restart) == 0
}

// upgrades: one package-upgrade per ecosystem and source package (decided
// 2026-12-07); its targets are the hosts where apt offers a fix.
func upgrades(in Input, hostIDs []string, byHost map[string][]rated) []store.Action {
	type group struct {
		ecosystem, source string
		hosts             []string
	}
	groups := map[string]*group{}
	var keys []string
	for _, id := range hostIDs {
		for _, r := range byHost[id] {
			if !upgradable(r.f) {
				continue
			}
			key := store.ActionPackageUpgrade + ":" + r.f.Ecosystem + ":" + r.f.Source
			g, ok := groups[key]
			if !ok {
				g = &group{ecosystem: r.f.Ecosystem, source: r.f.Source}
				groups[key] = g
				keys = append(keys, key)
			}
			if !slices.Contains(g.hosts, id) {
				g.hosts = append(g.hosts, id)
			}
		}
	}
	out := make([]store.Action, 0, len(keys))
	for _, key := range keys {
		g := groups[key]
		a := store.Action{Key: key, Kind: store.ActionPackageUpgrade, Priority: P3}
		var closing []rated
		closes, open := map[string]bool{}, map[string]bool{}
		notClosed := map[string]string{} // advisory -> why
		var impact []string
		kernel := false
		for _, id := range g.hosts {
			t := store.ActionTarget{HostID: id, Priority: P3}
			inUse := false
			for _, r := range byHost[id] {
				f := r.f
				if f.Ecosystem != g.ecosystem || f.Source != g.source || f.Reboot || len(f.Restart) > 0 {
					continue
				}
				open[f.Advisory] = true
				if !upgradable(f) {
					if _, ok := notClosed[f.Advisory]; !ok {
						notClosed[f.Advisory] = notClosedWhy(f)
					}
					continue
				}
				closes[f.Advisory] = true
				closing = append(closing, r)
				t.Findings = append(t.Findings, f.ID)
				t.Priority = min(t.Priority, r.p)
				inUse = inUse || r.f.Usage.InUse == store.UsageYes || r.f.Usage.Privileged == store.UsageYes
				for _, b := range f.Binaries {
					// fix_available: every binary without the fix has a
					// candidate with it; one whose candidate is what is
					// installed (the running kernel image) is not upgraded.
					if b.Candidate == "" || b.Candidate == b.Version {
						continue
					}
					p := store.PackageUpgrade{Name: b.Name, Arch: b.Arch, From: b.Version, To: b.Candidate}
					if !slices.Contains(t.Packages, p) {
						t.Packages = append(t.Packages, p)
					}
				}
				if slices.Contains(f.Usage.By, store.UsageRunningKernel) {
					kernel = true
				} else {
					for _, by := range f.Usage.By {
						if !slices.Contains(impact, by) {
							impact = append(impact, by)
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
				a.InUse++
			}
			a.Priority = min(a.Priority, t.Priority)
			a.Targets = append(a.Targets, t)
		}
		sortTargets(in, a.Targets)
		for adv := range closes {
			delete(notClosed, adv) // closed on another host
		}
		a.Closes, a.Advisories = len(closes), len(open)
		a.Reasons = append(topReasons(closing, a.Priority, len(g.hosts)), notClosedReasons(notClosed)...)
		a.Reasons = append(a.Reasons, in.Notes...)
		slices.Sort(impact)
		switch {
		case kernel:
			a.Impact = []string{"reboot needed after the upgrade"}
		case len(impact) > 0:
			a.Impact = []string{"restart after the upgrade: " + list(impact)}
		}
		a.Title = fmt.Sprintf("Upgrade %s on %s (%s): %s", g.source, hostsLabel(in, g.hosts), ecosystemLabel(g.ecosystem),
			closesLabel(a.Closes, a.Advisories, closes, open))
		out = append(out, a)
	}
	return out
}

// notClosedWhy says why an open advisory is not closed by the upgrade.
func notClosedWhy(f store.Finding) string {
	switch f.State {
	case store.FindingAffected:
		return "no fix in Debian yet"
	case store.FindingFixPublished:
		if len(f.Reasons) > 0 {
			return "fix not installable: " + f.Reasons[0]
		}
		return "fix not installable from the configured package sources"
	}
	return f.State
}

func notClosedReasons(m map[string]string) []string {
	advs := make([]string, 0, len(m))
	for a := range m {
		advs = append(advs, a)
	}
	slices.Sort(advs)
	var out []string
	for i, a := range advs {
		if i == 3 {
			out = append(out, fmt.Sprintf("and %d more advisories not closed by this upgrade", len(advs)-3))
			break
		}
		out = append(out, "not closed: "+a+" ("+m[a]+")")
	}
	return out
}

// topReasons explains an action's priority by the findings that have it:
// per advisory its basis, and how it is used on the targets.
func topReasons(rs []rated, p, hosts int) []string {
	type adv struct {
		basis []string
		uses  []string
		hosts map[string]bool
	}
	advs := map[string]*adv{}
	var ids []string
	for _, r := range rs {
		if r.p != p {
			continue
		}
		a, ok := advs[r.f.Advisory]
		if !ok {
			a = &adv{basis: r.basis, hosts: map[string]bool{}}
			advs[r.f.Advisory] = a
			ids = append(ids, r.f.Advisory)
		}
		a.hosts[r.f.HostID] = true
		if r.use != "" && !slices.Contains(a.uses, r.use) {
			a.uses = append(a.uses, r.use)
		}
	}
	slices.Sort(ids)
	var out []string
	for i, id := range ids {
		if i == 3 {
			out = append(out, fmt.Sprintf("and %d more advisories at P%d", len(ids)-3, p))
			break
		}
		a := advs[id]
		why := id + ": " + strings.Join(a.basis, "; ")
		if hosts > 1 {
			why += fmt.Sprintf(" (%d of %d hosts)", len(a.hosts), hosts)
		}
		out = append(out, why)
		slices.Sort(a.uses)
		for _, u := range a.uses {
			if len(a.uses) <= 2 {
				out = append(out, id+": "+u)
			}
		}
		if len(a.uses) > 2 {
			out = append(out, fmt.Sprintf("%s: use differs between hosts (%d cases)", id, len(a.uses)))
		}
	}
	return out
}

// restart: one service-restart per host. It has the priority of the
// findings that wait for it (a KEV fix not restarted is P0); restarts
// without a finding are P3 (decided 2026-12-07).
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
	for _, pr := range pending.Restarts {
		pkgs[pr.Target] = pr.Packages
	}
	for _, name := range names {
		d := name
		if p := pkgs[name]; len(p) > 0 {
			d += ": replaced files of " + list(p)
		}
		if advs := targets[name]; len(advs) > 0 {
			slices.Sort(advs)
			d += " (" + list(advs) + ")"
		} else {
			d += " (no open finding)"
		}
		t.Detail = append(t.Detail, d)
	}
	for _, r := range waiting {
		t.Findings = append(t.Findings, r.f.ID)
		t.Priority = min(t.Priority, r.p)
	}
	a.Priority, a.Targets = t.Priority, []store.ActionTarget{t}
	if len(waiting) > 0 {
		a.Reasons = append(topReasons(waiting, a.Priority, 1), in.Notes...)
	} else {
		a.Reasons = []string{"no open finding waits for it: replaced files are still loaded (P3)"}
	}
	a.Impact = []string{"restart: " + list(names)}
	a.Title = fmt.Sprintf("Restart %s on %s: still using replaced files", list(names), hostLabel(in, hostID))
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
	a.Priority, a.Targets = t.Priority, []store.ActionTarget{t}
	if len(waiting) > 0 {
		a.Reasons = append(topReasons(waiting, a.Priority, 1), in.Notes...)
	} else {
		a.Reasons = []string{"no open finding waits for it: " + pending.Reboot + " (P3)"}
	}
	a.Title = fmt.Sprintf("Reboot %s: %s", hostLabel(in, hostID), why)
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
			a.Title = fmt.Sprintf("Migrate %s off %s: support has ended", hostsLabel(in, ids), name)
		} else {
			a.Reasons = append(a.Reasons, "distribution support ends within 90 days (P2)")
			a.Title = fmt.Sprintf("Plan the migration of %s off %s: support ends soon", hostsLabel(in, ids), name)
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

// ecosystemLabel turns "Debian:bookworm" into "Debian bookworm".
func ecosystemLabel(e string) string { return strings.ReplaceAll(e, ":", " ") }

// closesLabel: "closes CVE-2099-0001", "closes 3 CVEs", "closes 2 of 3 CVEs".
func closesLabel(n, m int, closes, open map[string]bool) string {
	noun := "CVEs"
	for adv := range open {
		if !strings.HasPrefix(adv, "CVE-") {
			noun = "advisories"
		}
	}
	switch {
	case n == 1 && m == 1:
		for adv := range closes {
			return "closes " + adv
		}
	case n == m:
		return fmt.Sprintf("closes %d %s", n, noun)
	}
	return fmt.Sprintf("closes %d of %d %s", n, m, noun)
}
