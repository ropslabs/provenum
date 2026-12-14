package where

import (
	"context"
	"fmt"
	"slices"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/store"
)

// ActionLink is an open action that does what a match's Fix or State says
// can be done: For is that phrase ("fix installable for 2", "affected, fix
// installable"), so a client can link it to the action.
type ActionLink struct {
	For      string `json:"for"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	Priority int    `json:"priority"`
}

// The phrases of a host's fix summary that an action can act on.
const (
	fixInstallableFor = "fix installable for %d"
	fixNotInstallFor  = "fix not installable for %d"
	restartNeededFor  = "fix installed, restart needed for %d"
)

// actionIndex finds the open actions of a host, loaded once per search.
type actionIndex struct {
	byKey map[string]store.Action // brief: targets have the host ID only
	full  map[string]store.Action // apt-sources actions with their findings
}

func (s *search) actionIndex(ctx context.Context) (*actionIndex, error) {
	if s.acts != nil {
		return s.acts, nil
	}
	open, err := s.st.ActionsBrief(ctx, false)
	if err != nil {
		return nil, err
	}
	ix := &actionIndex{byKey: make(map[string]store.Action, len(open)), full: map[string]store.Action{}}
	for _, a := range open {
		ix.byKey[a.Key] = a
	}
	s.acts = ix
	return ix, nil
}

// onHost is the open action with the key, if the host is one of its
// targets.
func (ix *actionIndex) onHost(key, hostID string) (store.Action, bool) {
	a, ok := ix.byKey[key]
	if !ok || !slices.ContainsFunc(a.Targets, func(t store.ActionTarget) bool { return t.HostID == hostID }) {
		return store.Action{}, false
	}
	return a, true
}

// aptSources is the open apt-sources action of the host that waits for one
// of the findings: the host's package sources keep their fix from being
// installable.
func (s *search) aptSources(ctx context.Context, ix *actionIndex, hostID string, findings []int64) (store.Action, bool, error) {
	for _, variant := range []string{store.AptRefresh, store.AptAddSecurity, store.AptEnableESM} {
		key := store.ActionAptSources + ":" + variant + ":" + hostID
		brief, ok := ix.onHost(key, hostID)
		if !ok {
			continue
		}
		a, ok := ix.full[key]
		if !ok {
			var err error
			if a, err = s.st.ActionByID(ctx, brief.ID); err != nil {
				return store.Action{}, false, fmt.Errorf("action %s: %w", brief.ID, err)
			}
			ix.full[key] = a
		}
		for _, t := range a.Targets {
			if t.HostID == hostID && slices.ContainsFunc(t.Findings, func(id int64) bool { return slices.Contains(findings, id) }) {
				return a, true, nil
			}
		}
	}
	return store.Action{}, false, nil
}

func link(phrase string, a store.Action) ActionLink {
	return ActionLink{For: phrase, ID: a.ID, Title: a.Title, Priority: a.Priority}
}

// restartActions are the host's open restart and reboot actions.
func restartActions(ix *actionIndex, hostID string, services, reboot bool) []store.Action {
	var out []store.Action
	if services {
		if a, ok := ix.onHost(store.ActionServiceRestart+":"+hostID, hostID); ok {
			out = append(out, a)
		}
	}
	if reboot {
		if a, ok := ix.onHost(store.ActionHostReboot+":"+hostID, hostID); ok {
			out = append(out, a)
		}
	}
	return out
}

// fixLinks links the phrases of a host's fix summary (hostFix) to the open
// actions that act on them.
func (s *search) fixLinks(ctx context.Context, hostID string, sum *fixSum) ([]ActionLink, error) {
	if sum == nil {
		return nil, nil
	}
	ix, err := s.actionIndex(ctx)
	if err != nil {
		return nil, err
	}
	var out []ActionLink
	if sum.installable > 0 {
		if a, ok := ix.onHost(actions.UpgradeKey(store.Group{Ecosystem: sum.ecosystem, Source: sum.source}), hostID); ok {
			out = append(out, link(fmt.Sprintf(fixInstallableFor, sum.installable), a))
		}
	}
	if sum.notInstallable > 0 {
		a, ok, err := s.aptSources(ctx, ix, hostID, sum.published)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, link(fmt.Sprintf(fixNotInstallFor, sum.notInstallable), a))
		}
	}
	if sum.restart > 0 {
		for _, a := range restartActions(ix, hostID, sum.services, sum.reboot) {
			out = append(out, link(fmt.Sprintf(restartNeededFor, sum.restart), a))
		}
	}
	return out, nil
}

// findingLinks links a CVE's state on a host, from its open finding, to
// the open action that acts on it.
func (s *search) findingLinks(ctx context.Context, f store.Finding, state string) ([]ActionLink, error) {
	ix, err := s.actionIndex(ctx)
	if err != nil {
		return nil, err
	}
	var as []store.Action
	switch state {
	case StateFixInstallable:
		if a, ok := ix.onHost(actions.UpgradeKey(store.Group{Ecosystem: f.Ecosystem, Source: f.Source}), f.HostID); ok {
			as = append(as, a)
		}
	case StateFixNotInstallable:
		a, ok, err := s.aptSources(ctx, ix, f.HostID, []int64{f.ID})
		if err != nil {
			return nil, err
		}
		if ok {
			as = append(as, a)
		}
	case StateRestartNeeded:
		as = restartActions(ix, f.HostID, true, false)
	case StateRebootNeeded:
		as = restartActions(ix, f.HostID, false, true)
	}
	out := make([]ActionLink, 0, len(as))
	for _, a := range as {
		out = append(out, link(state, a))
	}
	return out, nil
}
