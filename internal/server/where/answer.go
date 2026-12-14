package where

import (
	"fmt"
	"strings"
)

// Answer levels: is action needed for a CVE?
const (
	// AnswerAction: action is needed on at least one host or container.
	AnswerAction = "action"
	// AnswerNone: no action is needed anywhere, and nothing is unknown.
	AnswerNone = "none"
	// AnswerOpen: no action is needed where the state is known, but on
	// some hosts or containers it is unknown or unconfirmed.
	AnswerOpen = "open"
)

// Answer says whether a CVE needs action, without reading the matches:
// "Action needed on 2 hosts: fix installable · fixed on 1 · unknown on 1".
// Unknown and unconfirmed never count as no action needed: they are named
// on their own.
type Answer struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// verdict is one state's short name in the answer and its kind.
type verdict struct {
	name string
	kind int // needed, fine, open
}

const (
	kindNeeded = iota
	kindFine
	kindOpen
)

// verdicts lists the states, most urgent first: a host or container with
// several matches counts with its most urgent one, so unknown outranks
// fixed.
var verdicts = []struct {
	state string
	verdict
}{
	{StateFixInstallable, verdict{"fix installable", kindNeeded}},
	{StateFixNotInstallable, verdict{"fix not installable", kindNeeded}},
	{StateNoFix, verdict{"no fix yet", kindNeeded}},
	{StateRebootNeeded, verdict{"reboot needed", kindNeeded}},
	{StateRestartNeeded, verdict{"restart needed", kindNeeded}},
	{StateUnconfirmed, verdict{"unconfirmed", kindOpen}},
	{StateUnknown, verdict{"unknown", kindOpen}},
	{StateNotAffected, verdict{"not affected", kindFine}},
	{StateFixed, verdict{"fixed", kindFine}},
	{stateNotInstalled, verdict{"not installed", kindFine}},
}

// stateNotInstalled is not a match state: hosts without the packages are
// counted in Result.NotInstalled.
const stateNotInstalled = "not installed"

func rank(state string) int {
	for i, v := range verdicts {
		if v.state == state {
			return i
		}
	}
	return rank(StateUnknown) // a state this code does not know is not "fine"
}

// answer sums a CVE search's result per host and container.
func answer(r *Result) *Answer {
	type place struct {
		container bool
		rank      int
	}
	places := map[string]*place{}
	var order []string
	add := func(key string, container bool, state string) {
		p := places[key]
		if p == nil {
			p = &place{container: container, rank: len(verdicts)}
			places[key] = p
			order = append(order, key)
		}
		p.rank = min(p.rank, rank(state))
	}
	for _, m := range r.Matches {
		if m.Container != "" {
			add(m.Host+"/"+m.Container, true, m.State)
		} else {
			add(m.Host, false, m.State)
		}
	}
	for _, g := range r.Unknown {
		for _, w := range g.Where {
			add(w, strings.Contains(w, "/"), StateUnknown)
		}
	}
	type count struct{ hosts, containers int }
	counts := make([]count, len(verdicts))
	for _, key := range order {
		p := places[key]
		if p.container {
			counts[p.rank].containers++
		} else {
			counts[p.rank].hosts++
		}
	}
	counts[rank(stateNotInstalled)].hosts += r.NotInstalled

	var needed, neededNames, fine, open []string
	var need count
	for i, v := range verdicts {
		c := counts[i]
		if c.hosts+c.containers == 0 {
			continue
		}
		part := v.name + " on " + onWhere(c.hosts, c.containers, false)
		switch v.kind {
		case kindNeeded:
			needed = append(needed, part)
			neededNames = append(neededNames, v.name)
			need.hosts += c.hosts
			need.containers += c.containers
		case kindFine:
			fine = append(fine, part)
		default:
			open = append(open, part)
		}
	}

	a := &Answer{}
	var segs []string
	switch {
	case len(needed) > 0:
		a.Level = AnswerAction
		head := "Action needed on " + onWhere(need.hosts, need.containers, true) + ": "
		if len(needed) == 1 {
			head += neededNames[0] // one state: the count is in the head
		} else {
			head += strings.Join(needed, ", ")
		}
		segs = append(segs, head)
		if len(fine) > 0 {
			segs = append(segs, strings.Join(fine, ", "))
		}
	case len(fine) > 0:
		a.Level = AnswerNone
		segs = append(segs, "No action needed: "+strings.Join(fine, ", "))
	case len(open) > 0:
		a.Level = AnswerOpen
		a.Text = "Cannot tell yet: " + strings.Join(open, ", ")
		return a
	default:
		a.Level = AnswerNone
		a.Text = "No hosts to search"
		return a
	}
	if len(open) > 0 {
		if a.Level == AnswerNone {
			a.Level = AnswerOpen
		}
		segs = append(segs, strings.Join(open, ", "))
	}
	a.Text = strings.Join(segs, " · ")
	return a
}

// onWhere counts hosts and containers: "2" (hosts only, as in "fixed on
// 2"), "2 hosts" with nouns, "1 container", "1 host and 2 containers".
func onWhere(hosts, containers int, nouns bool) string {
	switch {
	case containers == 0 && !nouns:
		return fmt.Sprint(hosts)
	case containers == 0:
		return fmt.Sprintf("%d %s", hosts, plural(hosts, "host", "hosts"))
	case hosts == 0:
		return fmt.Sprintf("%d %s", containers, plural(containers, "container", "containers"))
	}
	return fmt.Sprintf("%d %s and %d %s", hosts, plural(hosts, "host", "hosts"), containers, plural(containers, "container", "containers"))
}
