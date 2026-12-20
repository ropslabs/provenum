package where

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Answer levels: is action needed for a CVE?
const (
	// AnswerAction: action is needed on at least one host or container.
	AnswerAction = "action"
	// AnswerNoFix: no action is needed, but somewhere the CVE has no fix
	// yet, and it is neither in CISA KEV nor on the watchlist: neither
	// "action needed" nor "no action needed".
	AnswerNoFix = "no_fix"
	// AnswerOpen: no action is needed where the state is known, but on
	// some hosts or containers it is unknown or unconfirmed.
	AnswerOpen = "open"
	// AnswerNone: no action is needed anywhere, and nothing is unknown.
	AnswerNone = "none"
)

// Answer says whether a CVE needs action, without reading the matches:
// "Action needed on 2 hosts: fix installable · fixed on 1 · unknown on 1".
// Unknown and unconfirmed never count as no action needed: they are named
// on their own, and "No action needed on 3 hosts: …" names the hosts and
// containers it covers, never the whole fleet while some are unknown.
type Answer struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// The kinds of state in the answer.
const (
	kindNeeded = iota // "Action needed on …"
	kindNoFix         // "no fix yet on …", neither needed nor fine
	kindFine          // "No action needed on …"
	kindOpen          // unknown, unconfirmed: always on their own
)

// stateMitigate: affected, no fix yet, but in CISA KEV or on the
// watchlist (Match.Mitigate). stateNotInstalled: hosts without the
// packages, counted in Result.NotInstalled. stateDeclared: a container
// whose image declares a version of the CVE's software (Result.Declared),
// not assessed. None is a match state.
const (
	stateMitigate     = "mitigate"
	stateNotInstalled = "not installed"
	stateDeclared     = "declared"
)

// verdicts lists the states, most urgent first, with their short name: a
// host or container with several matches counts with its most urgent one,
// so unknown outranks fixed.
var verdicts = []struct {
	state, name string
	kind        int
}{
	{StateFixInstallable, "fix installable", kindNeeded},
	{StateFixNotInstallable, "fix not installable", kindNeeded},
	{StateFixImage, "pull or rebuild the image (fixed in Debian)", kindNeeded},
	{StateFixImageUbuntu, "pull or rebuild the image (fixed in Ubuntu)", kindNeeded},
	{stateMitigate, "mitigate (no fix yet)", kindNeeded},
	{StateRebootNeeded, "reboot needed", kindNeeded},
	{StateRestartNeeded, "restart needed", kindNeeded},
	{StateNoFix, "no fix yet", kindNoFix},
	{StateUnconfirmed, "unconfirmed", kindOpen},
	{StateUnknown, "unknown", kindOpen},
	{StateNotDebian, "not from Debian (not assessed)", kindOpen},
	{StateBackports, "Debian backports (no security support, not assessed)", kindOpen},
	{StateNotUbuntu, "not from Ubuntu (not assessed)", kindOpen},
	{StateUbuntuBackports, "Ubuntu backports (no security support, not assessed)", kindOpen},
	{stateDeclared, "declared by images (not assessed)", kindOpen},
	{StateNotAffected, "not affected", kindFine},
	{StateFixed, "fixed", kindFine},
	{stateNotInstalled, "not installed", kindFine},
}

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
		state := m.State
		if state == StateNoFix && m.Mitigate {
			state = stateMitigate
		}
		if m.Container != "" {
			add(m.Host+"/"+m.Container, true, state)
		} else {
			add(m.Host, false, state)
		}
	}
	for _, g := range r.Unknown {
		for _, w := range g.Where {
			add(w, strings.Contains(w, "/"), StateUnknown)
		}
	}
	for _, g := range r.Declared {
		for _, m := range g.Matches {
			add(m.Host+"/"+m.Container, true, stateDeclared)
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

	var needed, neededNames, fine, fineNames, open []string
	var need, noFix, ok count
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
		case kindNoFix:
			noFix = c
		case kindFine:
			fine = append(fine, part)
			fineNames = append(fineNames, v.name)
			ok.hosts += c.hosts
			ok.containers += c.containers
		default:
			open = append(open, part)
		}
	}

	// Segments, each its own statement: what needs action, what has no
	// fix yet, what needs none, what is not known.
	a := &Answer{}
	var segs []string
	if len(needed) > 0 {
		a.Level = AnswerAction
		head := "Action needed on " + onWhere(need.hosts, need.containers, true) + ": "
		if len(needed) == 1 {
			head += neededNames[0] // one state: the count is in the head
		} else {
			head += strings.Join(needed, ", ")
		}
		segs = append(segs, head)
	}
	if noFix.hosts+noFix.containers > 0 {
		if a.Level == "" {
			a.Level = AnswerNoFix
		}
		segs = append(segs, "no fix yet on "+onWhere(noFix.hosts, noFix.containers, true))
	}
	if len(fine) > 0 {
		if len(segs) == 0 {
			// Scoped to the hosts and containers it covers, as the head
			// of "Action needed on …": the unknown follow on their own.
			a.Level = AnswerNone
			head := "No action needed on " + onWhere(ok.hosts, ok.containers, true) + ": "
			if len(fine) == 1 {
				head += fineNames[0]
			} else {
				head += strings.Join(fine, ", ")
			}
			segs = append(segs, head)
		} else {
			segs = append(segs, strings.Join(fine, ", "))
		}
	}
	if len(open) > 0 {
		switch {
		case len(segs) == 0:
			a.Level = AnswerOpen
			segs = append(segs, "Cannot tell yet: "+strings.Join(open, ", "))
		case a.Level == AnswerNone:
			a.Level = AnswerOpen
			fallthrough
		default:
			segs = append(segs, strings.Join(open, ", "))
		}
	}
	if len(segs) == 0 {
		return &Answer{Level: AnswerNone, Text: "No hosts to search"}
	}
	segs[0] = upperFirst(segs[0])
	a.Text = strings.Join(segs, " · ")
	return a
}

func upperFirst(s string) string {
	r, size := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[size:]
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
