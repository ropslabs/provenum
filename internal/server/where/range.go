package where

import (
	"fmt"
	"strings"
)

// Range levels.
const (
	// RangeIn: the version is in the range somewhere.
	RangeIn = "in"
	// RangeOpen: nowhere in the range where the version is known, but
	// somewhere it is not known (an image that declares nothing, a host
	// that cannot be searched).
	RangeOpen = "open"
	// RangeNone: nowhere in the range, and nothing unknown.
	RangeNone = "none"
)

// RangeAnswer says where a searched version range applies, counted per
// host and container: "In range on 2 containers · outside on 1 host ·
// version not known on 1 container". A host or container with any match in
// the range counts as in it, else with any comparable version as outside;
// one whose matches carry no comparable version (an image without a
// declared version, a unit) is named on its own, never counted as outside.
type RangeAnswer struct {
	Level string `json:"level"`
	Text  string `json:"text"`
	// In, Outside and NoVersion count hosts and containers.
	In        int `json:"in"`
	Outside   int `json:"outside"`
	NoVersion int `json:"no_version"`
}

func rangeAnswer(r *Result) *RangeAnswer {
	const (
		in = iota
		outside
		noVersion
	)
	type place struct {
		container bool
		state     int
	}
	places := map[string]*place{}
	var order []string
	for _, m := range r.Matches {
		key, container := m.Host, false
		if m.Container != "" {
			key, container = m.Host+"/"+m.Container, true
		}
		st := noVersion
		if m.InRange != nil {
			st = outside
			if *m.InRange {
				st = in
			}
		}
		p := places[key]
		if p == nil {
			p = &place{container: container, state: st}
			places[key] = p
			order = append(order, key)
		}
		p.state = min(p.state, st)
	}
	var counts [3]struct{ hosts, containers int }
	for _, k := range order {
		p := places[k]
		if p.container {
			counts[p.state].containers++
		} else {
			counts[p.state].hosts++
		}
	}
	n := func(i int) int { return counts[i].hosts + counts[i].containers }
	a := &RangeAnswer{In: n(in), Outside: n(outside), NoVersion: n(noVersion)}
	var segs []string
	if a.In > 0 {
		segs = append(segs, "in range on "+onWhere(counts[in].hosts, counts[in].containers, true))
	}
	if a.Outside > 0 {
		segs = append(segs, "outside the range on "+onWhere(counts[outside].hosts, counts[outside].containers, true))
	}
	if a.NoVersion > 0 {
		segs = append(segs, "version not known on "+onWhere(counts[noVersion].hosts, counts[noVersion].containers, true))
	}
	unknown := 0
	for _, g := range r.Unknown {
		unknown += len(g.Where)
	}
	switch {
	case a.In > 0:
		a.Level = RangeIn
	case a.NoVersion > 0 || unknown > 0:
		a.Level = RangeOpen
	default:
		a.Level = RangeNone
	}
	if len(segs) == 0 {
		segs = append(segs, "no match")
	}
	if unknown > 0 {
		segs = append(segs, fmt.Sprintf("unknown on %d", unknown))
	}
	segs[0] = upperFirst(segs[0])
	a.Text = strings.Join(segs, " · ")
	return a
}
