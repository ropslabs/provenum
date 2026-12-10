package store

import (
	"strings"
	"testing"
)

// The open finding queries of the action service read an index in the
// order they return, without sorting all open findings: the plans name
// the index and no temporary B-tree for ORDER BY. The host-level query
// needs the same condition text as the partial index findings_open_host.
func TestOpenFindingPlans(t *testing.T) {
	s, _ := openTest(t)
	g := []Group{{Ecosystem: "Debian:12", Source: "openssl"}, {Ecosystem: "Debian:12", Source: "vim"}}
	for _, tc := range []struct {
		name  string
		q     FindingQuery
		adv   bool
		index string
	}{
		{"all groups", FindingQuery{}, false, "USING INDEX findings_open_group"},
		{"some groups", FindingQuery{Groups: g}, false, "USING INDEX findings_open_group (ecosystem=? AND source=?)"},
		{"host level", FindingQuery{HostLevel: true, ByHost: true}, false, "USING INDEX findings_open_host"},
		{"host level, some hosts", FindingQuery{HostLevel: true, ByHost: true, HostIDs: []string{"a"}}, false,
			"USING INDEX findings_open_host (asset_id=?)"},
		{"advisories", FindingQuery{}, true, "USING COVERING INDEX findings_open_group"},
		{"advisories of groups", FindingQuery{Groups: g}, true, "USING COVERING INDEX findings_open_group (ecosystem=? AND source=?)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stmts []statement
			if tc.adv {
				st, err := tc.q.advisoriesStatement()
				if err != nil {
					t.Fatal(err)
				}
				stmts = []statement{st}
			} else {
				var err error
				if stmts, err = tc.q.statements(); err != nil {
					t.Fatal(err)
				}
			}
			for _, st := range stmts {
				plan := explain(t, s, st)
				if !strings.Contains(plan, tc.index) || strings.Contains(plan, "FOR ORDER BY") {
					t.Errorf("plan of %s:\n%s", st.sql, plan)
				}
			}
		})
	}
	if _, err := (FindingQuery{Groups: g, ByHost: true}).statements(); err == nil {
		t.Error("ByHost with groups was accepted")
	}
}

func explain(t *testing.T, s *SQLite, st statement) string {
	t.Helper()
	rows, err := s.r.QueryContext(t.Context(), "EXPLAIN QUERY PLAN "+st.sql, st.args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var b strings.Builder
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		b.WriteString(detail + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
