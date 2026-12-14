package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
)

func TestHostsUpdatesCmd(t *testing.T) {
	st := startAPIFull(t, tableKeys{}, nil, nil)
	if _, err := actiontest.Seed(t.Context(), st, time.Now().UTC().Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	out, err := cli(t, "", "hosts", "updates", "web-01")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"web-01: 2 pending updates, 2 with security fixes\n",
		"libssl3  " + actiontest.OpenSSLOld,
		"pkexec   " + actiontest.PolkitOld,
		"1 advisory (1 KEV)",
		"\nAfterwards: restart nginx.service.\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if out, _ := cli(t, "", "hosts", "updates", "app-01"); out != "app-01: pending updates unknown: package lists unknown (aptsources failed).\n" {
		t.Errorf("app-01:\n%s", out)
	}
	if out, _ := cli(t, "", "hosts", "updates", "db-01"); out != "db-01: up to date (no pending updates).\n" {
		t.Errorf("db-01:\n%s", out)
	}
	if out, err := cli(t, "", "hosts", "updates", "--json", "web-01"); err != nil || !strings.Contains(out, `"security": 2`) {
		t.Errorf("json: %v %s", err, out)
	}
}
