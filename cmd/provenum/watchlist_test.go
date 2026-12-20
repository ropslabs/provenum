package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestWatchlistCmd(t *testing.T) {
	var st *store.SQLite
	startAPIFull(t, tableKeys{}, nil, func(s *store.SQLite, o *api.Options) {
		st = s
		o.HostsChanged = func() { // the server recomputes in the background; here at once
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			svc := actions.New(s, log, actions.Options{Causes: actions.Causes{Fix: match.FixCause, Unconfirmed: match.UnconfirmedCause}})
			if _, err := svc.Recompute(context.Background()); err != nil {
				t.Errorf("recompute: %v", err)
			}
		}
	})
	if out, err := cli(t, "", "watchlist", "list"); err != nil || out != "The watchlist is empty. Watch a CVE: provenum watchlist add CVE-2024-4577\n" {
		t.Fatalf("empty: %v %q", err, out)
	}
	if _, err := actiontest.Seed(t.Context(), st, time.Now().UTC().Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	out, err := cli(t, "", "watchlist", "add", strings.ToLower(actiontest.LibxmlUndetermined))
	if err != nil || out != "Watching "+actiontest.LibxmlUndetermined+" (entry 1). Where it stands: provenum watchlist list\n" {
		t.Fatalf("add CVE: %v %q", err, out)
	}
	// A binary package name watches its source.
	if out, err := cli(t, "", "watchlist", "add", "--package", "libssl3"); err != nil ||
		!strings.HasPrefix(out, "libssl3 → watching source openssl\nWatching package openssl (entry 2).") {
		t.Fatalf("add package: %v %q", err, out)
	}
	if out, err := cli(t, "", "watchlist", "add", "--binary", "libssl3"); err != nil || !strings.HasPrefix(out, "Watching binary package libssl3 (entry 3).") {
		t.Fatalf("add binary: %v %q", err, out)
	}
	for _, args := range [][]string{{"watchlist", "add"}, {"watchlist", "add", "CVE-2024-4577", "--package", "php8.2"}} {
		if _, err := cli(t, "", args...); err == nil || !strings.Contains(err.Error(), "name exactly one item") {
			t.Errorf("%q: %v", args, err)
		}
	}
	if _, err := cli(t, "", "watchlist", "add", "--package", "libssl3"); err == nil || !strings.Contains(err.Error(), "package openssl is already on the watchlist (libssl3 is built from openssl)") {
		t.Errorf("duplicate: %v", err)
	}

	out, err = cli(t, "", "watchlist", "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ID  WATCHING ",
		"1   " + actiontest.LibxmlUndetermined + " ", "  open on 4 hosts: unconfirmed on 4 ",
		"2   package openssl ", "  1 advisory open on 4 hosts: action on 3, fix not installable on 1 ",
		// A binary entry also matches its t64 name (demo, 2026-12-20).
		"3   binary package libssl3, also libssl3t64 (renamed for 64-bit time_t)  1 advisory open on 4 hosts: action on 3, fix not installable on 1 ",
		"token:",
		"\nAlerts: provenum actions · no fix yet: provenum actions --no-fix · unconfirmed: provenum actions --unconfirmed\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("list: missing %q in\n%s", want, out)
		}
	}
	// The summary points to entries whose findings no action fixes.
	if out, _ := cli(t, "", "actions", "--summary"); !strings.Contains(out,
		"Watched: 3 of 3 entries with findings no action fixes (no fix yet, not installable or unconfirmed). Where: provenum watchlist list\n") {
		t.Errorf("summary:\n%s", out)
	}
	// openssl is an alert on web-02 as well, where nothing uses it.
	if out, _ := cli(t, "", "actions", "--host", "web-02"); !strings.Contains(out, "P1") || !strings.Contains(out, "Upgrade openssl") {
		t.Errorf("web-02 queue:\n%s", out)
	}

	if out, err := cli(t, "", "watchlist", "remove", "2"); err != nil || out != "No longer watching package openssl (entry 2).\n" {
		t.Errorf("remove: %v %q", err, out)
	}
	if _, err := cli(t, "", "watchlist", "remove", "2"); err == nil || !strings.Contains(err.Error(), "no watchlist entry 2") {
		t.Errorf("remove again: %v", err)
	}
	if _, err := cli(t, "", "watchlist", "remove", "x"); err == nil || !strings.Contains(err.Error(), "not an entry ID") {
		t.Errorf("remove x: %v", err)
	}
}
