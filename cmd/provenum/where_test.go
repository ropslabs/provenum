package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestWhereCmd(t *testing.T) {
	st := startAPIFull(t, tableKeys{}, nil, nil)
	if _, err := actiontest.Seed(t.Context(), st, time.Now().UTC().Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	out, err := cli(t, "", "where", "libssl3", "3.0.23")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"libssl3 3.0.23: 4 matches on 4 hosts · not installed on 0 hosts · unknown on 0\n",
		"\nweb-01\n  openssl " + actiontest.OpenSSLOld + " (libssl3)  [< searched version]\n      in use: nginx.service\n" +
			"      1 open advisory: fix installable for 1\n      fix installable for 1 → P1 Upgrade openssl · 2 Debian bookworm hosts: " +
			"provenum actions show " + store.ActionID("package-upgrade:Debian:bookworm:openssl") + "\n",
		"\nweb-02\n  openssl " + actiontest.OpenSSLOld + " (libssl3)  [< searched version]\n      not in use by a running process\n",
		"\nLimits:\n  - A package from another repository",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}

	// A range: each match in or outside it, counted per host.
	out, err = cli(t, "", "where", "libssl3", "<3.0.23")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"In range on 4 hosts\nlibssl3 <3.0.23: 4 matches",
		"\nweb-01\n  openssl " + actiontest.OpenSSLOld + " (libssl3)  [in range]\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if out, _ := cli(t, "", "where", "libssl3", ">=3.0.23"); !strings.Contains(out, "Outside the range on 4 hosts\n") {
		t.Errorf(">=3.0.23:\n%s", out)
	}

	out, err = cli(t, "", "where", strings.ToLower(actiontest.LibxmlKEV))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		actiontest.LibxmlKEV + " · in CISA KEV since 2099-01-15 (used by ransomware)\nAction needed on 4 hosts: mitigate (no fix yet)\n" +
			"  Debian bookworm libxml2: open\n",
		"\ndb-01\n  libxml2 " + actiontest.LibxmlOld + ": affected, no fix yet\n      Debian has no fix yet; mitigate: in CISA KEV\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}

	// A host never scanned is unknown, never "not installed".
	h := store.Host{ID: "id-new", Name: "new-01", Address: "new-01.example.test", Port: 22, User: "provenum",
		Mode: store.ModeSSHInstalled, KeyStatus: store.KeyPending, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := st.CreateHost(t.Context(), h, store.AuditEntry{Actor: "t", Action: "host.create", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if out, _ := cli(t, "", "where", "zsh"); !strings.Contains(out, "zsh: 0 matches on 0 hosts · not installed on 4 hosts · unknown on 1\n") ||
		!strings.Contains(out, "\nUnknown (never counted as not installed or not affected):\n  never scanned: new-01\n") {
		t.Errorf("zsh:\n%s", out)
	}
	if _, err := cli(t, "", "where", "*"); err == nil || !strings.Contains(err.Error(), "nearly everything") {
		t.Errorf("*: %v", err)
	}
	if out, err := cli(t, "", "where", "--json", "libxml2"); err != nil || !strings.Contains(out, `"kind": "name"`) {
		t.Errorf("json: %v %s", err, out)
	}
}
