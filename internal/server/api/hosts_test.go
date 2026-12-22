package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/store"
)

// fakeKeys answers key scans from a table: address → offered keys; a missing
// address is unreachable.
type fakeKeys struct {
	mu     sync.Mutex
	offers map[string][]gossh.PublicKey
	scans  int
}

func (f *fakeKeys) Scan(_ context.Context, _, address string, _ int) ([]gossh.PublicKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scans++
	if k, ok := f.offers[address]; ok {
		return k, nil
	}
	return nil, errors.New("unreachable: dial tcp " + address + ":22: connection refused")
}

func (f *fakeKeys) set(address string, keys ...gossh.PublicKey) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.offers[address] = keys
}

func newKey(t *testing.T) gossh.PublicKey {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func asHost(t *testing.T, m map[string]any) HostInfo {
	t.Helper()
	raw, _ := json.Marshal(m)
	var h HostInfo
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestCreateHostPendingUntilConfirmed(t *testing.T) {
	f := setup(t)
	k1, k2 := newKey(t), newKey(t)
	f.keys.set("192.0.2.10", k1, k2)

	code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "web-01", Address: "192.0.2.10", Labels: []string{"web", "prod", "web"}})
	h := asHost(t, body)
	if code != http.StatusCreated || h.KeyStatus != "pending_host_key" || h.HostKey != nil || len(h.OfferedKeys) != 2 {
		t.Fatalf("create: %d %+v", code, body)
	}
	if h.Port != 22 || h.User != "provenum-collect" || h.Mode != "ssh-installed" || strings.Join(h.Labels, ",") != "prod,web" {
		t.Errorf("defaults: %+v", h)
	}
	if h.OfferedKeys[0].Fingerprint != sshprov.Fingerprint(k1) || h.OfferedKeys[0].Type != "ssh-ed25519" {
		t.Errorf("offered: %+v", h.OfferedKeys)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "web-01"}); code != http.StatusConflict {
		t.Errorf("duplicate: %d", code)
	}

	// Confirming needs a fingerprint the host offered.
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/web-01/host-key", f.admin, map[string]string{"fingerprint": "MD5:aa"}); code != http.StatusBadRequest {
		t.Errorf("bad fingerprint format: %d", code)
	}
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/web-01/host-key", f.admin, map[string]string{"fingerprint": sshprov.Fingerprint(newKey(t))}); code != http.StatusConflict || !strings.Contains(field[string](t, body, "error"), sshprov.Fingerprint(k1)) {
		t.Errorf("unknown fingerprint: %d %v", code, body)
	}
	scans := f.keys.scans
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/hosts/web-01/host-key", f.admin, map[string]string{"fingerprint": sshprov.Fingerprint(k2)})
	h = asHost(t, body)
	if code != http.StatusOK || h.KeyStatus != "confirmed" || h.HostKey == nil || h.HostKey.Fingerprint != sshprov.Fingerprint(k2) || len(h.OfferedKeys) != 0 {
		t.Fatalf("confirm: %d %+v", code, body)
	}
	if f.keys.scans != scans {
		t.Error("confirming an offered key scanned again")
	}

	// A key scan never changes the trusted key.
	f.keys.set("192.0.2.10", newKey(t))
	_, body, _ = f.do(t, http.MethodPost, "/api/v1/hosts/web-01/keyscan", f.admin, nil)
	if h := asHost(t, body); h.KeyStatus != "confirmed" || h.HostKey.Fingerprint != sshprov.Fingerprint(k2) || len(h.OfferedKeys) != 1 {
		t.Errorf("keyscan: %+v", h)
	}

	audit, _ := f.st.ListAudit(context.Background(), 10)
	var actions []string
	for _, a := range audit {
		actions = append(actions, a.Action)
	}
	if strings.Join(actions, ",") != "host.key.confirm,host.create" {
		t.Errorf("audit: %v", actions)
	}
}

func TestCreateHostWithFingerprint(t *testing.T) {
	f := setup(t)
	k := newKey(t)
	f.keys.set("db-01.example", newKey(t), k)

	code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "db-01.example", Fingerprint: sshprov.Fingerprint(newKey(t))})
	if code != http.StatusConflict || !strings.Contains(field[string](t, body, "error"), "nothing was stored") {
		t.Fatalf("wrong fingerprint: %d %v", code, body)
	}
	if _, err := f.st.HostByName(context.Background(), "db-01.example"); !errors.Is(err, store.ErrNotFound) {
		t.Error("host stored despite a wrong fingerprint")
	}
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "db-01.example", Fingerprint: sshprov.Fingerprint(k)})
	if h := asHost(t, body); code != http.StatusCreated || h.KeyStatus != "confirmed" || h.HostKey.Fingerprint != sshprov.Fingerprint(k) {
		t.Fatalf("matching fingerprint: %d %v", code, body)
	}
	// Unreachable with a fingerprint: cannot verify, nothing stored.
	code, _, _ = f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "gone", Fingerprint: sshprov.Fingerprint(k)})
	if code != http.StatusBadGateway {
		t.Errorf("unreachable with fingerprint: %d", code)
	}
	// Unreachable without: stored as pending with the reason.
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "gone"})
	if h := asHost(t, body); code != http.StatusCreated || h.KeyStatus != "pending_host_key" || !strings.Contains(h.KeyError, "connection refused") {
		t.Errorf("unreachable: %d %v", code, body)
	}
	// Confirming later scans again once the fingerprint is not among the last offers.
	f.keys.set("gone", k)
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/hosts/gone/host-key", f.admin, map[string]string{"fingerprint": sshprov.Fingerprint(k)})
	if h := asHost(t, body); code != http.StatusOK || h.KeyStatus != "confirmed" || h.KeyError != "" {
		t.Errorf("confirm after rescan: %d %v", code, body)
	}
}

func TestHostValidation(t *testing.T) {
	f := setup(t)
	for name, req := range map[string]HostRequest{
		"empty name":     {},
		"name with /":    {Name: "a/b"},
		"name with ..":   {Name: "../etc"},
		"bad address":    {Name: "x", Address: "a b"},
		"address option": {Name: "x", Address: "-oProxyCommand=sh"},
		"bad port":       {Name: "x", Port: 70000},
		"bad user":       {Name: "x", User: "Root;"},
		"unknown mode":   {Name: "x", Mode: "telnet"},
		"bad label":      {Name: "x", Labels: []string{"has space"}},
		"bad fp":         {Name: "x", Fingerprint: "SHA256:short"},
	} {
		if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, req); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, code, body)
		}
	}
	for i, addr := range []string{"192.0.2.1", "2001:db8::1", "web-01.example.org", "web-01.example.org."} {
		if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: fmt.Sprintf("h%d", i), Address: addr}); code != http.StatusCreated {
			t.Errorf("address %s: %d %v", addr, code, body)
		}
	}
}

func TestHostScopes(t *testing.T) {
	f := setup(t)
	_, body := f.createToken(t, f.admin, CreateTokenRequest{Name: "ro", Scopes: []string{"read"}})
	ro := field[string](t, body, "secret")
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", ro, HostRequest{Name: "x"}); code != http.StatusForbidden {
		t.Errorf("create with read: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "x"}); code != http.StatusCreated {
		t.Fatalf("create: %d", code)
	}
	if code, body, _ := f.do(t, http.MethodGet, "/api/v1/hosts", ro, nil); code != http.StatusOK || len(field[[]any](t, body, "hosts")) != 1 {
		t.Errorf("list with read: %d %v", code, body)
	}
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/hosts/x", ro, nil); code != http.StatusOK {
		t.Errorf("get with read: %d", code)
	}
	for _, p := range []string{"/api/v1/hosts/x/keyscan", "/api/v1/hosts/x/host-key", "/api/v1/hosts/import"} {
		if code, _, _ := f.do(t, http.MethodPost, p, ro, map[string]string{}); code != http.StatusForbidden {
			t.Errorf("POST %s with read: %d", p, code)
		}
	}
	for _, p := range []string{"/api/v1/hosts/x/archive", "/api/v1/hosts/x/restore"} {
		if code, _, _ := f.do(t, http.MethodPost, p, ro, nil); code != http.StatusForbidden {
			t.Errorf("POST %s with read: %d", p, code)
		}
	}
	if code, _, _ := f.do(t, http.MethodDelete, "/api/v1/hosts/x", ro, nil); code != http.StatusForbidden {
		t.Errorf("purge with read: %d", code)
	}
}

// remove archives (no contact, data kept); only an archived host can be
// purged, and the purge is audited.
func TestArchiveRestorePurge(t *testing.T) {
	f := setup(t)
	k := newKey(t)
	f.keys.set("x", k)
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "x", Fingerprint: sshprov.Fingerprint(k)}); code != http.StatusCreated {
		t.Fatalf("create: %d", code)
	}
	if code, body, _ := f.do(t, http.MethodDelete, "/api/v1/hosts/x", f.admin, nil); code != http.StatusConflict ||
		!strings.Contains(field[string](t, body, "error"), "archive it first") {
		t.Errorf("purge of an active host: %d %v", code, body)
	}
	code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/x/archive", f.admin, nil)
	if code != http.StatusOK || field[string](t, body, "archived_at") == "" {
		t.Fatalf("archive: %d %v", code, body)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/x/archive", f.admin, nil); code != http.StatusConflict {
		t.Errorf("archive twice: %d", code)
	}
	// Archived: not listed, listed with ?archived=true, never contacted.
	if _, body, _ := f.do(t, http.MethodGet, "/api/v1/hosts", f.admin, nil); len(field[[]any](t, body, "hosts")) != 0 {
		t.Errorf("archived host listed: %v", body)
	}
	if _, body, _ := f.do(t, http.MethodGet, "/api/v1/hosts?archived=true", f.admin, nil); len(field[[]any](t, body, "hosts")) != 1 {
		t.Errorf("archived list: %v", body)
	}
	scans := f.keys.scans
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/x/keyscan", f.admin, nil); code != http.StatusConflict || f.keys.scans != scans {
		t.Errorf("keyscan of an archived host: %d", code)
	}
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "x"}); code != http.StatusConflict ||
		!strings.Contains(field[string](t, body, "error"), "archived") {
		t.Errorf("re-add an archived name: %d %v", code, body)
	}
	// An import leaves it alone.
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/hosts/import", f.admin, map[string]any{"hosts": []HostRequest{{Name: "x", Port: 2222}}})
	if hosts := field[[]any](t, body, "hosts"); code != http.StatusOK || len(hosts) != 1 || field[string](t, hosts[0], "result") != "archived" {
		t.Errorf("import: %d %v", code, body)
	}
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/x/restore", f.admin, nil); code != http.StatusOK || body["archived_at"] != nil {
		t.Errorf("restore: %d %v", code, body)
	}
	if hx, _ := f.st.HostByName(context.Background(), "x"); !slices.Contains(f.hostsChanged(), hx.ID) {
		t.Errorf("findings not recomputed after the restore: %q", f.hostsChanged())
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/x/restore", f.admin, nil); code != http.StatusConflict {
		t.Errorf("restore twice: %d", code)
	}
	f.do(t, http.MethodPost, "/api/v1/hosts/x/archive", f.admin, nil)
	code, body, _ = f.do(t, http.MethodDelete, "/api/v1/hosts/x", f.admin, nil)
	if code != http.StatusOK || field[string](t, body, "host") != "x" {
		t.Fatalf("purge: %d %v", code, body)
	}
	if code, _, _ := f.do(t, http.MethodGet, "/api/v1/hosts/x", f.admin, nil); code != http.StatusNotFound {
		t.Errorf("get purged: %d", code)
	}
	audit, _ := f.st.ListAudit(context.Background(), 10)
	var actions []string
	for _, a := range audit {
		actions = append(actions, a.Action)
	}
	if !slices.Equal(actions[:4], []string{"host.purge", "host.archive", "host.restore", "host.archive"}) || !strings.Contains(audit[0].Detail, `"journal_entries":0`) {
		t.Errorf("audit %v %s", actions, audit[0].Detail)
	}
}

func TestImportHosts(t *testing.T) {
	f := setup(t)
	k := newKey(t)
	f.keys.set("10.0.0.1", k)
	imp := func(hosts ...HostRequest) (int, map[string]string) {
		code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/import", f.admin, map[string]any{"hosts": hosts})
		res := map[string]string{}
		for _, e := range field[[]any](t, body, "hosts") {
			res[field[string](t, e, "host", "name")] = field[string](t, e, "result")
		}
		return code, res
	}
	code, res := imp(HostRequest{Name: "web-01", Address: "10.0.0.1", Labels: []string{"web"}}, HostRequest{Name: "db-01", Port: 2222})
	if code != http.StatusOK || res["web-01"] != "created" || res["db-01"] != "created" {
		t.Fatalf("first import: %d %v", code, res)
	}
	if f.keys.scans != 0 {
		t.Error("import scanned keys; scans are separate requests")
	}
	// Confirm web-01, then move it: the confirmed key stays.
	f.do(t, http.MethodPost, "/api/v1/hosts/web-01/keyscan", f.admin, nil)
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/web-01/host-key", f.admin, map[string]string{"fingerprint": sshprov.Fingerprint(k)}); code != http.StatusOK {
		t.Fatalf("confirm: %d", code)
	}
	code, res = imp(HostRequest{Name: "web-01", Address: "10.0.0.9", Labels: []string{"web"}}, HostRequest{Name: "db-01", Port: 2222})
	if code != http.StatusOK || res["web-01"] != "updated" || res["db-01"] != "unchanged" {
		t.Fatalf("second import: %d %v", code, res)
	}
	h, _ := f.st.HostByName(context.Background(), "web-01")
	if h.Address != "10.0.0.9" || h.KeyStatus != store.KeyConfirmed || h.HostKey == "" {
		t.Errorf("after move: %+v", h)
	}
	for name, hosts := range map[string][]HostRequest{
		"empty":       {},
		"duplicate":   {{Name: "a"}, {Name: "a"}},
		"fingerprint": {{Name: "a", Fingerprint: sshprov.Fingerprint(k)}},
		"invalid":     {{Name: "a"}, {Name: "b c"}},
	} {
		if code, _ := imp(hosts...); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	if _, err := f.st.HostByName(context.Background(), "a"); !errors.Is(err, store.ErrNotFound) {
		t.Error("a rejected import stored hosts")
	}
}

// A host set up with the old default user provenum keeps it when an import
// names no user; a new host gets provenum-collect, and a named user wins.
func TestImportKeepsStoredUser(t *testing.T) {
	f := setup(t)
	imp := func(hosts ...HostRequest) map[string]string {
		t.Helper()
		code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/import", f.admin, map[string]any{"hosts": hosts})
		if code != http.StatusOK {
			t.Fatalf("import: %d %v", code, body)
		}
		res := map[string]string{}
		for _, e := range field[[]any](t, body, "hosts") {
			res[field[string](t, e, "host", "name")] = field[string](t, e, "result")
		}
		return res
	}
	imp(HostRequest{Name: "old-01", User: "provenum"})
	if res := imp(HostRequest{Name: "old-01"}, HostRequest{Name: "new-01"}); res["old-01"] != "unchanged" || res["new-01"] != "created" {
		t.Errorf("import without a user: %v", res)
	}
	for name, want := range map[string]string{"old-01": "provenum", "new-01": "provenum-collect"} {
		if h, err := f.st.HostByName(context.Background(), name); err != nil || h.User != want {
			t.Errorf("%s: user %q %v, want %s", name, h.User, err, want)
		}
	}
	if res := imp(HostRequest{Name: "old-01", User: "provenum-collect"}); res["old-01"] != "updated" {
		t.Errorf("import with a user: %v", res)
	}
	if h, _ := f.st.HostByName(context.Background(), "old-01"); h.User != "provenum-collect" {
		t.Errorf("old-01 after an import naming the user: %q", h.User)
	}
}

// An image action with several containers on one host counts once there.
func TestHostActionCounts(t *testing.T) {
	got := hostActionCounts([]store.Action{
		{Key: "image-refresh:app:1.0", Priority: 0, Targets: []store.ActionTarget{
			{HostID: "id-a", Container: "app-1"}, {HostID: "id-a", Container: "app-2"}, {HostID: "id-b", Container: "app-3"}}},
		{Key: "package-upgrade:Debian:bookworm:zlib", Priority: 2, Targets: []store.ActionTarget{{HostID: "id-a"}}},
	})
	want := map[string]HostActions{"id-a": {Alerts: 1, Planned: 1, Top: 0}, "id-b": {Alerts: 1, Top: 0}}
	if len(got) != len(want) {
		t.Fatalf("got %d hosts, want %d", len(got), len(want))
	}
	for id, w := range want {
		if got[id] == nil || *got[id] != w {
			t.Errorf("%s: %+v, want %+v", id, got[id], w)
		}
	}
}
