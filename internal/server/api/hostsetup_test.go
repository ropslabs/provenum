package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/hostsetup"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/scan"
	"github.com/ropslabs/provenum/internal/server/store"
)

// fakeScans records the hosts of started scans.
type fakeScans struct {
	mu      sync.Mutex
	started [][]string
}

func (f *fakeScans) Start(_ context.Context, names []string, trigger string) (scan.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, names)
	return scan.Job{ID: "job-1", Trigger: trigger}, nil
}

func (f *fakeScans) Job(string) (scan.Job, bool) { return scan.Job{}, false }

func newECDSAKey(t *testing.T) gossh.PublicKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := gossh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// keygenLine is a line as `ssh-keygen -lf` prints it.
func keygenLine(k gossh.PublicKey, typ string) string {
	return "256 " + sshprov.Fingerprint(k) + " root@web-01 (" + typ + ")"
}

func adminSession(t *testing.T, f *fixture) *browser {
	t.Helper()
	b := newBrowser(t, f)
	if resp, body := b.login(t, "admin", adminPassword); resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d %v", resp.StatusCode, body)
	}
	return b
}

func TestSessionScopesFollowAdmin(t *testing.T) {
	if got := sessionScopes(store.User{IsAdmin: true}); !slices.Equal(got, []auth.Scope{auth.ScopeRead, auth.ScopePlan, auth.ScopeHostSetup}) {
		t.Errorf("admin: %v", got)
	}
	if got := sessionScopes(store.User{}); !slices.Equal(got, []auth.Scope{auth.ScopeRead, auth.ScopePlan}) {
		t.Errorf("not an admin: %v", got)
	}
	for _, sc := range append(sessionScopes(store.User{IsAdmin: true}), sessionScopes(store.User{})...) {
		if sc == auth.ScopeAdmin || sc == auth.ScopeApprove {
			t.Errorf("a session carries %s", sc)
		}
	}
}

// The whole flow of the web UI with an admin's session: setup command, add
// host, confirm its key from the pasted output, scan it.
func TestHostSetupWithSession(t *testing.T) {
	sc := &fakeScans{}
	f := setup(t, func(o *Options) { o.Scans = sc })
	b := adminSession(t, f)

	if resp, who := b.do(t, http.MethodGet, "/api/v1/whoami", false, nil); resp.StatusCode != http.StatusOK || joinAny(who["scopes"]) != "read,plan,host-setup" {
		t.Errorf("whoami scopes: %v", who["scopes"])
	}

	resp, body := b.do(t, http.MethodGet, "/api/v1/host-setup", false, nil)
	k, _ := f.st.SSHKeyByName(t.Context(), "default")
	want, _ := hostsetup.Command(k.PublicKey)
	if resp.StatusCode != http.StatusOK || str(body, "command") != want || str(body, "removal_command") != hostsetup.Removal ||
		str(body, "user") != "provenum-collect" || str(body, "home") != "/var/lib/provenum-collect" || str(body, "cli_command") != "provenum" ||
		str(body, "authorized_keys_line") != `restrict,command="sudo /usr/bin/provenum-collect" `+k.PublicKey {
		t.Fatalf("host-setup: %d %v", resp.StatusCode, body)
	}

	ed, ec := newKey(t), newECDSAKey(t)
	f.keys.set("192.0.2.10", ed, ec)
	// Only SSH installed mode with the user provenum-collect: never temporary
	// mode (the server key would be root) nor another account, not even
	// provenum (the Provenum server's own user).
	for _, req := range []HostRequest{
		{Name: "web-01", Address: "192.0.2.10", Mode: "ssh-temporary"},
		{Name: "web-01", Address: "192.0.2.10", Mode: "upload"},
		{Name: "web-01", Address: "192.0.2.10", User: "root"},
		{Name: "web-01", Address: "192.0.2.10", User: "provenum"},
	} {
		if resp, body := b.do(t, http.MethodPost, "/api/v1/hosts", true, req); resp.StatusCode != http.StatusForbidden {
			t.Errorf("create %+v: %d %v", req, resp.StatusCode, body)
		}
	}
	resp, body = b.do(t, http.MethodPost, "/api/v1/hosts", true, HostRequest{Name: "web-01", Address: "192.0.2.10", Port: 2222})
	if h := asHost(t, body); resp.StatusCode != http.StatusCreated || h.KeyStatus != "pending_host_key" || h.Port != 2222 || len(h.OfferedKeys) != 2 {
		t.Fatalf("create: %d %v", resp.StatusCode, body)
	}

	// The output of the setup command, pasted as it is (RSA is not offered
	// here, so its line is ignored): the Ed25519 key is confirmed, the
	// server's first choice.
	pasted := "provenum: done. Paste these lines into Provenum to confirm the host key:\n" +
		keygenLine(ec, "ECDSA") + "\n" + keygenLine(ed, "ED25519") + "\n3072 SHA256:HgR6HaV/AD0sFMzrZMIkX34M8OK2xiNjlmXn8sg4vwA root@web-01 (RSA)\n"
	resp, body = b.do(t, http.MethodPost, "/api/v1/hosts/web-01/host-key", true, map[string]string{"text": pasted})
	if h := asHost(t, body); resp.StatusCode != http.StatusOK || h.KeyStatus != "confirmed" || h.HostKey == nil || h.HostKey.Fingerprint != sshprov.Fingerprint(ed) {
		t.Fatalf("confirm: %d %v", resp.StatusCode, body)
	}
	if audit, _ := f.st.ListAudit(t.Context(), 1); len(audit) != 1 || audit[0].Action != "host.key.confirm" || !strings.HasPrefix(audit[0].Actor, "session:") {
		t.Errorf("audit: %+v", audit)
	}
	// Confirmed once: the session cannot confirm again.
	if resp, body := b.do(t, http.MethodPost, "/api/v1/hosts/web-01/host-key", true, map[string]string{"text": pasted}); resp.StatusCode != http.StatusForbidden ||
		!strings.Contains(str(body, "error"), "already confirmed") {
		t.Errorf("confirm again: %d %v", resp.StatusCode, body)
	}

	// Scans: named hosts only.
	if resp, body := b.do(t, http.MethodPost, "/api/v1/scans", true, map[string]any{"hosts": []string{}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("scan all with a session: %d %v", resp.StatusCode, body)
	}
	if resp, body := b.do(t, http.MethodPost, "/api/v1/scans", true, map[string]any{"hosts": []string{"web-01"}}); resp.StatusCode != http.StatusAccepted || str(body, "id") != "job-1" {
		t.Errorf("scan web-01: %d %v", resp.StatusCode, body)
	}
	if len(sc.started) != 1 || strings.Join(sc.started[0], ",") != "web-01" {
		t.Errorf("scans started: %v", sc.started)
	}
	// Without the CSRF header nothing changes.
	if resp, _ := b.do(t, http.MethodPost, "/api/v1/hosts", false, HostRequest{Name: "web-02"}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("create without the CSRF header: %d", resp.StatusCode)
	}
}

func joinAny(v any) string {
	l, _ := v.([]any)
	var out []string
	for _, e := range l {
		s, _ := e.(string)
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

// After a key change the server refuses a session's confirmation itself,
// whatever the UI shows; an admin token still can (provenum hosts
// confirm-key).
func TestHostSetupRefusesMismatch(t *testing.T) {
	f := setup(t)
	b := adminSession(t, f)
	old, changed := newKey(t), newKey(t)
	f.keys.set("192.0.2.20", old)
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "db-01", Address: "192.0.2.20", Fingerprint: sshprov.Fingerprint(old)}); code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, body)
	}
	h, _ := f.st.HostByName(t.Context(), "db-01")
	h.KeyStatus, h.OfferedKeys = store.KeyMismatch, []string{sshprov.FormatKey(changed)}
	if err := f.st.UpdateHost(t.Context(), h, nil); err != nil {
		t.Fatal(err)
	}
	f.keys.set("192.0.2.20", changed)

	for _, req := range []map[string]string{
		{"fingerprint": sshprov.Fingerprint(changed)},
		{"text": keygenLine(changed, "ED25519")},
	} {
		resp, body := b.do(t, http.MethodPost, "/api/v1/hosts/db-01/host-key", true, req)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(str(body, "error"), "host_key_mismatch") ||
			!strings.Contains(str(body, "error"), "provenum hosts confirm-key db-01") {
			t.Errorf("session confirms after a key change: %d %v", resp.StatusCode, body)
		}
	}
	if h, _ := f.st.HostByName(t.Context(), "db-01"); h.KeyStatus != store.KeyMismatch || !strings.Contains(h.HostKey, strings.Fields(sshprov.FormatKey(old))[1]) {
		t.Errorf("host changed: %s %s", h.KeyStatus, h.HostKey)
	}
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/db-01/host-key", f.admin, map[string]string{"fingerprint": sshprov.Fingerprint(changed)}); code != http.StatusOK {
		t.Errorf("admin token after a key change: %d %v", code, body)
	}
}

// Nothing is confirmed unless a pasted fingerprint matches an offered key
// exactly; a pasted key of an offered type with another fingerprint stops
// the confirmation even if another line matches.
func TestHostSetupPastedText(t *testing.T) {
	f := setup(t)
	b := adminSession(t, f)
	ed, ec := newKey(t), newECDSAKey(t)
	f.keys.set("192.0.2.30", ed, ec)
	if resp, body := b.do(t, http.MethodPost, "/api/v1/hosts", true, HostRequest{Name: "app-01", Address: "192.0.2.30"}); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %v", resp.StatusCode, body)
	}
	fp := sshprov.Fingerprint(ed)
	for name, tc := range map[string]struct {
		text string
		code int
		msg  string
	}{
		"no fingerprint":          {"provenum: done.\n", http.StatusBadRequest, "no SHA256 fingerprint"},
		"cut short":               {fp[:len(fp)-1] + " (ED25519)", http.StatusBadRequest, "no SHA256 fingerprint"},
		"longer than one":         {fp + "AAAA (ED25519)", http.StatusBadRequest, "no SHA256 fingerprint"},
		"another key":             {keygenLine(newKey(t), "ED25519"), http.StatusConflict, "not the host's own"},
		"another key, no type":    {sshprov.Fingerprint(newKey(t)), http.StatusConflict, "nothing was changed"},
		"other Ed25519, ECDSA ok": {keygenLine(newKey(t), "ED25519") + "\n" + keygenLine(ec, "ECDSA"), http.StatusConflict, "not the host's own"},
		"too long":                {strings.Repeat("x", maxPasted+1), http.StatusBadRequest, "at most"},
	} {
		resp, body := b.do(t, http.MethodPost, "/api/v1/hosts/app-01/host-key", true, map[string]string{"text": tc.text})
		if resp.StatusCode != tc.code || !strings.Contains(str(body, "error"), tc.msg) {
			t.Errorf("%s: %d %v", name, resp.StatusCode, body)
		}
	}
	if resp, _ := b.do(t, http.MethodPost, "/api/v1/hosts/app-01/host-key", true, map[string]string{"text": keygenLine(ed, "ED25519"), "fingerprint": fp}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("text and fingerprint: %d", resp.StatusCode)
	}
	if h, _ := f.st.HostByName(t.Context(), "app-01"); h.KeyStatus != store.KeyPending || h.HostKey != "" {
		t.Fatalf("confirmed despite no exact match: %s", h.KeyStatus)
	}
	// One exact line is enough; the ECDSA key alone is confirmed when only
	// it is pasted.
	resp, body := b.do(t, http.MethodPost, "/api/v1/hosts/app-01/host-key", true, map[string]string{"text": keygenLine(ec, "ECDSA")})
	if h := asHost(t, body); resp.StatusCode != http.StatusOK || h.HostKey == nil || h.HostKey.Fingerprint != sshprov.Fingerprint(ec) {
		t.Errorf("ECDSA line: %d %v", resp.StatusCode, body)
	}
}

// The host-setup scope opens five routes and nothing else of admin: no
// tokens (there is no user management API), no settings or feeds, no
// archiving, restoring, purging or key scans, no import, no ingest tokens.
func TestHostSetupScopeIsNarrow(t *testing.T) {
	f := setup(t)
	f.keys.set("192.0.2.40", newKey(t))
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "web-09", Address: "192.0.2.40"}); code != http.StatusCreated {
		t.Fatal("create")
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/web-09/archive", f.admin, nil); code != http.StatusOK {
		t.Fatal("archive")
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "web-10", Address: "192.0.2.40"}); code != http.StatusCreated {
		t.Fatal("create")
	}
	b := adminSession(t, f)
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/tokens"},
		{http.MethodPost, "/api/v1/tokens"},
		{http.MethodDelete, "/api/v1/tokens/t1"},
		{http.MethodDelete, "/api/v1/hosts/web-09"},
		{http.MethodPost, "/api/v1/hosts/web-10/archive"},
		{http.MethodPost, "/api/v1/hosts/web-09/restore"},
		{http.MethodPost, "/api/v1/hosts/web-10/keyscan"},
		{http.MethodPost, "/api/v1/hosts/import"},
		{http.MethodPost, "/api/v1/hosts/web-10/ingest-token"},
		{http.MethodPost, "/api/v1/feeds/sync"},
		{http.MethodGet, "/api/v1/feeds/export"},
		{http.MethodPost, "/api/v1/feeds/import"},
	} {
		if resp, body := b.do(t, r.method, r.path, true, map[string]any{}); resp.StatusCode != http.StatusForbidden || !strings.Contains(str(body, "error"), "admin scope") {
			t.Errorf("%s %s with a session: %d %v", r.method, r.path, resp.StatusCode, body)
		}
	}
	if h, _ := f.st.HostByName(t.Context(), "web-09"); !h.Archived() {
		t.Error("web-09 was restored or purged")
	}
	if h, _ := f.st.HostByName(t.Context(), "web-10"); h.Archived() {
		t.Error("web-10 was archived")
	}
}

// A host added while it cannot be reached is stored (pending, with the
// reason), so the UI can resume it: the paste step scans again, and the host
// is confirmed once it answers. Nothing is trusted before.
func TestHostSetupUnreachableHostResumes(t *testing.T) {
	f := setup(t)
	b := adminSession(t, f)
	resp, body := b.do(t, http.MethodPost, "/api/v1/hosts", true, HostRequest{Name: "late-01", Address: "192.0.2.50"})
	if h := asHost(t, body); resp.StatusCode != http.StatusCreated || h.KeyStatus != "pending_host_key" || !strings.Contains(h.KeyError, "connection refused") || len(h.OfferedKeys) != 0 {
		t.Fatalf("create while unreachable: %d %v", resp.StatusCode, body)
	}
	// After a reload the UI reads the host: pending, with the reason.
	resp, body = b.do(t, http.MethodGet, "/api/v1/hosts/late-01", false, nil)
	if h := asHost(t, body); resp.StatusCode != http.StatusOK || h.KeyStatus != "pending_host_key" || h.KeyError == "" {
		t.Fatalf("read it again: %d %v", resp.StatusCode, body)
	}
	k := newKey(t)
	paste := map[string]string{"text": keygenLine(k, "ED25519")}
	resp, body = b.do(t, http.MethodPost, "/api/v1/hosts/late-01/host-key", true, paste)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(str(body, "error"), "cannot be reached now") {
		t.Fatalf("confirm while unreachable: %d %v", resp.StatusCode, body)
	}
	f.keys.set("192.0.2.50", k)
	resp, body = b.do(t, http.MethodPost, "/api/v1/hosts/late-01/host-key", true, paste)
	if h := asHost(t, body); resp.StatusCode != http.StatusOK || h.KeyStatus != "confirmed" || h.KeyError != "" {
		t.Fatalf("confirm once it answers: %d %v", resp.StatusCode, body)
	}
}

// A session may discard a host added with a mistyped address, and only if
// its key was never confirmed and it was never scanned (ADR 0019,
// amendment): the server refuses everything else, whatever the UI shows.
func TestHostSetupDiscard(t *testing.T) {
	f := setup(t)
	b := adminSession(t, f)
	ed := newKey(t)
	f.keys.set("192.0.2.60", ed)
	create := func(req HostRequest) {
		t.Helper()
		if resp, body := b.do(t, http.MethodPost, "/api/v1/hosts", true, req); resp.StatusCode != http.StatusCreated {
			t.Fatalf("create %s: %d %v", req.Name, resp.StatusCode, body)
		}
	}
	discard := func(name string) (int, string) {
		t.Helper()
		resp, body := b.do(t, http.MethodPost, "/api/v1/hosts/"+name+"/discard", true, nil)
		return resp.StatusCode, str(body, "error")
	}
	exists := func(name string) bool {
		_, err := f.st.HostByName(t.Context(), name)
		return err == nil
	}

	// Allowed: never reached (a mistyped address), and reached but never confirmed.
	create(HostRequest{Name: "typo-01", Address: "192.0.2.61"})
	create(HostRequest{Name: "seen-01", Address: "192.0.2.60"})
	for _, name := range []string{"typo-01", "seen-01"} {
		if code, msg := discard(name); code != http.StatusOK {
			t.Errorf("discard %s: %d %s", name, code, msg)
		}
		if exists(name) {
			t.Errorf("%s was not removed", name)
		}
	}
	audit, _ := f.st.ListAudit(t.Context(), 1)
	if len(audit) != 1 || audit[0].Action != "host.discard" || audit[0].Target != "host:seen-01" || !strings.HasPrefix(audit[0].Actor, "session:") {
		t.Errorf("audit: %+v", audit)
	}
	if code, _ := discard("typo-01"); code != http.StatusNotFound {
		t.Errorf("discard of a missing host: %d", code)
	}

	// Refused: the key was confirmed, then changed.
	create(HostRequest{Name: "confirmed-01", Address: "192.0.2.60"})
	if resp, body := b.do(t, http.MethodPost, "/api/v1/hosts/confirmed-01/host-key", true, map[string]string{"text": keygenLine(ed, "ED25519")}); resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm: %d %v", resp.StatusCode, body)
	}
	create(HostRequest{Name: "changed-01", Address: "192.0.2.60"})
	h, _ := f.st.HostByName(t.Context(), "changed-01")
	h.HostKey, h.KeyStatus, h.OfferedKeys = sshprov.FormatKey(ed), store.KeyMismatch, []string{sshprov.FormatKey(newKey(t))}
	if err := f.st.UpdateHost(t.Context(), h, nil); err != nil {
		t.Fatal(err)
	}
	// Refused: scanned (a failed scan counts), and a host of another user or mode,
	// which this session could not have added.
	create(HostRequest{Name: "scanned-01", Address: "192.0.2.62"})
	scanned, _ := f.st.HostByName(t.Context(), "scanned-01")
	now := f.api.now()
	if err := f.st.RecordScan(t.Context(), store.ScanRun{HostID: scanned.ID, Trigger: "manual", StartedAt: now, FinishedAt: now, Status: "failed", Error: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "other-user", Address: "192.0.2.63", User: "deploy"}); code != http.StatusCreated {
		t.Fatalf("create other-user: %d %v", code, body)
	}
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "temp-01", Address: "192.0.2.64", Mode: "ssh-temporary"}); code != http.StatusCreated {
		t.Fatalf("create temp-01: %d %v", code, body)
	}
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "up-01", Mode: "upload"}); code != http.StatusCreated {
		t.Fatalf("create up-01: %d %v", code, body)
	}
	create(HostRequest{Name: "archived-01", Address: "192.0.2.65"})
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/archived-01/archive", f.admin, nil); code != http.StatusOK {
		t.Fatal("archive")
	}
	for name, want := range map[string]struct {
		code int
		msg  string
	}{
		"confirmed-01": {http.StatusConflict, "host key was confirmed"},
		"changed-01":   {http.StatusConflict, "host key was confirmed"},
		"scanned-01":   {http.StatusConflict, "it was scanned"},
		"temp-01":      {http.StatusConflict, "not in SSH installed mode"},
		"up-01":        {http.StatusConflict, "not in SSH installed mode"},
		"archived-01":  {http.StatusConflict, "archived"},
		"other-user":   {http.StatusForbidden, "only hosts with the user provenum-collect"},
	} {
		if code, msg := discard(name); code != want.code || !strings.Contains(msg, want.msg) {
			t.Errorf("discard %s: %d %q, want %d %q", name, code, msg, want.code, want.msg)
		}
		if !exists(name) {
			t.Errorf("%s was removed although refused", name)
		}
	}
	// Without the CSRF header nothing changes.
	create(HostRequest{Name: "csrf-01", Address: "192.0.2.66"})
	if resp, _ := b.do(t, http.MethodPost, "/api/v1/hosts/csrf-01/discard", false, nil); resp.StatusCode != http.StatusForbidden || !exists("csrf-01") {
		t.Errorf("discard without the CSRF header: %d", resp.StatusCode)
	}
	// A token with the admin scope may discard under the same rule.
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/csrf-01/discard", f.admin, nil); code != http.StatusOK || exists("csrf-01") {
		t.Errorf("discard with the admin token: %d %v", code, body)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/confirmed-01/discard", f.admin, nil); code != http.StatusConflict {
		t.Errorf("admin token, confirmed host: %d", code)
	}
}

// Only sessions carry host-setup: no token can be created with it.
func TestTokensCannotCarryHostSetup(t *testing.T) {
	if _, err := auth.ParseScopes([]string{"host-setup"}); err == nil {
		t.Error("ParseScopes accepted host-setup")
	}
	for _, kind := range []store.TokenKind{store.TokenUser, store.TokenAI} {
		if err := auth.CheckScopes(kind, []auth.Scope{auth.ScopeRead, auth.ScopeHostSetup}, ""); err == nil {
			t.Errorf("%s token with host-setup accepted", kind)
		}
	}
	f := setup(t)
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/tokens", f.admin, map[string]any{"name": "x", "kind": "user", "scopes": []string{"read", "host-setup"}}); code != http.StatusBadRequest {
		t.Errorf("create token with host-setup: %d %v", code, body)
	}
}

func TestParsePasted(t *testing.T) {
	fp := "SHA256:+Cl12QTO4O6MIjckY3TsHRVE26KLnhOooeR0wVrocKQ"
	for name, tc := range map[string]struct {
		text string
		want []pastedFingerprint
	}{
		"keygen line":      {"256 " + fp + " root@h (ED25519)", []pastedFingerprint{{fp, "ED25519"}}},
		"bare":             {fp, []pastedFingerprint{{fp, ""}}},
		"windows newlines": {"256 " + fp + " root@h (ED25519)\r\n", []pastedFingerprint{{fp, "ED25519"}}},
		"comment with ()":  {"256 " + fp + " root@h (old) (ECDSA)", []pastedFingerprint{{fp, "ECDSA"}}},
		"two on one line":  {fp + " " + fp + " (RSA)", []pastedFingerprint{{fp, ""}, {fp, ""}}},
		"longer":           {fp + "x", nil},
		"md5":              {"MD5:aa:bb", nil},
	} {
		if got := parsePasted(tc.text); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// An address can carry no shell: the web UI writes it into the scp line of
// "Add host", so the server refuses anything but an IP address or a DNS name
// on every way a host comes in (web UI session, API with a token, import),
// and stores nothing.
func TestHostAddressCarriesNoShell(t *testing.T) {
	f := setup(t)
	b := adminSession(t, f)
	for _, addr := range []string{
		"host; reboot", "$(id)", "`id`", "host && id", "host|sh", "host\nreboot", "a b", "-oProxyCommand=id",
		"host'", `host"`, "host>x", "~root", "admin@host", "host:22", "[::1];id",
	} {
		req := HostRequest{Name: "evil-01", Address: addr}
		if resp, body := b.do(t, http.MethodPost, "/api/v1/hosts", true, req); resp.StatusCode != http.StatusBadRequest || !strings.Contains(str(body, "error"), "neither an IP address nor a DNS name") {
			t.Errorf("session, %q: %d %v", addr, resp.StatusCode, body)
		}
		if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, req); code != http.StatusBadRequest {
			t.Errorf("token, %q: %d %v", addr, code, body)
		}
		if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/import", f.admin, map[string]any{"hosts": []HostRequest{req}}); code != http.StatusBadRequest {
			t.Errorf("import, %q: %d %v", addr, code, body)
		}
		// Without an address the name is used: the same rule holds for it.
		if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: addr}); code != http.StatusBadRequest {
			t.Errorf("name as address, %q: %d %v", addr, code, body)
		}
	}
	if hosts, err := f.st.ListHosts(t.Context()); err != nil || len(hosts) != 0 {
		t.Errorf("stored: %v %v", hosts, err)
	}
	// What is allowed: IPv4, IPv6, DNS names.
	f.keys.set("192.0.2.70", newKey(t))
	for i, addr := range []string{"192.0.2.70", "2001:db8::70", "web-01.example.org", "web-01.example.org."} {
		if resp, body := b.do(t, http.MethodPost, "/api/v1/hosts", true, HostRequest{Name: fmt.Sprintf("ok-%d", i), Address: addr}); resp.StatusCode != http.StatusCreated {
			t.Errorf("%q: %d %v", addr, resp.StatusCode, body)
		}
	}
}

// With Docker Compose the CLI runs through `docker compose exec`: the
// server names that command (cli_command) in the host-setup answer, for
// the web UI, and in its own errors about a changed key.
func TestCLICommandInHints(t *testing.T) {
	const cli = "docker compose exec provenum provenum"
	f := setup(t, func(o *Options) { o.CLI = cli })
	b := adminSession(t, f)
	if resp, body := b.do(t, http.MethodGet, "/api/v1/host-setup", false, nil); resp.StatusCode != http.StatusOK || str(body, "cli_command") != cli {
		t.Fatalf("host-setup: %d %v", resp.StatusCode, body)
	}
	old, changed := newKey(t), newKey(t)
	f.keys.set("192.0.2.21", old)
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "db-02", Address: "192.0.2.21", Fingerprint: sshprov.Fingerprint(old)}); code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, body)
	}
	h, _ := f.st.HostByName(t.Context(), "db-02")
	h.KeyStatus, h.OfferedKeys = store.KeyMismatch, []string{sshprov.FormatKey(changed)}
	if err := f.st.UpdateHost(t.Context(), h, nil); err != nil {
		t.Fatal(err)
	}
	resp, body := b.do(t, http.MethodPost, "/api/v1/hosts/db-02/host-key", true, map[string]string{"fingerprint": sshprov.Fingerprint(changed)})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(str(body, "error"), "`"+cli+" hosts confirm-key db-02`") {
		t.Errorf("mismatch: %d %v", resp.StatusCode, body)
	}
}

// A host name can carry no shell either: the web UI and the server write it
// into commands operators copy (`provenum hosts confirm-key NAME`, remove,
// purge, restore). Names with shell characters, spaces, newlines or a
// leading hyphen or dot (an option to the CLI) are refused on every way a
// host comes in, also when an upload host is added, and nothing is stored.
func TestHostNameCarriesNoShell(t *testing.T) {
	f := setup(t)
	b := adminSession(t, f)
	for _, name := range []string{
		"web; reboot", "$(id)", "`id`", "web&&id", "web|sh", "web\nreboot", "a b", "-oProxyCommand=id", "--fingerprint",
		".hidden", "web'", `web"`, "web>x", "~root", "admin@web", "web:22", "web/../x", "web$HOME", "web*", "web\\x", "web\t", "",
		strings.Repeat("a", 254),
	} {
		const msg = "use letters, digits"
		req := HostRequest{Name: name, Address: "192.0.2.80"}
		if resp, body := b.do(t, http.MethodPost, "/api/v1/hosts", true, req); resp.StatusCode != http.StatusBadRequest || !strings.Contains(str(body, "error"), msg) {
			t.Errorf("session, %q: %d %v", name, resp.StatusCode, body)
		}
		if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, req); code != http.StatusBadRequest || !strings.Contains(str(body, "error"), msg) {
			t.Errorf("token, %q: %d %v", name, code, body)
		}
		if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: name, Mode: "upload"}); code != http.StatusBadRequest {
			t.Errorf("upload host, %q: %d %v", name, code, body)
		}
		if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/import", f.admin, map[string]any{"hosts": []HostRequest{req}}); code != http.StatusBadRequest {
			t.Errorf("import, %q: %d %v", name, code, body)
		}
	}
	if hosts, err := f.st.ListHosts(t.Context()); err != nil || len(hosts) != 0 {
		t.Errorf("stored: %v %v", hosts, err)
	}
	// What is allowed: letters, digits, '.', '_' and '-', not first.
	f.keys.set("192.0.2.80", newKey(t))
	for _, name := range []string{"web-01", "web_01.example.org", "DB1", "a", strings.Repeat("a", 253)} {
		if resp, body := b.do(t, http.MethodPost, "/api/v1/hosts", true, HostRequest{Name: name, Address: "192.0.2.80"}); resp.StatusCode != http.StatusCreated {
			t.Errorf("%q: %d %v", name, resp.StatusCode, body)
		}
	}
}
