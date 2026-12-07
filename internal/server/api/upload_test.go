package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

func uploadSnapshot(at time.Time, opensslVersion string) []byte {
	s := model.Snapshot{Schema: 1, CollectedAt: at, Agent: model.Agent{Name: "provenum-collect", Version: "0.1.0"},
		Collectors: []model.CollectorRun{{Name: "dpkg", Status: model.StatusOK}},
		Packages: []model.Package{{Name: "openssl", Arch: "amd64", Version: opensslVersion, SourceName: "openssl",
			SourceVersion: opensslVersion, Status: "installed"}}}
	b, _ := json.Marshal(s)
	return b
}

// post sends a raw body with optional Content-Encoding.
func (f *fixture) post(t *testing.T, path, token string, body []byte, encoding string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.srv.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var m map[string]any
	raw, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m
}

func gzipped(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

func (f *fixture) ingestToken(t *testing.T, host string) string {
	t.Helper()
	code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/"+host+"/ingest-token", f.admin, nil)
	if code != http.StatusCreated {
		t.Fatalf("ingest token for %s: %d %v", host, code, body)
	}
	secret := field[string](t, body, "secret")
	if !strings.HasPrefix(secret, "pvn_ing_") || field[string](t, body, "token", "kind") != "ingest" {
		t.Fatalf("token %v", body)
	}
	return secret
}

func TestUploadHost(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "db-01", Mode: "upload"}); code != http.StatusCreated ||
		field[string](t, body, "key_status") != "none" {
		t.Fatalf("create upload host: %d %v", code, body)
	}
	if f.keys.scans != 0 {
		t.Error("the server contacted an upload host")
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "db-02", Mode: "upload", Fingerprint: "SHA256:" + strings.Repeat("A", 43)}); code != http.StatusBadRequest {
		t.Errorf("upload host with fingerprint: %d", code)
	}
	tok := f.ingestToken(t, "db-01")
	t0 := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	f.now.Store(t0.Unix())

	code, body := f.post(t, "/api/v1/snapshots", tok, uploadSnapshot(t0, "3.0.11-1"), "")
	if code != http.StatusOK || body["host"] != "db-01" || field[float64](t, body, "journal_entries") != 1 {
		t.Fatalf("first upload: %d %v", code, body)
	}
	if h, _ := f.st.HostByName(ctx, "db-01"); !slices.Equal(f.hostsChanged(), []string{h.ID}) {
		t.Errorf("findings not recomputed after the upload: %q", f.hostsChanged())
	}
	f.now.Store(t0.Add(15 * time.Minute).Unix())
	code, body = f.post(t, "/api/v1/snapshots", tok, gzipped(uploadSnapshot(t0.Add(15*time.Minute), "3.0.12-1")), "gzip")
	if code != http.StatusOK || field[float64](t, body, "journal_entries") != 1 {
		t.Fatalf("gzip upload: %d %v", code, body)
	}
	h, _ := f.st.HostByName(ctx, "db-01")
	j, _ := f.st.Journal(ctx, store.JournalQuery{HostID: h.ID})
	if len(j) != 2 || j[0].Change != "changed" || j[0].NewValue != "3.0.12-1" {
		t.Errorf("journal %+v", j)
	}
	snap, err := f.st.LatestSnapshot(ctx, h.ID)
	if err != nil || !snap.CollectedAt.Equal(t0.Add(15*time.Minute)) || !bytes.Contains(snap.JSON, []byte("3.0.12-1")) {
		t.Errorf("stored snapshot %v %v", snap.CollectedAt, err)
	}
	last, _ := f.st.LastScans(ctx)
	if last[h.ID].Trigger != "upload" || last[h.ID].Status != "ok" {
		t.Errorf("run %+v", last[h.ID])
	}

	// The same upload again (a retry): accepted, nothing changes.
	f.now.Store(t0.Add(16 * time.Minute).Unix())
	if code, body := f.post(t, "/api/v1/snapshots", tok, uploadSnapshot(t0.Add(15*time.Minute), "3.0.12-1"), ""); code != http.StatusOK ||
		body["duplicate"] != true || field[float64](t, body, "journal_entries") != 0 {
		t.Errorf("duplicate: %d %v", code, body)
	}
	if a, _ := f.st.AssetByHost(ctx, h.ID); !a.LastSeen.Equal(t0.Add(15 * time.Minute)) {
		t.Errorf("a duplicate moved last_seen to %s", a.LastSeen)
	}
	// The host's clock jumped back: ordered by receipt, accepted, reported.
	f.now.Store(t0.Add(30 * time.Minute).Unix())
	code, body = f.post(t, "/api/v1/snapshots", tok, uploadSnapshot(t0.Add(-time.Hour), "3.0.12-1"), "")
	if code != http.StatusOK || field[float64](t, body, "clock_skew_seconds") != -90*60 ||
		!strings.Contains(fmt.Sprint(body["warnings"]), "1h30m0s behind") {
		t.Errorf("clock back: %d %v", code, body)
	}
	code, body, _ = f.do(t, http.MethodGet, "/api/v1/hosts/db-01", f.admin, nil)
	if code != http.StatusOK || field[float64](t, body, "coverage_summary", "clock_skew_seconds") != -90*60 ||
		field[string](t, body, "asset", "last_seen") != t0.Add(30*time.Minute).Format(time.RFC3339) || field[bool](t, body, "asset", "stale") {
		t.Errorf("host after a clock jump: %d %v", code, body)
	}

	// Invalid, wrong encoding, not gzip.
	if code, _ := f.post(t, "/api/v1/snapshots", tok, []byte(`{"schema":7}`), ""); code != http.StatusBadRequest {
		t.Errorf("invalid: %d", code)
	}
	if last, _ := f.st.LastScans(ctx); last[h.ID].Status != "failed" {
		t.Errorf("an invalid upload is not recorded: %+v", last[h.ID])
	}
	if cov, _ := f.st.CoverageByHost(ctx, h.ID); len(cov) != 1 || cov[0].Status != "failed" {
		t.Errorf("coverage after an invalid upload: %+v", cov)
	}
	if code, _ := f.post(t, "/api/v1/snapshots", tok, uploadSnapshot(t0.Add(time.Hour), "x"), "br"); code != http.StatusUnsupportedMediaType {
		t.Errorf("brotli: %d", code)
	}
	if code, _ := f.post(t, "/api/v1/snapshots", tok, []byte("plain"), "gzip"); code != http.StatusBadRequest {
		t.Errorf("not gzip: %d", code)
	}
	if snap, _ := f.st.LatestSnapshot(ctx, h.ID); !bytes.Contains(snap.JSON, []byte("3.0.12-1")) {
		t.Error("a refused upload replaced the stored snapshot")
	}
}

// A host whose inventory never changes stays current: each upload has its
// own collected_at, so it is no duplicate and counts as seen.
func TestUnchangedUploadHostStaysCurrent(t *testing.T) {
	f := setup(t)
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "db-01", Mode: "upload"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	tok := f.ingestToken(t, "db-01")
	t0 := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	for i, at := range []time.Time{t0, t0.Add(23 * time.Hour)} {
		f.now.Store(at.Unix())
		if code, body := f.post(t, "/api/v1/snapshots", tok, uploadSnapshot(at, "3.0.11-1"), ""); code != http.StatusOK || body["duplicate"] == true {
			t.Fatalf("upload %d: %d %v", i, code, body)
		}
	}
	// 25 h after the first upload, 2 h after the second: not stale (24 h).
	f.now.Store(t0.Add(25 * time.Hour).Unix())
	code, body, _ := f.do(t, http.MethodGet, "/api/v1/hosts/db-01", f.admin, nil)
	if code != http.StatusOK || field[bool](t, body, "asset", "stale") ||
		field[string](t, body, "asset", "last_seen") != t0.Add(23*time.Hour).Format(time.RFC3339) {
		t.Errorf("host: %d %v", code, body)
	}
}

func TestUploadTokenScope(t *testing.T) {
	f := setup(t)
	for _, hr := range []HostRequest{{Name: "db-01", Mode: "upload"}, {Name: "db-02", Mode: "upload"}} {
		if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, hr); code != http.StatusCreated {
			t.Fatal(code)
		}
	}
	f.keys.set("web-01", newKey(t))
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "web-01"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	tok := f.ingestToken(t, "db-01")
	snap := uploadSnapshot(time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC), "1")

	// An ingest token can upload, and do nothing else.
	for _, p := range []string{"/api/v1/hosts", "/api/v1/journal", "/api/v1/hosts/db-01", "/api/v1/tokens"} {
		if code, _, _ := f.do(t, http.MethodGet, p, tok, nil); code != http.StatusForbidden {
			t.Errorf("GET %s with an ingest token: %d", p, code)
		}
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/db-02/ingest-token", tok, nil); code != http.StatusForbidden {
		t.Errorf("ingest token creating tokens: %d", code)
	}
	// Other tokens cannot upload.
	if code, _ := f.post(t, "/api/v1/snapshots", f.admin, snap, ""); code != http.StatusForbidden {
		t.Errorf("admin token uploading: %d", code)
	}
	// Ingest tokens only for upload hosts; ingest tokens not via /tokens.
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/web-01/ingest-token", f.admin, nil); code != http.StatusConflict {
		t.Errorf("ingest token for an SSH host: %d", code)
	}
	if code, body := f.createToken(t, f.admin, CreateTokenRequest{Name: "x", Kind: "ingest", Scopes: []string{"ingest"}}); code != http.StatusBadRequest ||
		!strings.Contains(field[string](t, body, "error"), "ingest-token") {
		t.Errorf("ingest token via /tokens: %d %v", code, body)
	}

	// A new token replaces the old one.
	tok2 := f.ingestToken(t, "db-01")
	if code, _ := f.post(t, "/api/v1/snapshots", tok, snap, ""); code != http.StatusUnauthorized {
		t.Errorf("replaced token still works: %d", code)
	}
	if code, _ := f.post(t, "/api/v1/snapshots", tok2, snap, ""); code != http.StatusOK {
		t.Errorf("new token: %d", code)
	}
	// Archiving the host revokes its token, and it gets no new one.
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/db-01/archive", f.admin, nil); code != http.StatusOK {
		t.Fatal(code)
	}
	if code, _ := f.post(t, "/api/v1/snapshots", tok2, snap, ""); code != http.StatusUnauthorized {
		t.Errorf("token of an archived host: %d", code)
	}
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts/db-01/ingest-token", f.admin, nil); code != http.StatusConflict {
		t.Errorf("ingest token for an archived host: %d", code)
	}
}

func TestImportRefusesModeChangeToUpload(t *testing.T) {
	f := setup(t)
	f.keys.set("web-01", newKey(t))
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "web-01"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	code, body, _ := f.do(t, http.MethodPost, "/api/v1/hosts/import", f.admin, map[string]any{"hosts": []HostRequest{
		{Name: "new-01", Mode: "upload"}, {Name: "web-01", Mode: "upload"}}})
	if code != http.StatusConflict || !strings.Contains(field[string](t, body, "error"), "cannot change mode") {
		t.Fatalf("%d %v", code, body)
	}
	if _, err := f.st.HostByName(context.Background(), "new-01"); err == nil {
		t.Error("a refused import wrote hosts")
	}
	code, body, _ = f.do(t, http.MethodPost, "/api/v1/hosts/import", f.admin, map[string]any{"hosts": []HostRequest{{Name: "new-01", Mode: "upload"}}})
	if code != http.StatusOK || mustJSON(body) == "" {
		t.Fatalf("%d %v", code, body)
	}
	if h, _ := f.st.HostByName(context.Background(), "new-01"); h.KeyStatus != store.KeyNone {
		t.Errorf("imported upload host: %+v", h)
	}
}

func TestUploadTooLarge(t *testing.T) {
	f := setup(t)
	if code, _, _ := f.do(t, http.MethodPost, "/api/v1/hosts", f.admin, HostRequest{Name: "db-01", Mode: "upload"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	tok := f.ingestToken(t, "db-01")
	// 65 MiB of zeros compresses to ~65 KiB: the uncompressed limit applies.
	bomb := gzipped(make([]byte, 65<<20))
	if code, body := f.post(t, "/api/v1/snapshots", tok, bomb, "gzip"); code != http.StatusRequestEntityTooLarge ||
		!strings.Contains(field[string](t, body, "error"), "uncompressed") {
		t.Errorf("gzip bomb: %d %v", code, body)
	}
}
