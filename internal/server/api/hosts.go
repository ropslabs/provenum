package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/ropslabs/provenum/internal/server/auth"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/store"
)

// KeyScanner fetches the host keys a host offers (providers/ssh.Scanner).
type KeyScanner interface {
	Scan(ctx context.Context, user, address string, port int) ([]gossh.PublicKey, error)
}

// HostKeyInfo describes one SSH host key.
type HostKeyInfo struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Key         string `json:"key"`
}

// HostInfo is a host as the API shows it.
type HostInfo struct {
	Name        string        `json:"name"`
	Address     string        `json:"address"`
	Port        int           `json:"port"`
	User        string        `json:"user"`
	Mode        string        `json:"mode"`
	Labels      []string      `json:"labels"`
	KeyStatus   string        `json:"key_status"`
	HostKey     *HostKeyInfo  `json:"host_key,omitempty"`
	OfferedKeys []HostKeyInfo `json:"offered_keys"`
	KeyError    string        `json:"key_error,omitempty"`
	LastScan    *LastScan     `json:"last_scan,omitempty"`
	// Asset is absent until a snapshot of the host has been ingested.
	Asset           *AssetInfo       `json:"asset,omitempty"`
	CoverageSummary *CoverageSummary `json:"coverage_summary,omitempty"`
	Coverage        []CoverageInfo   `json:"coverage,omitempty"` // single host only
	CreatedAt       time.Time        `json:"created_at"`
	UpdatedAt       time.Time        `json:"updated_at"`
}

func keyInfo(s string) (HostKeyInfo, bool) {
	k, err := sshprov.ParseKey(s)
	if err != nil {
		return HostKeyInfo{}, false
	}
	return HostKeyInfo{Type: k.Type(), Fingerprint: sshprov.Fingerprint(k), Key: s}, true
}

func hostInfo(h store.Host) HostInfo {
	out := HostInfo{
		Name: h.Name, Address: h.Address, Port: h.Port, User: h.User, Mode: string(h.Mode),
		Labels: h.Labels, KeyStatus: string(h.KeyStatus), OfferedKeys: []HostKeyInfo{},
		KeyError: h.KeyError, CreatedAt: h.CreatedAt, UpdatedAt: h.UpdatedAt,
	}
	if out.Labels == nil {
		out.Labels = []string{}
	}
	if k, ok := keyInfo(h.HostKey); ok {
		out.HostKey = &k
	}
	for _, s := range h.OfferedKeys {
		if k, ok := keyInfo(s); ok {
			out.OfferedKeys = append(out.OfferedKeys, k)
		}
	}
	return out
}

// HostRequest creates or (in an import) updates a host.
type HostRequest struct {
	Name    string   `json:"name"`
	Address string   `json:"address,omitempty"` // default: name
	Port    int      `json:"port,omitempty"`    // default 22
	User    string   `json:"user,omitempty"`    // default provenum
	Mode    string   `json:"mode,omitempty"`    // default ssh-installed
	Labels  []string `json:"labels,omitempty"`
	// Fingerprint (SHA256:…) confirms the host key at creation: the host is
	// stored only if it offers a key with this fingerprint.
	Fingerprint string `json:"fingerprint,omitempty"`
}

var (
	hostNameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
	hostAddrRe    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*\.?$`)
	userRe        = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	labelRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:=/-]{0,99}$`)
	fingerprintRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
)

const maxLabels = 64

// normalise validates r and fills in defaults.
func (r *HostRequest) normalise() error {
	if !hostNameRe.MatchString(r.Name) {
		return fmt.Errorf("host name %q: use letters, digits, '.', '_' or '-' (at most 253)", r.Name)
	}
	if r.Address == "" {
		r.Address = r.Name
	}
	if _, err := netip.ParseAddr(r.Address); err != nil && (len(r.Address) > 253 || !hostAddrRe.MatchString(r.Address)) {
		return fmt.Errorf("host %s: address %q is neither an IP address nor a DNS name", r.Name, r.Address)
	}
	if r.Port == 0 {
		r.Port = 22
	}
	if r.Port < 1 || r.Port > 65535 {
		return fmt.Errorf("host %s: port %d out of range", r.Name, r.Port)
	}
	if r.User == "" {
		r.User = "provenum"
	}
	if !userRe.MatchString(r.User) {
		return fmt.Errorf("host %s: user %q is not a valid login name", r.Name, r.User)
	}
	switch store.HostMode(r.Mode) {
	case "":
		r.Mode = string(store.ModeSSHInstalled)
	case store.ModeSSHInstalled, store.ModeSSHTemporary:
	case store.ModeUpload:
		if r.Fingerprint != "" {
			return fmt.Errorf("host %s: an upload host has no SSH host key to confirm", r.Name)
		}
	default:
		return fmt.Errorf("host %s: mode %q: want ssh-installed, ssh-temporary or upload", r.Name, r.Mode)
	}
	if len(r.Labels) > maxLabels {
		return fmt.Errorf("host %s: at most %d labels", r.Name, maxLabels)
	}
	for _, l := range r.Labels {
		if !labelRe.MatchString(l) {
			return fmt.Errorf("host %s: label %q: use letters, digits and . _ : = / - (at most 100)", r.Name, l)
		}
	}
	slices.Sort(r.Labels)
	r.Labels = slices.Compact(r.Labels)
	if r.Fingerprint != "" && !fingerprintRe.MatchString(r.Fingerprint) {
		return fmt.Errorf("fingerprint %q: want SHA256:<43 characters>, as `ssh-keygen -lf` prints it", r.Fingerprint)
	}
	return nil
}

func (s *Server) hostByName(w http.ResponseWriter, r *http.Request) (store.Host, bool) {
	h, err := s.store.HostByName(r.Context(), r.PathValue("name"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no host named "+r.PathValue("name"))
		return store.Host{}, false
	}
	if err != nil {
		s.internalError(w, "host lookup failed", err)
		return store.Host{}, false
	}
	return h, true
}

func (s *Server) internalError(w http.ResponseWriter, msg string, err error) {
	s.log.Error(msg, "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func (s *Server) audit(r *http.Request, action, target string, detail map[string]any) store.AuditEntry {
	b, _ := json.Marshal(detail)
	return store.AuditEntry{At: s.now().UTC(), Actor: callerFrom(r.Context()).principal.Actor(), Action: action, Target: target, Detail: string(b)}
}

func (s *Server) listHosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := s.store.ListHosts(r.Context())
	if err != nil {
		s.internalError(w, "list hosts failed", err)
		return
	}
	last, err := s.store.LastScans(r.Context())
	if err != nil {
		s.internalError(w, "list scans failed", err)
		return
	}
	assets, err := s.store.ListAssets(r.Context())
	if err != nil {
		s.internalError(w, "list assets failed", err)
		return
	}
	coverage, err := s.store.ListCoverage(r.Context())
	if err != nil {
		s.internalError(w, "list coverage failed", err)
		return
	}
	shared, err := s.store.SharedMachineIDs(r.Context())
	if err != nil {
		s.internalError(w, "machine ids failed", err)
		return
	}
	out := make([]HostInfo, 0, len(hosts))
	for _, h := range hosts {
		hi := hostInfo(h)
		if run, ok := last[h.ID]; ok {
			hi.LastScan = lastScan(run)
		}
		if a, ok := assets[h.ID]; ok {
			hi.Asset = s.assetInfo(a, hostNames(hosts, shared[h.ID]))
		}
		hi.CoverageSummary = s.coverageSummary(coverage[h.ID])
		out = append(out, hi)
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

func (s *Server) getHost(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	hi := hostInfo(h)
	last, err := s.store.LastScans(r.Context())
	if err != nil {
		s.internalError(w, "list scans failed", err)
		return
	}
	if run, ok := last[h.ID]; ok {
		hi.LastScan = lastScan(run)
	}
	if err := s.addInventory(r, h, &hi); err != nil {
		s.internalError(w, "host inventory failed", err)
		return
	}
	writeJSON(w, http.StatusOK, hi)
}

// scanKeys runs a key scan for h and records its outcome in h.OfferedKeys
// and h.KeyError.
func (s *Server) scanKeys(ctx context.Context, h *store.Host) error {
	if s.keys == nil {
		return errors.New("this server cannot scan host keys")
	}
	keys, err := s.keys.Scan(ctx, h.User, h.Address, h.Port)
	h.OfferedKeys, h.KeyError = nil, ""
	if err != nil {
		h.KeyError = err.Error()
		return err
	}
	for _, k := range keys {
		h.OfferedKeys = append(h.OfferedKeys, sshprov.FormatKey(k))
	}
	return nil
}

func matchFingerprint(keys []string, fp string) (string, bool) {
	for _, s := range keys {
		if k, ok := keyInfo(s); ok && k.Fingerprint == fp {
			return s, true
		}
	}
	return "", false
}

func fingerprints(keys []string) string {
	var fps []string
	for _, s := range keys {
		if k, ok := keyInfo(s); ok {
			fps = append(fps, k.Fingerprint+" ("+k.Type+")")
		}
	}
	if len(fps) == 0 {
		return "no key"
	}
	return strings.Join(fps, ", ")
}

func (s *Server) createHost(w http.ResponseWriter, r *http.Request) {
	var req HostRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := req.normalise(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.store.HostByName(r.Context(), req.Name); err == nil {
		writeError(w, http.StatusConflict, "a host named "+req.Name+" already exists")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, "host lookup failed", err)
		return
	}
	now := s.now().UTC().Truncate(time.Second)
	h := store.Host{
		ID: auth.NewID(), Name: req.Name, Address: req.Address, Port: req.Port, User: req.User,
		Mode: store.HostMode(req.Mode), Labels: req.Labels, KeyStatus: initialKeyStatus(req.Mode), CreatedAt: now, UpdatedAt: now,
	}
	var scanErr error
	if h.Mode != store.ModeUpload {
		scanErr = s.scanKeys(r.Context(), &h)
	}
	if req.Fingerprint != "" {
		if scanErr != nil {
			writeError(w, http.StatusBadGateway, fmt.Sprintf("cannot verify the fingerprint: %v; nothing was stored", scanErr))
			return
		}
		key, ok := matchFingerprint(h.OfferedKeys, req.Fingerprint)
		if !ok {
			writeError(w, http.StatusConflict, fmt.Sprintf("%s offers %s, not %s; nothing was stored", h.Name, fingerprints(h.OfferedKeys), req.Fingerprint))
			return
		}
		h.HostKey, h.KeyStatus, h.OfferedKeys = key, store.KeyConfirmed, nil
	}
	detail := map[string]any{"address": h.Address, "port": h.Port, "user": h.User, "mode": h.Mode, "key_status": h.KeyStatus}
	if req.Fingerprint != "" {
		detail["fingerprint"] = req.Fingerprint
	}
	err := s.store.CreateHost(r.Context(), h, s.audit(r, "host.create", "host:"+h.Name, detail))
	if errors.Is(err, store.ErrExists) {
		writeError(w, http.StatusConflict, "a host named "+req.Name+" already exists")
		return
	}
	if err != nil {
		s.internalError(w, "create host failed", err)
		return
	}
	writeJSON(w, http.StatusCreated, hostInfo(h))
}

// keyscan refreshes the keys a host offers. It never changes which key is
// trusted.
func (s *Server) keyscan(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	if h.Mode == store.ModeUpload {
		writeError(w, http.StatusBadRequest, h.Name+" is an upload host; the server never connects to it")
		return
	}
	_ = s.scanKeys(r.Context(), &h) // the outcome is in h.KeyError
	h.UpdatedAt = s.now().UTC().Truncate(time.Second)
	if err := s.store.UpdateHost(r.Context(), h, nil); err != nil {
		s.internalError(w, "update host failed", err)
		return
	}
	writeJSON(w, http.StatusOK, hostInfo(h))
}

// confirmHostKey trusts the offered key with the given fingerprint. It
// matches against the keys from the last key scan (a fingerprint pins
// exactly one key, so a stale list cannot make the server trust anything
// else) and scans again only if none matches.
func (s *Server) confirmHostKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Fingerprint string `json:"fingerprint"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if !fingerprintRe.MatchString(req.Fingerprint) {
		writeError(w, http.StatusBadRequest, "fingerprint: want SHA256:<43 characters>, as `ssh-keygen -lf` prints it")
		return
	}
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	if h.Mode == store.ModeUpload {
		writeError(w, http.StatusBadRequest, h.Name+" is an upload host; it has no SSH host key")
		return
	}
	key, found := matchFingerprint(h.OfferedKeys, req.Fingerprint)
	if !found {
		if err := s.scanKeys(r.Context(), &h); err != nil {
			writeError(w, http.StatusBadGateway, fmt.Sprintf("%s does not offer %s in its last key scan and cannot be reached now: %v", h.Name, req.Fingerprint, err))
			return
		}
		if key, found = matchFingerprint(h.OfferedKeys, req.Fingerprint); !found {
			writeError(w, http.StatusConflict, fmt.Sprintf("%s offers %s, not %s; nothing was changed", h.Name, fingerprints(h.OfferedKeys), req.Fingerprint))
			return
		}
	}
	detail := map[string]any{"fingerprint": req.Fingerprint}
	if prev, ok := keyInfo(h.HostKey); ok {
		detail["previous"] = prev.Fingerprint
	}
	h.HostKey, h.KeyStatus, h.OfferedKeys, h.KeyError = key, store.KeyConfirmed, nil, ""
	h.UpdatedAt = s.now().UTC().Truncate(time.Second)
	audit := s.audit(r, "host.key.confirm", "host:"+h.Name, detail)
	if err := s.store.UpdateHost(r.Context(), h, &audit); err != nil {
		s.internalError(w, "update host failed", err)
		return
	}
	writeJSON(w, http.StatusOK, hostInfo(h))
}

func (s *Server) deleteHost(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	err := s.store.DeleteHost(r.Context(), name, s.audit(r, "host.delete", "host:"+name, nil))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no host named "+name)
		return
	}
	if err != nil {
		s.internalError(w, "delete host failed", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// maxImport bounds the hosts of one import request.
const maxImport = 10000

// ImportResult is one host of an import answer.
type ImportResult struct {
	Result string   `json:"result"` // created, updated, unchanged
	Host   HostInfo `json:"host"`
}

// importHosts creates new hosts and updates address, port, user, mode and
// labels of existing ones. It never scans (key scans are separate requests,
// so a large import does not hold one request open for minutes) and never
// changes which host key is trusted: a host that moved to a machine with
// another key shows up as host_key_mismatch on its next connection.
func (s *Server) importHosts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hosts []HostRequest `json:"hosts"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.Hosts) == 0 || len(req.Hosts) > maxImport {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("an import needs 1 to %d hosts", maxImport))
		return
	}
	seen := map[string]bool{}
	for i := range req.Hosts {
		if err := req.Hosts[i].normalise(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Hosts[i].Fingerprint != "" {
			writeError(w, http.StatusBadRequest, "an import takes no fingerprints; confirm keys afterwards")
			return
		}
		if seen[req.Hosts[i].Name] {
			writeError(w, http.StatusBadRequest, "host "+req.Hosts[i].Name+" appears twice")
			return
		}
		seen[req.Hosts[i].Name] = true
	}
	// Moving a host between SSH and upload collection would change what
	// identifies it (host key or ingest token): refused before anything is
	// written.
	for _, hr := range req.Hosts {
		h, err := s.store.HostByName(r.Context(), hr.Name)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			s.internalError(w, "host lookup failed", err)
			return
		}
		if (h.Mode == store.ModeUpload) != (store.HostMode(hr.Mode) == store.ModeUpload) {
			writeError(w, http.StatusConflict, fmt.Sprintf("host %s: cannot change mode from %s to %s; remove the host and add it again", h.Name, h.Mode, hr.Mode))
			return
		}
	}
	now := s.now().UTC().Truncate(time.Second)
	out := make([]ImportResult, 0, len(req.Hosts))
	for _, hr := range req.Hosts {
		h, err := s.store.HostByName(r.Context(), hr.Name)
		switch {
		case errors.Is(err, store.ErrNotFound):
			h = store.Host{
				ID: auth.NewID(), Name: hr.Name, Address: hr.Address, Port: hr.Port, User: hr.User,
				Mode: store.HostMode(hr.Mode), Labels: hr.Labels, KeyStatus: initialKeyStatus(hr.Mode), CreatedAt: now, UpdatedAt: now,
			}
			detail := map[string]any{"address": h.Address, "port": h.Port, "user": h.User, "mode": h.Mode, "via": "import"}
			if err := s.store.CreateHost(r.Context(), h, s.audit(r, "host.create", "host:"+h.Name, detail)); err != nil {
				s.internalError(w, "import host failed", err)
				return
			}
			out = append(out, ImportResult{Result: "created", Host: hostInfo(h)})
		case err != nil:
			s.internalError(w, "host lookup failed", err)
			return
		case h.Address == hr.Address && h.Port == hr.Port && h.User == hr.User && string(h.Mode) == hr.Mode && slices.Equal(h.Labels, hr.Labels):
			out = append(out, ImportResult{Result: "unchanged", Host: hostInfo(h)})
		default:
			detail := map[string]any{"address": hr.Address, "port": hr.Port, "user": hr.User, "mode": hr.Mode, "via": "import"}
			h.Address, h.Port, h.User, h.Mode, h.Labels, h.UpdatedAt = hr.Address, hr.Port, hr.User, store.HostMode(hr.Mode), hr.Labels, now
			audit := s.audit(r, "host.update", "host:"+h.Name, detail)
			if err := s.store.UpdateHost(r.Context(), h, &audit); err != nil {
				s.internalError(w, "import host failed", err)
				return
			}
			out = append(out, ImportResult{Result: "updated", Host: hostInfo(h)})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

// initialKeyStatus: an SSH host waits for its key to be confirmed; an upload
// host has no SSH key at all.
func initialKeyStatus(mode string) store.KeyStatus {
	if store.HostMode(mode) == store.ModeUpload {
		return store.KeyNone
	}
	return store.KeyPending
}
