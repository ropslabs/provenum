package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/hostsetup"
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
	// SecuritySupport: installed source packages whose Debian security
	// support is limited, ends or ended (single host only; level 3).
	SecuritySupport []store.SupportLimit `json:"security_support,omitempty"`
	// Support: the OS release's support status and end (ADR 0009);
	// Updates: its pending updates in short (ADR 0015, routine updates);
	// Counts: containers and services; Actions: the open actions on it.
	// Absent until the host was matched.
	Support *store.OSSupport `json:"support,omitempty"`
	// Livepatches: the running kernel's enabled live patches (kpatch,
	// Canonical Livepatch); which advisories they cover is not checked,
	// so kernel findings stay open and a reboot is still needed (ADR 0010).
	Livepatches []string           `json:"livepatches,omitempty"`
	Updates     *store.HostUpdates `json:"updates,omitempty"`
	Counts      *store.HostCounts  `json:"counts,omitempty"`
	Actions     *HostActions       `json:"actions,omitempty"`
	// Gaps: what is not known about the host, each in short (as in the
	// summary) and with its technical detail (single host only).
	Gaps      []store.Gap `json:"gaps,omitempty"`
	CreatedAt time.Time   `json:"created_at"`
	UpdatedAt time.Time   `json:"updated_at"`
	// ArchivedAt is set for an archived host: not collected, no uploads,
	// inventory and journal kept until it is purged.
	ArchivedAt *time.Time `json:"archived_at,omitempty"`
}

// HostActions counts the open actions on a host: Alerts are P0 and P1,
// Planned P2 and P3; Top is the most urgent priority (0 to 3), -1 for none.
type HostActions struct {
	Alerts  int `json:"alerts"`
	Planned int `json:"planned"`
	Top     int `json:"top"`
}

// fleetView is what the Assets view adds to every host.
type fleetView struct {
	states  map[string]store.MatchState
	updates map[string]*store.HostUpdates
	counts  map[string]store.HostCounts
	actions map[string]*HostActions
}

func (s *Server) loadFleetView(ctx context.Context) (fleetView, error) {
	var v fleetView
	var err error
	if v.states, err = s.store.MatchStatesBrief(ctx); err != nil {
		return v, err
	}
	if v.updates, err = s.store.AllHostUpdates(ctx); err != nil {
		return v, err
	}
	if v.counts, err = s.store.HostCounts(ctx); err != nil {
		return v, err
	}
	open, err := s.store.ActionsBrief(ctx, false)
	if err != nil {
		return v, err
	}
	v.actions = hostActionCounts(open)
	return v, nil
}

// hostActionCounts counts the open actions per host: an image action with
// several containers on one host counts once there.
func hostActionCounts(open []store.Action) map[string]*HostActions {
	out := map[string]*HostActions{}
	for _, a := range open {
		seen := map[string]bool{}
		for _, t := range a.Targets {
			if seen[t.HostID] {
				continue
			}
			seen[t.HostID] = true
			ha := out[t.HostID]
			if ha == nil {
				ha = &HostActions{Top: -1}
				out[t.HostID] = ha
			}
			if a.Priority <= 1 {
				ha.Alerts++
			} else {
				ha.Planned++
			}
			if ha.Top < 0 || a.Priority < ha.Top {
				ha.Top = a.Priority
			}
		}
	}
	return out
}

// add sets the Assets view's fields of a host.
func (v fleetView) add(hostID string, hi *HostInfo) {
	if st, ok := v.states[hostID]; ok && st.OSSupport.Status != "" {
		sup := st.OSSupport
		hi.Support = &sup
	}
	if st, ok := v.states[hostID]; ok {
		hi.Livepatches = st.Kernel.Livepatches
	}
	hi.Updates = v.updates[hostID]
	if c, ok := v.counts[hostID]; ok {
		hi.Counts = &c
	}
	// No action is "none" only where the host was assessed: on a host
	// without advisory data it is unknown (principle 8).
	if a := v.actions[hostID]; a != nil {
		hi.Actions = a
	} else if st, ok := v.states[hostID]; ok && st.Status == store.MatchMatched {
		hi.Actions = &HostActions{Top: -1}
	}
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
	if h.Archived() {
		t := h.ArchivedAt
		out.ArchivedAt = &t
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
	User    string   `json:"user,omitempty"`    // default provenum-collect (hostsetup.User)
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
		r.User = hostsetup.User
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

// listHosts lists the active hosts, or with ?archived=true the archived ones.
func (s *Server) listHosts(w http.ResponseWriter, r *http.Request) {
	archived, err := strconv.ParseBool(cmp.Or(r.URL.Query().Get("archived"), "false"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "archived: want true or false")
		return
	}
	all, err := s.store.ListHosts(r.Context())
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
	fleet, err := s.loadFleetView(r.Context())
	if err != nil {
		s.internalError(w, "host states failed", err)
		return
	}
	out := make([]HostInfo, 0, len(all))
	for _, h := range all {
		if h.Archived() != archived {
			continue
		}
		hi := hostInfo(h)
		if run, ok := last[h.ID]; ok {
			hi.LastScan = lastScan(run)
		}
		a, hasAsset := assets[h.ID]
		if hasAsset {
			hi.Asset = s.assetInfo(a, hostNames(all, shared[h.ID]))
		}
		hi.CoverageSummary = s.coverageSummary(coverage[h.ID], a)
		if !h.Archived() {
			fleet.add(h.ID, &hi)
		}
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
	var run *store.ScanRun
	if lr, ok := last[h.ID]; ok {
		hi.LastScan = lastScan(lr)
		run = &lr
	}
	if err := s.addInventory(r, h, &hi); err != nil {
		s.internalError(w, "host inventory failed", err)
		return
	}
	st, err := s.store.MatchStateByHost(r.Context(), h.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, "match state failed", err)
		return
	}
	hi.SecuritySupport = st.Pending.SecuritySupport
	if h.ArchivedAt.IsZero() {
		fleet, err := s.loadFleetView(r.Context())
		if err != nil {
			s.internalError(w, "host states failed", err)
			return
		}
		fleet.add(h.ID, &hi)
		if hi.Gaps, err = s.hostGapsDetail(r, h, run, st); err != nil {
			s.internalError(w, "host gaps failed", err)
			return
		}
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
	if hostSetupOnly(r) && (req.Mode != string(store.ModeSSHInstalled) || req.User != hostsetup.User) {
		writeError(w, http.StatusForbidden, "the web UI adds hosts in SSH installed mode with the user "+hostsetup.User+" only; use the CLI (admin scope) for other modes or users")
		return
	}
	if h, err := s.store.HostByName(r.Context(), req.Name); err == nil {
		msg := "a host named " + req.Name + " already exists"
		if h.Archived() {
			msg += " (archived): restore it with `" + s.cli + " hosts restore " + h.Name + "`, or purge it first"
		}
		writeError(w, http.StatusConflict, msg)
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
	if !s.activeHost(w, h) {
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

// confirmHostKey trusts the offered key with the given fingerprint, or
// with one of the fingerprints in text, the pasted output of the setup
// command (`ssh-keygen -lf`). It matches against the keys from the last key
// scan (a fingerprint pins exactly one key, so a stale list cannot make the
// server trust anything else) and scans again only if none matches. Nothing
// is confirmed unless a fingerprint matches an offered key exactly.
//
// With the host-setup scope alone (a web UI session, ADR 0019) only the
// first key of a pending host can be confirmed: after a key change
// (host_key_mismatch) the server refuses, whatever the UI shows.
func (s *Server) confirmHostKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Fingerprint string `json:"fingerprint"`
		Text        string `json:"text"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	var want []pastedFingerprint
	switch {
	case req.Fingerprint != "" && req.Text != "":
		writeError(w, http.StatusBadRequest, "give either fingerprint or text, not both")
		return
	case req.Text != "":
		if len(req.Text) > maxPasted {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("text: at most %d bytes", maxPasted))
			return
		}
		if want = parsePasted(req.Text); len(want) == 0 {
			writeError(w, http.StatusBadRequest, "text: no SHA256 fingerprint found; paste the lines the setup command printed (ssh-keygen -lf)")
			return
		}
	case !fingerprintRe.MatchString(req.Fingerprint):
		writeError(w, http.StatusBadRequest, "fingerprint: want SHA256:<43 characters>, as `ssh-keygen -lf` prints it")
		return
	default:
		want = []pastedFingerprint{{Fingerprint: req.Fingerprint}}
	}
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	if h.Mode == store.ModeUpload {
		writeError(w, http.StatusBadRequest, h.Name+" is an upload host; it has no SSH host key")
		return
	}
	if !s.activeHost(w, h) {
		return
	}
	if hostSetupOnly(r) && h.KeyStatus != store.KeyPending {
		msg := "the host key of " + h.Name + " is already confirmed; nothing was changed"
		if h.KeyStatus == store.KeyMismatch {
			msg = "the host key of " + h.Name + " changed: it offered another key than the confirmed one (host_key_mismatch). " +
				"Nothing was changed. Find out why on the host itself; a new key is confirmed only with `" + s.cli + " hosts confirm-key " + h.Name + "` (admin scope)"
		}
		writeError(w, http.StatusForbidden, msg)
		return
	}
	key, found, err := pickKey(h.OfferedKeys, want)
	if !found && err == nil {
		if scanErr := s.scanKeys(r.Context(), &h); scanErr != nil {
			writeError(w, http.StatusBadGateway, fmt.Sprintf("%s does not offer %s in its last key scan and cannot be reached now: %v", h.Name, wantList(want), scanErr))
			return
		}
		key, found, err = pickKey(h.OfferedKeys, want)
	}
	if err != nil {
		writeError(w, http.StatusConflict, fmt.Sprintf("%s: the key Provenum is offered is not the host's own (another machine at this address, or someone in between): %v. Nothing was confirmed", h.Name, err))
		return
	}
	if !found {
		writeError(w, http.StatusConflict, fmt.Sprintf("%s offers %s, not %s; nothing was changed", h.Name, fingerprints(h.OfferedKeys), wantList(want)))
		return
	}
	k, _ := keyInfo(key)
	detail := map[string]any{"fingerprint": k.Fingerprint}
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

// wantList names the fingerprints asked for.
func wantList(want []pastedFingerprint) string {
	fps := make([]string, len(want))
	for i, p := range want {
		fps[i] = p.Fingerprint
	}
	return strings.Join(fps, ", ")
}

// discardHost removes a host that was added by mistake (a mistyped
// address): active, SSH installed mode, its key never confirmed, never
// scanned, no inventory (store.DiscardHost enforces it, whatever the UI
// shows). A web UI session discards only hosts with the user it may add.
// Everything else is archived and purged with the admin scope.
func (s *Server) discardHost(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	if hostSetupOnly(r) && h.User != hostsetup.User {
		writeError(w, http.StatusForbidden, "the web UI discards only hosts with the user "+hostsetup.User+"; use the CLI (admin scope)")
		return
	}
	err := s.store.DiscardHost(r.Context(), h.Name, s.audit(r, "host.discard", "host:"+h.Name,
		map[string]any{"address": h.Address, "port": h.Port, "user": h.User, "key_error": h.KeyError}))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "no host named "+h.Name)
	case errors.Is(err, store.ErrNotDiscardable):
		writeError(w, http.StatusConflict, err.Error()+"; nothing was removed. Archive and purge it with the CLI (`"+s.cli+" hosts remove`, then `"+s.cli+" hosts purge`)")
	case err != nil:
		s.internalError(w, "discard host failed", err)
	default:
		s.log.Info("host discarded", "host", h.Name, "by", callerFrom(r.Context()).principal.Actor())
		writeJSON(w, http.StatusOK, map[string]string{"discarded": h.Name})
	}
}

// activeHost writes 409 and returns false for an archived host: the server
// never contacts one.
func (s *Server) activeHost(w http.ResponseWriter, h store.Host) bool {
	if h.Archived() {
		writeError(w, http.StatusConflict, h.Name+" is archived and is not contacted; restore it with `"+s.cli+" hosts restore "+h.Name+"`")
		return false
	}
	return true
}

// archiveHost stops collecting a host and revokes its tokens; its
// inventory and journal stay (purgeHost removes them).
func (s *Server) archiveHost(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	h, err := s.store.ArchiveHost(r.Context(), name, s.audit(r, "host.archive", "host:"+name, nil))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "no host named "+name)
	case errors.Is(err, store.ErrArchived):
		writeError(w, http.StatusConflict, name+" is already archived")
	case err != nil:
		s.internalError(w, "archive host failed", err)
	default:
		s.log.Info("host archived", "host", name, "by", callerFrom(r.Context()).principal.Actor())
		s.hostChanged(h.ID)
		s.hostsChanged() // its actions go
		writeJSON(w, http.StatusOK, hostInfo(h))
	}
}

// restoreHost makes an archived host active again.
func (s *Server) restoreHost(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	h, err := s.store.RestoreHost(r.Context(), name, s.audit(r, "host.restore", "host:"+name, nil))
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "no host named "+name)
	case errors.Is(err, store.ErrNotArchived):
		writeError(w, http.StatusConflict, name+" is not archived")
	case err != nil:
		s.internalError(w, "restore host failed", err)
	default:
		s.log.Info("host restored", "host", name, "by", callerFrom(r.Context()).principal.Actor())
		s.hostChanged(h.ID)
		s.hostsChanged()
		writeJSON(w, http.StatusOK, hostInfo(h))
	}
}

// PurgeResult says what purging a host removed.
type PurgeResult struct {
	Host           string `json:"host"`
	JournalEntries int64  `json:"journal_entries"`
	Workloads      int64  `json:"workloads"`
	Packages       int64  `json:"packages"`
	ScanRuns       int64  `json:"scan_runs"`
}

// purgeHost removes an archived host for good, with its inventory, journal
// and snapshot. The audit log keeps the record of it.
func (s *Server) purgeHost(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p, err := s.store.PurgeHost(r.Context(), name, func(p store.Purged) store.AuditEntry {
		return s.audit(r, "host.purge", "host:"+name, map[string]any{"host_id": p.HostID, "journal_entries": p.JournalEntries,
			"workloads": p.Workloads, "packages": p.Components, "scan_runs": p.ScanRuns})
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "no host named "+name)
	case errors.Is(err, store.ErrNotArchived):
		writeError(w, http.StatusConflict, name+" is active; archive it first with `"+s.cli+" hosts remove "+name+"`")
	case err != nil:
		s.internalError(w, "purge host failed", err)
	default:
		s.log.Warn("host purged", "host", name, "journal_entries", p.JournalEntries, "by", callerFrom(r.Context()).principal.Actor())
		writeJSON(w, http.StatusOK, PurgeResult{Host: name, JournalEntries: p.JournalEntries, Workloads: p.Workloads,
			Packages: p.Components, ScanRuns: p.ScanRuns})
	}
}

// maxImport bounds the hosts of one import request.
const maxImport = 10000

// ImportResult is one host of an import answer.
type ImportResult struct {
	Result string   `json:"result"` // created, updated, unchanged, archived (left as it is)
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
	// A host that exists keeps its stored user unless the request names one:
	// the default user changed (provenum to provenum-collect, 2026-12-22), and
	// an import must not move hosts set up with the old one.
	userGiven := make([]bool, len(req.Hosts))
	seen := map[string]bool{}
	for i := range req.Hosts {
		userGiven[i] = req.Hosts[i].User != ""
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
		if !h.Archived() && (h.Mode == store.ModeUpload) != (store.HostMode(hr.Mode) == store.ModeUpload) {
			writeError(w, http.StatusConflict, fmt.Sprintf("host %s: cannot change mode from %s to %s; remove and purge the host, then add it again", h.Name, h.Mode, hr.Mode))
			return
		}
	}
	now := s.now().UTC().Truncate(time.Second)
	out := make([]ImportResult, 0, len(req.Hosts))
	for i, hr := range req.Hosts {
		h, err := s.store.HostByName(r.Context(), hr.Name)
		if err == nil && !userGiven[i] {
			hr.User = h.User
		}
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
		case h.Archived():
			// An import never brings an archived host back; that is a
			// decision of its own (hosts restore).
			out = append(out, ImportResult{Result: "archived", Host: hostInfo(h)})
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
