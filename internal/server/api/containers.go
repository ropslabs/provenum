package api

import (
	"cmp"
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/declared"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Containers and images in the Assets view (ADR 0015, section 1): per
// container of an active host its image (reference, ID, digests), where it
// runs (host, compose project and service), its base OS from its own
// os-release with that release's support, whether its packages are
// assessed, what it holds (packages, those not from the distribution by
// origin) and where its open findings stand. No advisory IDs (ADR 0014):
// counts, and the container alert if there is one.

// ContainersResponse lists the containers, by image, then host and name.
type ContainersResponse struct {
	Containers []ContainerItem `json:"containers"`
}

// ContainerItem is one container.
type ContainerItem struct {
	Host           string   `json:"host"`
	Name           string   `json:"name"`
	ID             string   `json:"id"` // the container ID, short
	Runtime        string   `json:"runtime"`
	State          string   `json:"state"`
	Running        bool     `json:"running"`
	Image          string   `json:"image"`
	ImageID        string   `json:"image_id"`
	RepoDigests    []string `json:"repo_digests"`
	ComposeProject string   `json:"compose_project,omitempty"`
	ComposeService string   `json:"compose_service,omitempty"`
	// OS is the base OS from the container's os-release: "debian 12
	// (bookworm)"; "" when its packages were not collected.
	OS      string           `json:"os"`
	Support *store.OSSupport `json:"support,omitempty"`
	// Collected: its packages were collected; Packages counts them.
	Collected bool `json:"collected"`
	Packages  int  `json:"packages"`
	// Declared: the versions its image declares (PHP_VERSION, the OCI
	// version label): known, not confirmed by the distributor.
	Declared []declared.Decl `json:"declared"`
	// Distribution names the distribution whose data matches its packages
	// (Debian, Ubuntu); "" when Provenum matches none for it.
	Distribution string `json:"distribution,omitempty"`
	// NotAssessed says why its packages are not matched with the
	// distribution's data; "" when they are. Its findings are then unknown.
	NotAssessed string `json:"not_assessed,omitempty"`
	// Origins: its packages not from the distribution, by origin.
	Origins []OriginCount `json:"origins"`
	// Its open findings: advisories, of them fixed in the distribution
	// (pull or rebuild the image), and unconfirmed ones.
	Advisories  int `json:"advisories"`
	Fixed       int `json:"fixed"`
	Unconfirmed int `json:"unconfirmed"`
	// Actions are the open image actions whose targets include the
	// container (image-refresh, image-rebuild; for fixes only Ubuntu Pro
	// has, image-rebuild of variant ubuntu-pro), most urgent first.
	Actions []ContainerActionBrief `json:"actions,omitempty"`
	// Alert is the container alert of a running container, if any: what
	// no image action fixes.
	Alert *ContainerAlertBrief `json:"alert,omitempty"`
}

// ContainerActionBrief is a container's image action at level 1.
type ContainerActionBrief struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Variant  string `json:"variant,omitempty"` // image-rebuild: ubuntu-pro
	Title    string `json:"title"`
	Effect   string `json:"effect,omitempty"`
	Priority int    `json:"priority"`
}

// OriginCount counts a container's packages from one origin.
type OriginCount struct {
	Origin   string `json:"origin"` // "nginx", "apt.postgresql.org", "Debian backports"
	Packages int    `json:"packages"`
}

// ContainerAlertBrief is a container's alert at level 1.
type ContainerAlertBrief struct {
	Priority int      `json:"priority"`
	Title    string   `json:"title"`
	Why      []string `json:"why"`
}

// ContainerDetail is one container with its open findings per source
// package (the container page).
type ContainerDetail struct {
	ContainerItem
	Sources []ContainerSource `json:"sources"`
}

// ContainerSource counts a container's open findings of one source
// package.
type ContainerSource struct {
	Source      string `json:"source"`
	Ecosystem   string `json:"ecosystem"` // "Debian bookworm"
	Advisories  int    `json:"advisories"`
	Fixed       int    `json:"fixed"`
	Unconfirmed int    `json:"unconfirmed"`
}

// containerFacts is what every container item needs besides its workload.
type containerFacts struct {
	hosts    map[string]string // ID -> name
	counts   map[int64]store.ContainerCounts
	alerts   map[string]actions.ContainerAlert // host ID + "/" + name
	actions  map[string][]store.Action         // host ID + "/" + name -> its image actions
	eolMap   feeds.EOLMap
	eolState store.FeedState
	eolRows  map[string][]store.EOLRelease // product -> releases
	releases match.ContainerReleases
	stale    time.Duration
	now      time.Time
}

var loadEOLMap = sync.OnceValues(feeds.LoadEOLMap)

func (s *Server) containerFacts(ctx context.Context) (*containerFacts, error) {
	f := &containerFacts{hosts: map[string]string{}, alerts: map[string]actions.ContainerAlert{}, actions: map[string][]store.Action{},
		eolRows: map[string][]store.EOLRelease{}, now: s.now().UTC()}
	hosts, err := s.store.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		if h.ArchivedAt.IsZero() {
			f.hosts[h.ID] = h.Name
		}
	}
	if f.counts, err = s.store.ContainerCounts(ctx); err != nil {
		return nil, err
	}
	stored, _, _, err := actions.LoadOverview(ctx, s.store, false)
	if err != nil {
		return nil, err
	}
	for _, a := range stored.Overview.Containers {
		f.alerts[a.HostID+"/"+a.Container] = a
	}
	for _, kind := range []string{store.ActionImageRefresh, store.ActionImageRebuild} {
		acts, err := s.store.OpenActionsOfKind(ctx, kind)
		if err != nil {
			return nil, err
		}
		for _, a := range acts {
			for _, t := range a.Targets {
				k := t.HostID + "/" + t.Container
				f.actions[k] = append(f.actions[k], a)
			}
		}
	}
	if f.eolMap, err = loadEOLMap(); err != nil {
		return nil, err
	}
	states, err := s.store.FeedStates(ctx)
	if err != nil {
		return nil, err
	}
	f.eolState = states[feeds.EOLFeed]
	for _, p := range f.eolMap.ProductNames() {
		if f.eolRows[p], err = s.store.EOLReleases(ctx, p); err != nil {
			return nil, err
		}
	}
	f.releases = match.NewContainerReleases(f.eolRows["debian"], states)
	for _, src := range feeds.Defaults() {
		if src.Name == feeds.EOLFeed {
			f.stale = src.StaleAfter
		}
	}
	return f, nil
}

func (f *containerFacts) item(w store.HostWorkload) ContainerItem {
	c := ContainerItem{Host: f.hosts[w.HostID], Name: w.Name, Runtime: w.Runtime, State: w.State, Running: w.State == "running",
		Image: w.Image, ImageID: w.ImageID, RepoDigests: w.RepoDigests, ComposeProject: w.ComposeProject,
		ComposeService: w.ComposeService, Collected: w.InventoryStatus == "ok", Origins: []OriginCount{},
		Declared: declared.FromImage(w.ImageMeta, w.Image)}
	if c.Declared == nil {
		c.Declared = []declared.Decl{}
	}
	if c.RepoDigests == nil {
		c.RepoDigests = []string{}
	}
	_, id, _ := strings.Cut(w.Key, "/")
	c.ID = id[:min(len(id), 12)]
	if w.OSID != "" {
		c.OS = strings.TrimSpace(w.OSID + " " + w.OSVersionID)
		if w.OSCodename != "" {
			c.OS += " (" + w.OSCodename + ")"
		}
		rule := f.eolMap.OS[w.OSID]
		sup := match.ContainerSupport(f.eolMap, w.Workload, f.eolState, f.eolRows[rule.Product], f.stale, f.now)
		c.Support = &sup
	}
	var d match.Distro
	d, _, c.NotAssessed = f.releases.Of(w.Workload)
	if d.ID != "" {
		c.Distribution = d.Name()
	}
	n := f.counts[w.ID]
	c.Packages = n.Packages
	for _, o := range slices.Sorted(maps.Keys(n.Origins)) {
		c.Origins = append(c.Origins, OriginCount{Origin: o, Packages: n.Origins[o]})
	}
	if c.NotAssessed == "" {
		c.Advisories, c.Fixed, c.Unconfirmed = n.Advisories, n.Fixed, n.Unconfirmed
	}
	if c.Running {
		for _, a := range f.actions[w.HostID+"/"+w.Name] {
			c.Actions = append(c.Actions, ContainerActionBrief{ID: a.ID, Kind: a.Kind, Variant: a.Variant, Title: a.Title, Effect: a.Effect,
				Priority: a.Priority})
		}
		slices.SortFunc(c.Actions, func(a, b ContainerActionBrief) int {
			return cmp.Or(cmp.Compare(a.Priority, b.Priority), strings.Compare(a.Kind, b.Kind), strings.Compare(a.ID, b.ID))
		})
	}
	if a, ok := f.alerts[w.HostID+"/"+w.Name]; ok && c.Running {
		c.Alert = &ContainerAlertBrief{Priority: a.Priority, Title: a.Title, Why: a.Why}
	}
	return c
}

// getContainers serves the containers of the active hosts; ?host=NAME
// only those of one host.
func (s *Server) getContainers(w http.ResponseWriter, r *http.Request) {
	f, err := s.containerFacts(r.Context())
	if err != nil {
		s.internalError(w, "containers failed", err)
		return
	}
	ws, err := s.store.WhereWorkloads(r.Context(), store.WorkloadContainer, nil, false)
	if err != nil {
		s.internalError(w, "containers failed", err)
		return
	}
	host := r.URL.Query().Get("host")
	out := ContainersResponse{Containers: make([]ContainerItem, 0, len(ws))}
	for _, wl := range ws {
		name, ok := f.hosts[wl.HostID]
		if !ok || (host != "" && name != host) {
			continue
		}
		out.Containers = append(out.Containers, f.item(wl))
	}
	slices.SortFunc(out.Containers, func(a, b ContainerItem) int {
		return cmp.Or(strings.Compare(a.Image, b.Image), strings.Compare(a.ImageID, b.ImageID), strings.Compare(a.Host, b.Host),
			strings.Compare(a.Name, b.Name))
	})
	writeJSON(w, http.StatusOK, out)
}

// getContainer serves one container of a host, by name or ID prefix, with
// its open findings per source package.
func (s *Server) getContainer(w http.ResponseWriter, r *http.Request) {
	h, ok := s.hostByName(w, r)
	if !ok {
		return
	}
	name := r.PathValue("container")
	list, err := s.store.WorkloadsByHost(r.Context(), h.ID)
	if err != nil {
		s.internalError(w, "container failed", err)
		return
	}
	var matches []store.Workload
	for _, wl := range list {
		_, id, _ := strings.Cut(wl.Key, "/")
		if wl.Kind == store.WorkloadContainer && (wl.Name == name || strings.HasPrefix(id, name)) {
			matches = append(matches, wl)
		}
	}
	switch len(matches) {
	case 0:
		writeError(w, http.StatusNotFound, "no container "+strconv.Quote(name)+" on "+h.Name)
		return
	case 1:
	default:
		writeError(w, http.StatusConflict, "several containers match "+strconv.Quote(name)+"; use the container ID")
		return
	}
	f, err := s.containerFacts(r.Context())
	if err != nil {
		s.internalError(w, "container failed", err)
		return
	}
	f.hosts[h.ID] = h.Name // an archived host's container is shown as well
	wl := store.HostWorkload{HostID: h.ID, Workload: matches[0]}
	d := ContainerDetail{ContainerItem: f.item(wl), Sources: []ContainerSource{}}
	if d.NotAssessed == "" {
		srcs, err := s.store.ContainerSources(r.Context(), h.ID, wl.ID)
		if err != nil {
			s.internalError(w, "container failed", err)
			return
		}
		for _, c := range srcs {
			d.Sources = append(d.Sources, ContainerSource{Source: c.Source, Ecosystem: ecosystemName(c.Ecosystem),
				Advisories: c.Advisories, Fixed: c.Fixed, Unconfirmed: c.Unconfirmed})
		}
	}
	writeJSON(w, http.StatusOK, d)
}

// ecosystemName: "Debian:12" or "Debian:bookworm" → "Debian bookworm".
func ecosystemName(e string) string { return strings.Replace(e, ":", " ", 1) }
