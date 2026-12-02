package collect

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ropslabs/provenum/internal/model"
)

// recordedBus replays testdata/systemd/units.json (recorded with busctl, see
// testdata/systemd/SOURCE.md).
type recordedBus struct {
	units   []recordedUnit
	failFor string
	closed  bool
}

type recordedUnit struct {
	Name         string `json:"name"`
	Description  string `json:"description"`
	LoadState    string `json:"load_state"`
	ActiveState  string `json:"active_state"`
	SubState     string `json:"sub_state"`
	FragmentPath string `json:"fragment_path"`
	MainPID      int    `json:"main_pid"`
	ExecStart    []struct {
		Path string   `json:"path"`
		Argv []string `json:"argv"`
	} `json:"exec_start"`
	TimerUnit string `json:"timer_unit"`
}

func loadRecordedBus(t *testing.T) *recordedBus {
	t.Helper()
	b, err := os.ReadFile("../../testdata/systemd/units.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Units []recordedUnit `json:"units"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return &recordedBus{units: f.Units}
}

func (b *recordedBus) Close() { b.closed = true }

func (b *recordedBus) ListUnits(context.Context) ([]SystemdUnit, error) {
	var out []SystemdUnit
	for _, u := range b.units {
		out = append(out, SystemdUnit{Name: u.Name, Description: u.Description, LoadState: u.LoadState, ActiveState: u.ActiveState, SubState: u.SubState})
	}
	// Non-service/timer units are filtered by the collector.
	out = append(out, SystemdUnit{Name: "dev-sda.device", LoadState: "loaded"}, SystemdUnit{Name: "ssh.socket", LoadState: "loaded"})
	return out, nil
}

func (b *recordedBus) UnitDetails(_ context.Context, u SystemdUnit) (SystemdUnitDetails, error) {
	if u.Name == b.failFor {
		return SystemdUnitDetails{}, errors.New("access denied")
	}
	for _, r := range b.units {
		if r.Name != u.Name {
			continue
		}
		// Mimic the D-Bus decoding: a(sasbttttuii) arrives as [][]any.
		var raw [][]any
		for _, e := range r.ExecStart {
			raw = append(raw, []any{e.Path, e.Argv, false, uint64(0)})
		}
		return SystemdUnitDetails{FragmentPath: r.FragmentPath, ExecPaths: execPaths(raw), MainPID: r.MainPID, Triggers: r.TimerUnit}, nil
	}
	return SystemdUnitDetails{}, errors.New("unknown unit")
}

// systemdRoot is a root with systemd running, merged /usr and a small dpkg
// file index matching the recorded units (Ubuntu-style paths).
func systemdRoot() (fstest.MapFS, *FileIndex) {
	root := fstest.MapFS{
		"run/systemd/system":            {Mode: fs.ModeDir},
		"sbin":                          {Data: []byte("usr/sbin"), Mode: fs.ModeSymlink},
		"lib":                           {Data: []byte("usr/lib"), Mode: fs.ModeSymlink},
		"usr/sbin/cron":                 {Data: []byte("elf")},
		"usr/bin/dockerd":               {Data: []byte("elf")},
		"etc/alternatives/agetty":       {Data: []byte("/usr/sbin/agetty"), Mode: fs.ModeSymlink},
		"var/lib/dpkg/info/cron.list":   {Data: []byte("/usr/sbin/cron\n/usr/lib/systemd/system/cron.service\n")},
		"var/lib/dpkg/info/docker.list": {Data: []byte("/usr/bin/dockerd\n/usr/lib/systemd/system/docker.service\n")},
		// util-linux registers /usr/sbin/agetty; the unit says /sbin/agetty.
		"var/lib/dpkg/info/util-linux.list": {Data: []byte("/usr/sbin/agetty\n/usr/lib/systemd/system/getty@.service\n")},
		"var/lib/dpkg/info/logrotate.list":  {Data: []byte("/usr/lib/systemd/system/logrotate.timer\n")},
	}
	pkgs := []model.Package{
		{Name: "cron", Arch: "amd64", Status: "installed"},
		{Name: "docker", Arch: "amd64", Status: "installed"},
		{Name: "util-linux", Arch: "amd64", Status: "installed"},
		{Name: "logrotate", Arch: "amd64", Status: "installed"},
	}
	ix, err := BuildFileIndex(root, pkgs, nil)
	if err != nil {
		panic(err)
	}
	return root, ix
}

func TestSystemdCollector(t *testing.T) {
	root, ix := systemdRoot()
	bus := loadRecordedBus(t)
	c := SystemdCollector{Root: root, Connect: func(context.Context) (SystemdBus, error) { return bus, nil }}
	run := &Run{results: map[string]Result{"dpkgfiles": &DpkgFilesResult{Index: ix}}}
	res, err := c.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	if !bus.closed {
		t.Error("bus not closed")
	}
	var s model.Snapshot
	res.Apply(&s)

	byName := map[string]model.Unit{}
	for _, u := range s.Units {
		byName[u.Name] = u
	}
	if _, ok := byName["firewalld.service"]; ok {
		t.Error("not-found units must be skipped")
	}
	if _, ok := byName["ssh.socket"]; ok {
		t.Error("only services and timers")
	}
	if len(s.Units) != 11 {
		t.Errorf("got %d units", len(s.Units))
	}
	cron := byName["cron.service"]
	if cron.Package != "cron:amd64" || cron.UnitFilePackage != "cron:amd64" || cron.MainPID != 160 || cron.ActiveState != "active" || cron.Type != "service" {
		t.Errorf("cron: %+v", cron)
	}
	if g := byName["getty@tty1.service"]; g.Package != "util-linux:amd64" || g.UnitFilePackage != "util-linux:amd64" {
		t.Errorf("merged-/usr lookup for /sbin/agetty: %+v", g)
	}
	if tm := byName["logrotate.timer"]; tm.Type != "timer" || tm.Triggers != "logrotate.service" || tm.UnitFilePackage != "logrotate:amd64" {
		t.Errorf("timer: %+v", tm)
	}
	if cs := byName["console-setup.service"]; cs.Package != "" || cs.MainPID != 0 {
		t.Errorf("unowned exec must stay empty: %+v", cs)
	}
	for i := 1; i < len(s.Units); i++ {
		if s.Units[i-1].Name >= s.Units[i].Name {
			t.Fatal("units not sorted")
		}
	}
	// Arguments are never collected: the fixture contains a secret in argv.
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "fixture-secret-must-not-appear") {
		t.Fatal("ExecStart arguments leaked into the snapshot")
	}
	if len(run.warnings()) != 0 {
		t.Errorf("warnings: %v", run.warnings())
	}
}

func TestSystemdCollectorDegraded(t *testing.T) {
	root, _ := systemdRoot()
	bus := loadRecordedBus(t)
	bus.failFor = "docker.service"
	run := &Run{} // dpkgfiles failed
	res, err := SystemdCollector{Root: root, Connect: func(context.Context) (SystemdBus, error) { return bus, nil }}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	units := []model.Unit(as[systemdResult](t, res))
	for _, u := range units {
		if u.Package != "" {
			t.Errorf("no index, but package set: %+v", u)
		}
		if u.Name == "docker.service" && (u.ActiveState != "active" || u.MainPID != 0) {
			t.Errorf("unit with unreadable properties keeps list data only: %+v", u)
		}
	}
	if w := run.warnings(); len(w) != 2 || !strings.Contains(w[1], "docker.service") {
		t.Errorf("warnings: %v", w)
	}
}

func TestSystemdCollectorOutcomes(t *testing.T) {
	_, err := SystemdCollector{Root: fstest.MapFS{}}.Collect(context.Background(), &Run{})
	if !errors.Is(err, ErrUnsupported) {
		t.Errorf("no systemd: %v", err)
	}
	root, _ := systemdRoot()
	_, err = SystemdCollector{Root: root, Connect: func(context.Context) (SystemdBus, error) {
		return nil, errors.New("dial unix /run/dbus/system_bus_socket: connect: no such file or directory")
	}}.Collect(context.Background(), &Run{})
	if err == nil || errors.Is(err, ErrUnsupported) {
		t.Errorf("bus down must fail: %v", err)
	}
	if _, err := (SystemdCollector{Root: root}).Collect(context.Background(), &Run{}); err == nil {
		t.Error("missing connector must fail")
	}
}

func TestExecPaths(t *testing.T) {
	in := []any{
		[]any{"/usr/bin/a", []string{"a", "--secret"}},
		[]any{""},
		[]any{},
		"not a struct",
		[]any{42},
	}
	got := execPaths(in)
	if len(got) != 1 || got[0] != "/usr/bin/a" {
		t.Errorf("got %v", got)
	}
	if execPaths(nil) != nil || execPaths("x") != nil {
		t.Error("non-slices must yield nil")
	}
}
