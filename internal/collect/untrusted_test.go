package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ropslabs/provenum/internal/model"
)

// Container roots are not trusted. These tests pin the bounds that keep a
// hostile root from making the collector read or keep unbounded data.

func TestBoundedReader(t *testing.T) {
	read := func(in string, limit int64) error {
		_, err := io.ReadAll(newBoundedReader(strings.NewReader(in), "status", limit))
		return err
	}
	if err := read("0123456789", 10); err != nil {
		t.Errorf("exactly at the limit: %v", err)
	}
	if err := read("0123456789x", 10); err == nil || !strings.Contains(err.Error(), "status is larger than 10 bytes") {
		t.Errorf("over the limit: %v", err)
	}
}

func TestParseDpkgStatusTooLargeFails(t *testing.T) {
	var sb strings.Builder
	for i := range 100 {
		fmt.Fprintf(&sb, "Package: p%d\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n", i)
	}
	_, err := ParseDpkgStatus(newBoundedReader(strings.NewReader(sb.String()), dpkgStatusPath, 512), false, nil)
	if err == nil || !strings.Contains(err.Error(), "larger than 512 bytes") {
		t.Fatalf("a truncated status file must fail, not yield a partial list: %v", err)
	}
}

func TestFileIndexLimits(t *testing.T) {
	list := strings.Repeat("/usr/lib/x\n", 3) // 33 bytes
	fsys := fstest.MapFS{
		"var/lib/dpkg/info/a.list": {Data: []byte(list)},
		"var/lib/dpkg/info/b.list": {Data: []byte(list)},
	}
	entries, err := fsys.ReadDir("var/lib/dpkg/info")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		maxList, maxTotal int64
		want              string
	}{
		{100, 100, ""},
		{20, 100, "a.list: larger than 20 bytes"},
		{100, 50, "larger than 50 bytes in total"},
	} {
		ix := &FileIndex{owners: map[string]int{}, lim: dpkgLimits{listFile: tt.maxList, listTotal: tt.maxTotal}}
		_, err := ix.build(fsys, "var/lib/dpkg/info", entries, nil, func(string, ...any) {})
		switch {
		case tt.want == "" && err != nil:
			t.Errorf("%+v: %v", tt, err)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%+v: got %v, want %q", tt, err, tt.want)
		}
	}
}

func TestDpkgWarningsClipUntrustedNames(t *testing.T) {
	long := strings.Repeat("n", 5000)
	in := "Package: " + long + "\nStatus: broken\n\nPackage: " + long + "\nVersion: 1\n"
	var warnings []string
	_, err := ParseDpkgStatus(strings.NewReader(in), false, func(f string, a ...any) {
		warnings = append(warnings, fmt.Sprintf(f, a...))
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 2 {
		t.Fatalf("warnings: %d", len(warnings))
	}
	for _, w := range warnings {
		if len(w) > 200 {
			t.Errorf("warning carries %d bytes of untrusted input", len(w))
		}
	}
}

// ParseRaw hands aptsources slices into reused buffers. Everything stored must
// be a copy: interleave the installed packages with thousands of others and
// with lines longer than the 64 KiB read buffer, then check what was kept.
func TestAptListsStoreCopiesAcrossBufferReuse(t *testing.T) {
	var pk bytes.Buffer
	filler := strings.Repeat("z", 70<<10)
	installed := []model.Package{
		{Name: "libc6", Arch: "amd64", Status: "installed"},
		{Name: "openssl", Arch: "amd64", Status: "installed"},
		{Name: "bash", Arch: "amd64", Status: "installed"},
	}
	for i := range 3000 {
		switch i {
		case 7:
			pk.WriteString("Package: libc6\nVersion: 2.36-9+deb12u14\nArchitecture: amd64\nDescription: " + filler + "\n\n")
		case 1500:
			pk.WriteString("Package: openssl\nArchitecture: amd64\nFiller: " + filler + "\nVersion: 3.0.22-1~deb12u2\n\n")
		case 2999:
			pk.WriteString("Package: bash\nVersion: 5.2.15-2+b13\nArchitecture: amd64\n\n")
		default:
			fmt.Fprintf(&pk, "Package: other%d\nVersion: 9.%d\nArchitecture: amd64\nDescription: %s\n\n", i, i, filler[:i%200])
		}
	}
	fsys := fstest.MapFS{
		"var/lib/apt/lists/deb.example_debian_dists_bookworm_Release":                    {Data: []byte("Origin: Debian\nSuite: stable\nCodename: bookworm\n")},
		"var/lib/apt/lists/deb.example_debian_dists_bookworm_main_binary-amd64_Packages": {Data: pk.Bytes()},
	}
	_, avail, err := ReadAptLists(context.Background(), fsys, installed, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"libc6": "2.36-9+deb12u14", "openssl": "3.0.22-1~deb12u2", "bash": "5.2.15-2+b13"}
	if len(avail) != len(want) {
		t.Fatalf("available: %+v", avail)
	}
	for _, a := range avail {
		if len(a.Versions) != 1 || a.Versions[0].Version != want[a.Name] || a.Arch != "amd64" {
			t.Errorf("%s: %+v, want version %s", a.Name, a, want[a.Name])
		}
	}
}

func TestBudgetAccount(t *testing.T) {
	b := NewBudget(100)
	a, c := &account{budget: b}, &account{budget: b}
	if err := a.take(60); err != nil {
		t.Fatal(err)
	}
	if err := c.take(50); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("over budget: %v", err)
	}
	if b.Used() != 60 {
		t.Fatalf("a failed take must leave nothing taken: used %d", b.Used())
	}
	if err := c.take(40); err != nil {
		t.Fatal(err)
	}
	a.refund()
	a.refund() // idempotent
	if b.Used() != 40 {
		t.Fatalf("after refund: used %d", b.Used())
	}
	var none *account
	if err := none.take(1 << 40); err != nil {
		t.Fatalf("nil account charges nothing: %v", err)
	}
}

func TestBoundedReaderChargesBudget(t *testing.T) {
	b := NewBudget(15)
	br := newBoundedReader(strings.NewReader(strings.Repeat("x", 10)), "status", 100)
	br.acct = &account{budget: b}
	if _, err := io.ReadAll(br); err != nil {
		t.Fatal(err)
	}
	br = newBoundedReader(strings.NewReader(strings.Repeat("x", 10)), "status", 100)
	br.acct = &account{budget: b}
	if _, err := io.ReadAll(br); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("second reader must hit the shared budget: %v", err)
	}
}

// containerRoot is a Debian container root with n packages and their .list
// files. Its status file is a few KB, its .list files about 3 KB.
func containerRoot(n int) fstest.MapFS {
	var st strings.Builder
	fsys := fstest.MapFS{"etc/os-release": {Data: []byte("ID=debian\nVERSION_ID=12\n")}}
	for i := range n {
		fmt.Fprintf(&st, "Package: p%d\nStatus: install ok installed\nVersion: 1.%d\nArchitecture: amd64\n\n", i, i)
		fsys[fmt.Sprintf("var/lib/dpkg/info/p%d.list", i)] = &fstest.MapFile{Data: []byte(strings.Repeat(fmt.Sprintf("/usr/share/doc/p%d/file\n", i), 10))}
	}
	fsys["var/lib/dpkg/status"] = &fstest.MapFile{Data: []byte(st.String())}
	return fsys
}

func TestReadPackagesChargesAndRefundsBudget(t *testing.T) {
	root := containerRoot(20)
	statusLen := int64(len(root["var/lib/dpkg/status"].Data))

	b := NewBudget(1 << 20)
	read := readPackages(root, b, true, nil)
	if read.err != nil || read.ixErr != nil || len(read.pkgs) != 20 {
		t.Fatalf("read: %+v", read)
	}
	listLen := b.Used() - statusLen
	if listLen < int64(20*10*len("/usr/share/doc/p0/file\n")) {
		t.Fatalf("used %d: status and .list bytes must be charged", b.Used())
	}

	// Enough for the status file, not for the index: packages are kept,
	// the index is dropped and what it took is given back.
	b = NewBudget(statusLen + listLen/2)
	read = readPackages(root, b, true, nil)
	if read.err != nil || len(read.pkgs) != 20 || read.ix != nil || !errors.Is(read.ixErr, ErrBudgetExhausted) {
		t.Fatalf("index over budget: %+v", read)
	}
	if b.Used() != statusLen {
		t.Fatalf("used %d, want only the status file (%d)", b.Used(), statusLen)
	}

	// Not even the status file fits: the container fails, nothing stays taken.
	b = NewBudget(statusLen / 2)
	read = readPackages(root, b, true, nil)
	if !errors.Is(read.err, ErrBudgetExhausted) || read.pkgs != nil {
		t.Fatalf("status over budget: %+v", read)
	}
	if b.Used() != 0 {
		t.Fatalf("used %d after a failed read", b.Used())
	}
}

// Many containers of different images, each within its own limits, must not
// add up beyond the budget shared by all workers. Which containers are left
// out depends only on their names, never on how the workers are scheduled.
func TestContainerPkgsSharedBudget(t *testing.T) {
	roots := map[int]fs.FS{}
	var cts []model.Container
	for i := range 40 {
		roots[300+i] = containerRoot(20)
		// Name order is the reverse of ID order.
		cts = append(cts, model.Container{ID: fmt.Sprintf("c%02d", i), Name: fmt.Sprintf("app-%02d", 39-i), PID: 300 + i, ImageID: fmt.Sprintf("sha256:img%d", i)})
	}
	open := func(pid int) (fs.FS, io.Closer, error) { return roots[pid], nopCloser{}, nil }
	collect := func(budget int64) (*ContainerPkgsResult, []string) {
		run := &Run{results: map[string]Result{"containers.docker": &ContainersResult{Runtime: "docker", Containers: cts}}}
		res, err := ContainerPkgsCollector{OpenRoot: open, Budget: budget}.Collect(context.Background(), run)
		if err != nil {
			t.Fatal(err)
		}
		return as[*ContainerPkgsResult](t, res), run.warnings()
	}

	r, warns := collect(0) // default budget: plenty
	if len(r.Indexes) != 40 || len(warns) != 0 {
		t.Fatalf("default budget: %d indexes, warnings %v", len(r.Indexes), warns)
	}

	one := NewBudget(1 << 30)
	readPackages(roots[300], one, true, nil)
	budget := one.Used() * 10 // about 10 of 40 fit
	// outcome per container in name order: F full, P packages only, X failed
	outcome := func(r *ContainerPkgsResult) string {
		var b strings.Builder
		for i := 39; i >= 0; i-- { // app-00 is c39
			id := fmt.Sprintf("c%02d", i)
			inv := r.Inventories[id]
			switch {
			case inv.Status == model.StatusOK && r.Indexes[id] != nil:
				b.WriteByte('F')
			case inv.Status == model.StatusOK:
				b.WriteByte('P')
			case inv.Status == model.StatusFailed && strings.Contains(inv.Error, ErrBudgetExhausted.Error()):
				b.WriteByte('X')
			default:
				t.Fatalf("%s: %+v", id, inv)
			}
		}
		return b.String()
	}
	r, warns = collect(budget)
	first := outcome(r)
	t.Logf("outcome in name order: %s", first)
	if !regexp.MustCompile(`^F{5,10}P*X+$`).MatchString(first) {
		t.Errorf("outcome in name order %s: want full reads first, then packages only, then failed", first)
	}
	if len(warns) == 0 || !strings.Contains(strings.Join(warns, "\n"), "--container-budget-mib") {
		t.Errorf("warnings: %v", warns)
	}
	for range 20 {
		if r, _ := collect(budget); outcome(r) != first {
			t.Fatalf("outcome changed between runs:\n%s\n%s", first, outcome(r))
		}
	}
}

// Containers of one image share a read and the decision about it: they are
// all in or all out, and count against the budget once.
func TestContainerPkgsAdmitsSharedReadOnce(t *testing.T) {
	root := containerRoot(20)
	var cts []model.Container
	for i := range 30 {
		cts = append(cts, model.Container{ID: fmt.Sprintf("c%02d", i), Name: fmt.Sprintf("web-%02d", i), PID: 400 + i, ImageID: "sha256:same"})
	}
	open := func(int) (fs.FS, io.Closer, error) { return root, nopCloser{}, nil }
	one := NewBudget(1 << 30)
	readPackages(root, one, true, nil)
	run := &Run{results: map[string]Result{"containers.docker": &ContainersResult{Runtime: "docker", Containers: cts}}}
	res, err := ContainerPkgsCollector{OpenRoot: open, Budget: one.Used() + 64}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	r := as[*ContainerPkgsResult](t, res)
	if len(r.Indexes) != 30 || len(run.warnings()) != 0 {
		t.Fatalf("%d of 30 indexed, warnings %v", len(r.Indexes), run.warnings())
	}
}

// A container over its own limit is refused from its sizes alone, without
// reading it and without taking budget from the others.
func TestContainerPkgsRefusesOversizeWithoutReading(t *testing.T) {
	big := containerRoot(1)
	big["var/lib/dpkg/status"] = &fstest.MapFile{Data: make([]byte, containerLimits.status+1)}
	big["var/lib/dpkg/info/huge.list"] = &fstest.MapFile{Data: make([]byte, 0)}
	sz := measureDpkg(big)
	if sz.status != containerLimits.status+1 || sz.statusFile == nil {
		t.Fatalf("measure: %+v", sz)
	}
	probes := []probe{{inv: &model.ContainerInventory{}, size: sz}, {inv: &model.ContainerInventory{}, size: dpkgSize{status: 100, lists: 100}}}
	if over := admit(probes, 300); over != 0 {
		t.Errorf("over %d", over)
	}
	if probes[0].inv.Status != model.StatusFailed || !strings.Contains(probes[0].inv.Error, "larger than") {
		t.Errorf("oversize: %+v", probes[0].inv)
	}
	if !probes[1].index || probes[1].inv.Status != "" {
		t.Errorf("small one: %+v", probes[1])
	}
}
