// Package ubuntu parses Canonical's OSV data for Ubuntu (ADR 0009).
//
// Source: https://security-metadata.canonical.com/osv/osv-all.tar.xz, the
// Ubuntu Security Team's data in the OSV format, also published in
// github.com/canonical/ubuntu-security-notices (osv/). Format documented in
// https://documentation.ubuntu.com/security/docs/security-updates/osv/ and
// checked against the tarball of 2026-12-18: a 73 MB tar.xz holding
// 15.1 GB of JSON, one file per record:
//
//	osv/cve/<year>/UBUNTU-CVE-<year>-<n>.json  72,092 records, 14.5 GB
//	osv/usn/USN-<n>-<m>.json                    9,275 records (fix notices)
//	osv/lsn/LSN-<n>-<m>.json                       58 records (Livepatch)
//
// Only the UBUNTU-CVE records are read: one per CVE, with Ubuntu's status in
// every release, unfixed ones included. USN and LSN records announce fixes
// of those (USN numbers as evidence and LSN for Livepatch come later).
//
// A record (fields kept; others are ignored, so that new ones do not break
// the import):
//
//	{"id": "UBUNTU-CVE-2026-5419", "withdrawn": "…" (if rejected),
//	 "severity": [{"type": "Ubuntu", "score": "medium"}, {"type": "CVSS_V3", …}],
//	 "affected": [{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "gnutls28"},
//	   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.8.3-1.1ubuntu3.6"}]}],
//	   "ecosystem_specific": {"ubuntu_priority": "low", "binaries": […], "availability": "…"}}]}
//
// package.name is the source package. A release's status maps to the range:
// not-affected (and DNE) is not listed; released has a "fixed" event;
// needed, deferred, ignored, pending, needs-triage and in-progress have none
// and cannot be told apart. Ubuntu's priority is the severity of type
// "Ubuntu"; ecosystem_specific.ubuntu_priority overrides it for one package
// (399 entries in the 2024 records).
//
// Ecosystems kept: Ubuntu:<release>:LTS (the standard archive) and
// Ubuntu:Pro:<release>:LTS (Ubuntu Pro's ESM archives, Pro = true), for the
// releases the caller selects. Not kept: interim releases (Ubuntu:26.10),
// FIPS (Ubuntu:Pro:FIPS…), Realtime (Ubuntu:Pro:Realtime…) and NVIDIA
// BlueField (Ubuntu:Nvidia-BlueField…) kernels (decided 2026-12-19; hosts
// running them get a coverage gap, ROADMAP M3b).
//
// Kernel sources are kept apart (option B, decided 2026-12-19): a kernel CVE
// is listed for every kernel variant of a release (up to 54 for 24.04), which
// gave 2.72 million of 2.84 million rows. Parse passes them as one
// store.UbuntuKernelAdvisory per release, advisory and archive, with every
// variant listed. A source is a kernel when it builds a linux-image-*
// package (ecosystem_specific.binaries): checked against all records of
// 2026-12-18, that holds for exactly the 139 kernel sources, while the
// prefix "linux" would also take linux-firmware, linuxptp, linux-entra-sso
// and linuxcnc. A variant missing from an advisory's list has no data for
// it: unknown, never "not affected" (decided 2026-12-19, ROADMAP M3b PR 3).
//
// The advisory ID is the CVE ID ("UBUNTU-CVE-2026-5419" → "CVE-2026-5419").
// Withdrawn records (rejected CVEs, 185 of the 2024 records) are skipped
// and counted.
//
// The data is CC BY-SA 4.0 (Canonical Ltd.); it is credited wherever it is
// shown (ADR 0009).
//
// The feed is untrusted input (ADR 0011): the caller bounds the
// decompressed size; the parser bounds each file (MaxFileSize), the number
// of records and rows, and the length of every kept field. Invalid records
// and rows are dropped and counted.
package ubuntu

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	debversion "github.com/knqyf263/go-deb-version"

	"github.com/ropslabs/provenum/internal/server/store"
)

// URL is Canonical's OSV tarball.
const URL = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"

// Limits: the largest record had 3.1 MB on 2026-12-18 (a kernel CVE listing
// every binary package of every kernel variant); 72,092 records gave
// 2,842,123 affected entries for 20.04, 22.04, 24.04 and 26.04 (MaxRows
// bounds those), stored as 119,739 rows and 88,902 kernel rows.
const (
	MaxFileSize = 16 << 20
	MaxRecords  = 1_000_000
	MaxRows     = 20_000_000
)

const (
	maxNameLen    = 128
	maxVersionLen = 256
)

var (
	// Debian policy 5.6.1, source package names (Ubuntu uses the same).
	sourcePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
	idPattern     = regexp.MustCompile(`^UBUNTU-(CVE-[0-9]{4}-[0-9]{4,9})$`)
	// Ubuntu:24.04:LTS and Ubuntu:Pro:24.04:LTS; not Ubuntu:26.10,
	// Ubuntu:Pro:FIPS-updates:24.04:LTS or Ubuntu:Pro:Realtime:24.04:LTS.
	ecosystemPattern = regexp.MustCompile(`^Ubuntu:(Pro:)?([0-9]{2}\.[0-9]{2}):LTS$`)
	// The record files of the tarball.
	filePattern = regexp.MustCompile(`^UBUNTU-CVE-[0-9]{4}-[0-9]{4,9}\.json$`)
)

// Priorities are Ubuntu's priorities, highest first.
var Priorities = []string{"critical", "high", "medium", "low", "negligible"}

type record struct {
	ID        string `json:"id"`
	Withdrawn string `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []affected `json:"affected"`
}

type affected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string            `json:"type"`
		Events []json.RawMessage `json:"events"`
	} `json:"ranges"`
	// EcosystemSpecific is kept raw: its binaries list (up to megabytes for
	// a kernel) is only searched for linux-image-, not decoded.
	EcosystemSpecific json.RawMessage `json:"ecosystem_specific"`
}

var (
	kernelBinary   = []byte(`"linux-image-`)
	priorityMarker = []byte(`"ubuntu_priority"`)
)

// Emit receives what Parse reads.
type Emit struct {
	Row    func(store.UbuntuAdvisory) error       // a source package that is not a kernel
	Kernel func(store.UbuntuKernelAdvisory) error // all kernel variants of one advisory, release and archive
}

// Result counts what Parse read.
type Result struct {
	Records   int64 // rows and kernel rows passed to Emit
	Kernel    int64 // of those, kernel rows
	Variants  int64 // kernel variants in the kernel rows
	Dropped   int64 // invalid records and rows of selected releases, duplicate records
	Skipped   int64 // rows of ecosystems or releases not imported
	Files     int64 // UBUNTU-CVE records read
	Withdrawn int64 // withdrawn records, skipped
	// Releases are the selected releases with at least one valid row,
	// sorted.
	Releases []string
}

// Parse reads the tarball's tar stream (already decompressed) from r and
// passes every valid row of the releases that keep selects (all if keep is
// nil) to emit. It fails on a broken tar stream, on a record file larger
// than MaxFileSize and on more than MaxRecords records or MaxRows affected
// entries.
func Parse(r io.Reader, keep func(release string) bool, emit Emit) (Result, error) {
	return parse(r, keep, emit, limits{file: MaxFileSize, records: MaxRecords, rows: MaxRows})
}

// Only selects the given releases.
func Only(releases []string) func(string) bool {
	return func(r string) bool { return slices.Contains(releases, r) }
}

type limits struct{ file, records, rows int64 }

func parse(r io.Reader, keep func(string) bool, emit Emit, lim limits) (Result, error) {
	if keep == nil {
		keep = func(string) bool { return true }
	}
	p := parser{keep: keep, emit: emit, lim: lim, seen: map[string]bool{}, releases: map[string]bool{}}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return p.res, fmt.Errorf("read tar: %w", err)
		}
		if h.Typeflag != tar.TypeReg || !strings.HasPrefix(h.Name, "osv/cve/") || !filePattern.MatchString(path.Base(h.Name)) {
			continue
		}
		if h.Size > lim.file {
			return p.res, fmt.Errorf("%s: %d bytes, more than %d", limit(h.Name), h.Size, lim.file)
		}
		if p.res.Files >= lim.records {
			return p.res, fmt.Errorf("more than %d records", lim.records)
		}
		p.res.Files++
		b, err := io.ReadAll(io.LimitReader(tr, lim.file+1))
		if err != nil {
			return p.res, fmt.Errorf("%s: %w", limit(h.Name), err)
		}
		if int64(len(b)) > lim.file {
			return p.res, fmt.Errorf("%s: more than %d bytes", limit(h.Name), lim.file)
		}
		if err := p.record(path.Base(h.Name), b); err != nil {
			return p.res, err
		}
	}
	p.res.Releases = make([]string, 0, len(p.releases))
	for rel := range p.releases {
		p.res.Releases = append(p.res.Releases, rel)
	}
	slices.Sort(p.res.Releases)
	return p.res, nil
}

type parser struct {
	keep     func(string) bool
	emit     Emit
	lim      limits
	res      Result
	seen     map[string]bool // advisory IDs read
	releases map[string]bool
}

// record converts one record file. An invalid record is dropped as a whole;
// an invalid row of a selected release only that row.
func (p *parser) record(file string, b []byte) error {
	var rec record
	if err := json.Unmarshal(b, &rec); err != nil {
		return p.drop()
	}
	// The ID must be the file's: a record filed under another name could
	// replace the data of another advisory.
	m := idPattern.FindStringSubmatch(rec.ID)
	if m == nil || file != rec.ID+".json" || p.seen[rec.ID] {
		return p.drop()
	}
	p.seen[rec.ID] = true
	if rec.Withdrawn != "" {
		p.res.Withdrawn++
		return nil
	}
	advisory := m[1]
	priority := ""
	for _, s := range rec.Severity {
		if s.Type == "Ubuntu" && slices.Contains(Priorities, s.Score) {
			priority = s.Score
		}
	}
	type key struct {
		release, source string
		pro             bool
	}
	type kernelKey struct {
		release string
		pro     bool
	}
	keys := map[key]bool{}
	kernel := map[kernelKey]map[string]store.UbuntuKernelFix{}
	for _, a := range rec.Affected {
		em := ecosystemPattern.FindStringSubmatch(a.Package.Ecosystem)
		if em == nil || !p.keep(em[2]) {
			if err := p.count(); err != nil {
				return err
			}
			p.res.Skipped++
			continue
		}
		row, ok := convert(advisory, em[2], em[1] != "", priority, a)
		k := key{row.Release, row.Source, row.Pro}
		if !ok || keys[k] {
			if err := p.drop(); err != nil {
				return err
			}
			continue
		}
		keys[k] = true
		if err := p.count(); err != nil {
			return err
		}
		if bytes.Contains(a.EcosystemSpecific, kernelBinary) {
			kk := kernelKey{row.Release, row.Pro}
			if kernel[kk] == nil {
				kernel[kk] = map[string]store.UbuntuKernelFix{}
			}
			fix := store.UbuntuKernelFix{FixedVersion: row.FixedVersion}
			if row.Priority != priority {
				fix.Priority = row.Priority
			}
			kernel[kk][row.Source] = fix
			continue
		}
		if err := p.emit.Row(row); err != nil {
			return err
		}
		p.res.Records++
		p.releases[row.Release] = true
	}
	// In a stable order: by release, the standard archive first.
	kks := make([]kernelKey, 0, len(kernel))
	for kk := range kernel {
		kks = append(kks, kk)
	}
	slices.SortFunc(kks, func(a, b kernelKey) int {
		if a.release != b.release {
			return strings.Compare(a.release, b.release)
		}
		if a.pro == b.pro {
			return 0
		}
		if b.pro {
			return -1
		}
		return 1
	})
	for _, kk := range kks {
		ka := store.UbuntuKernelAdvisory{Release: kk.release, Advisory: advisory, Pro: kk.pro, Priority: priority, Variants: kernel[kk]}
		if err := p.emit.Kernel(ka); err != nil {
			return err
		}
		p.res.Records++
		p.res.Kernel++
		p.res.Variants += int64(len(ka.Variants))
		p.releases[kk.release] = true
	}
	return nil
}

func (p *parser) count() error {
	if p.res.Records+p.res.Dropped+p.res.Skipped >= p.lim.rows {
		return fmt.Errorf("more than %d rows", p.lim.rows)
	}
	return nil
}

func (p *parser) drop() error {
	if err := p.count(); err != nil {
		return err
	}
	p.res.Dropped++
	return nil
}

// convert checks one affected entry of a kept ecosystem: a valid source
// name and exactly one ECOSYSTEM range, introduced at "0", with an optional
// valid fixed version. Anything else would mean a format change, and
// guessing could report a fixed package as affected or the reverse.
func convert(advisory, release string, pro bool, priority string, a affected) (store.UbuntuAdvisory, bool) {
	row := store.UbuntuAdvisory{Release: release, Source: a.Package.Name, Advisory: advisory, Pro: pro, Priority: priority}
	if len(row.Source) > maxNameLen || !sourcePattern.MatchString(row.Source) || len(a.Ranges) != 1 || a.Ranges[0].Type != "ECOSYSTEM" {
		return row, false
	}
	if bytes.Contains(a.EcosystemSpecific, priorityMarker) {
		var es struct {
			UbuntuPriority string `json:"ubuntu_priority"`
		}
		if json.Unmarshal(a.EcosystemSpecific, &es) != nil || !slices.Contains(Priorities, es.UbuntuPriority) {
			return row, false
		}
		row.Priority = es.UbuntuPriority
	}
	events := a.Ranges[0].Events
	if len(events) == 0 || len(events) > 2 {
		return row, false
	}
	for i, raw := range events {
		var ev map[string]string
		if json.Unmarshal(raw, &ev) != nil || len(ev) != 1 {
			return row, false
		}
		switch {
		case i == 0 && ev["introduced"] == "0":
		case i == 1 && validVersion(ev["fixed"]):
			row.FixedVersion = ev["fixed"]
		default:
			return row, false
		}
	}
	return row, true
}

// validVersion accepts valid Debian versions (Ubuntu uses Debian's format).
func validVersion(v string) bool {
	if v == "" || len(v) > maxVersionLen || !utf8.ValidString(v) || strings.ContainsFunc(v, isSpaceOrControl) {
		return false
	}
	_, err := debversion.NewVersion(v)
	return err == nil
}

func isSpaceOrControl(r rune) bool { return r <= ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) }

// limit shortens names from the feed for error messages.
func limit(s string) string {
	if len(s) > 64 {
		s = s[:64] + "…"
	}
	return strings.ToValidUTF8(s, "?")
}
