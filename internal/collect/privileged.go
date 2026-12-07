package collect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// privileged reports the package files that start with raised privileges:
// the setuid or setgid bit (sudo, pkexec, passwd) or file capabilities
// (ping with cap_net_raw). Their flaws are exploited by starting them, so
// they matter whether or not they run at scan time (procmaps sees only
// what runs). Only files registered by dpkg are checked, with lstat(2) and
// lgetxattr(2): a symlink is never followed and never counts.
const maxPrivilegedFiles = 1000

// privilegedSkip are trees that hold data, configuration and kernel
// modules, not programs; skipping them keeps the check to a few thousand
// files (about 6,000 on a typical Debian host instead of 45,000).
var privilegedSkip = []string{
	"/usr/share/", "/usr/include/", "/usr/src/", "/etc/", "/var/", "/boot/",
	"/usr/lib/modules/", "/usr/lib/firmware/",
}

// ReadCaps returns the raw security.capability attribute of a file, named
// as in fs.FS, without following a final symlink; nil when it has none.
type ReadCaps func(name string) ([]byte, error)

// PrivilegedCollector reports setuid, setgid and capability-carrying
// package files of the host.
type PrivilegedCollector struct {
	Root fs.FS
	Caps ReadCaps
}

// Name implements Collector.
func (PrivilegedCollector) Name() string { return "privileged" }

// Deps implements Collector.
func (PrivilegedCollector) Deps() []string { return []string{"dpkgfiles"} }

// Collect implements Collector.
func (c PrivilegedCollector) Collect(ctx context.Context, run *Run) (Result, error) {
	f, ok := DepResult[*DpkgFilesResult](run, "dpkgfiles")
	if !ok {
		// Unknown is not absent: without the index nothing is known.
		return nil, errors.New("package file index unavailable (collector dpkgfiles did not succeed)")
	}
	var out []model.PrivilegedFile
	var failed []string
	checked := 0
	for p, owner := range f.Index.All() {
		if skipPrivileged(p) {
			continue
		}
		if checked++; checked%1024 == 0 && ctx.Err() != nil {
			return nil, fmt.Errorf("check package files: %w", ctx.Err())
		}
		name := strings.TrimPrefix(p, "/")
		fi, err := fs.Lstat(c.Root, name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue // removed by the admin, or a diverted file: nothing to start
		case err != nil:
			failed = append(failed, p)
			continue
		}
		m := fi.Mode()
		if !m.IsRegular() {
			continue
		}
		pf := model.PrivilegedFile{Path: p, Package: owner, Mode: octalMode(m)}
		raw, err := c.Caps(name)
		switch {
		case err != nil:
			// Counted as privileged: an unreadable attribute may grant anything.
			pf.CapabilitiesUnknown = err.Error()
		case raw != nil:
			caps, err := parseCaps(raw)
			if err != nil {
				pf.CapabilitiesUnknown = err.Error()
			} else if len(caps.Permitted)+len(caps.Inheritable) > 0 {
				pf.Capabilities = caps
			}
		}
		if m&(fs.ModeSetuid|fs.ModeSetgid) == 0 && pf.Capabilities == nil && pf.CapabilitiesUnknown == "" {
			continue
		}
		if len(out) == maxPrivilegedFiles {
			return nil, fmt.Errorf("more than %d privileged package files", maxPrivilegedFiles)
		}
		out = append(out, pf)
	}
	if len(failed) > 0 {
		// A file that cannot be checked may be setuid: the list would be
		// incomplete, and an incomplete list reads as "not privileged".
		sort.Strings(failed)
		return nil, fmt.Errorf("could not check %d package files, e.g. %s", len(failed), failed[0])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return privilegedResult(out), nil
}

func skipPrivileged(p string) bool {
	for _, s := range privilegedSkip {
		if strings.HasPrefix(p, s) {
			return true
		}
	}
	return false
}

// octalMode formats permission and special bits the way chmod(1) takes
// them, e.g. "4755" or "2755".
func octalMode(m fs.FileMode) string {
	v := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		v |= 0o1000
	}
	return fmt.Sprintf("%04o", v)
}

// security.capability holds struct vfs_cap_data (linux/capability.h,
// capabilities(7)), little-endian: magic_etc (revision in the top byte,
// VFS_CAP_FLAGS_EFFECTIVE in bit 0), then {permitted, inheritable} as one
// 32-bit pair (revision 1) or two (revisions 2 and 3, the second holding
// bits 32-63); revision 3 ends with the namespace root uid.
const (
	vfsCapRevisionMask = 0xff000000
	vfsCapRevision1    = 0x01000000
	vfsCapRevision2    = 0x02000000
	vfsCapRevision3    = 0x03000000
	vfsCapEffective    = 0x000001
)

func parseCaps(b []byte) (*model.FileCapabilities, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("security.capability of %d bytes is too short", len(b))
	}
	magic := binary.LittleEndian.Uint32(b)
	pairs, size := 0, 0
	switch magic & vfsCapRevisionMask {
	case vfsCapRevision1:
		pairs, size = 1, 12
	case vfsCapRevision2:
		pairs, size = 2, 20
	case vfsCapRevision3:
		pairs, size = 2, 24
	default:
		return nil, fmt.Errorf("security.capability revision %#x is not known", magic>>24)
	}
	if len(b) != size {
		return nil, fmt.Errorf("security.capability revision %d has %d bytes, want %d", magic>>24, len(b), size)
	}
	var perm, inh uint64
	for i := range pairs {
		perm |= uint64(binary.LittleEndian.Uint32(b[4+8*i:])) << (32 * i)
		inh |= uint64(binary.LittleEndian.Uint32(b[8+8*i:])) << (32 * i)
	}
	return &model.FileCapabilities{
		Permitted: capNames(perm), Inheritable: capNames(inh), Effective: magic&vfsCapEffective != 0,
	}, nil
}

// capabilityNames are the names capabilities(7) gives bits 0-40.
var capabilityNames = []string{
	"cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_fsetid", "cap_kill",
	"cap_setgid", "cap_setuid", "cap_setpcap", "cap_linux_immutable", "cap_net_bind_service",
	"cap_net_broadcast", "cap_net_admin", "cap_net_raw", "cap_ipc_lock", "cap_ipc_owner",
	"cap_sys_module", "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace", "cap_sys_pacct",
	"cap_sys_admin", "cap_sys_boot", "cap_sys_nice", "cap_sys_resource", "cap_sys_time",
	"cap_sys_tty_config", "cap_mknod", "cap_lease", "cap_audit_write", "cap_audit_control",
	"cap_setfcap", "cap_mac_override", "cap_mac_admin", "cap_syslog", "cap_wake_alarm",
	"cap_block_suspend", "cap_audit_read", "cap_perfmon", "cap_bpf", "cap_checkpoint_restore",
}

func capNames(set uint64) []string {
	var out []string
	for i := range 64 {
		if set&(1<<i) == 0 {
			continue
		}
		if i < len(capabilityNames) {
			out = append(out, capabilityNames[i])
		} else {
			out = append(out, "cap_"+strconv.Itoa(i)) // as libcap prints unknown bits
		}
	}
	return out
}

// HostCaps reads security.capability below the host root dir, whose fs.FS
// is root. The returned function is not safe for concurrent use. Directories on the way are resolved inside the root (chroot
// semantics); the file itself is never followed. A filesystem without
// extended attributes has no capabilities.
func HostCaps(dir string, root fs.FS) ReadCaps {
	resolved := map[string]string{} // directory -> resolved; the collector calls it sequentially
	return func(name string) ([]byte, error) {
		dirName := path.Dir("/" + name)
		parent, ok := resolved[dirName]
		if !ok {
			var err error
			if parent, err = rootfs.Resolve(root, dirName); err != nil {
				return nil, fmt.Errorf("resolve %s: %w", dirName, err)
			}
			resolved[dirName] = parent
		}
		buf := make([]byte, 64) // vfs_cap_data is at most 24 bytes
		n, err := lgetxattr(filepath.Join(dir, parent, path.Base(name)), "security.capability", buf)
		switch {
		case errors.Is(err, syscall.ENODATA), errors.Is(err, syscall.ENOTSUP), errors.Is(err, syscall.EOPNOTSUPP):
			return nil, nil
		case err != nil:
			return nil, err
		}
		return buf[:n], nil
	}
}

// lgetxattr(2); the syscall package has no wrapper for it.
func lgetxattr(p, attr string, dest []byte) (int, error) {
	pp, err := syscall.BytePtrFromString(p)
	if err != nil {
		return 0, fmt.Errorf("path %q: %w", p, err)
	}
	ap, err := syscall.BytePtrFromString(attr)
	if err != nil {
		return 0, fmt.Errorf("attribute %q: %w", attr, err)
	}
	n, _, errno := syscall.Syscall6(syscall.SYS_LGETXATTR,
		uintptr(unsafe.Pointer(pp)), uintptr(unsafe.Pointer(ap)), //nolint:gosec // G103: pointers to NUL-terminated strings for the syscall
		uintptr(unsafe.Pointer(&dest[0])), uintptr(len(dest)), 0, 0) //nolint:gosec // G103: buffer for the syscall
	if errno != 0 {
		return 0, fmt.Errorf("lgetxattr %s: %w", p, errno)
	}
	return int(n), nil
}

type privilegedResult []model.PrivilegedFile

// Apply implements Result.
func (r privilegedResult) Apply(s *model.Snapshot) {
	s.PrivilegedFiles = []model.PrivilegedFile(r)
	if s.PrivilegedFiles == nil {
		s.PrivilegedFiles = []model.PrivilegedFile{} // succeeded, found none
	}
}
