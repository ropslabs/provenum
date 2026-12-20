package collect

import (
	"errors"
	"fmt"
	"io"
	"syscall"
	"time"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
)

// Options configure the default collector set.
type Options struct {
	RootPath     string        // filesystem root to inventory, normally "/"
	ProcPath     string        // procfs of the host, normally "/proc"
	DockerSocket string        // Docker Engine API socket
	PodmanSocket string        // Podman (Docker-compatible) API socket
	Timeout      time.Duration // hard limit per collector
	// ContainerBudget bounds the dpkg data read from all container roots
	// together, in bytes (DefaultContainerBudget if 0).
	ContainerBudget int64
}

// DefaultOptions returns the options used by provenum-collect.
func DefaultOptions() Options {
	return Options{
		RootPath:     "/",
		ProcPath:     "/proc",
		DockerSocket: "/run/docker.sock",
		PodmanSocket: "/run/podman/podman.sock",
		Timeout:      60 * time.Second,

		ContainerBudget: DefaultContainerBudget,
	}
}

// NewDefaultRunner wires all collectors. The returned closer releases the
// opened filesystem roots.
func NewDefaultRunner(o Options) (*Runner, io.Closer, error) {
	root, rootCloser, err := rootfs.Open(o.RootPath)
	if err != nil {
		return nil, nil, err
	}
	proc, procCloser, err := rootfs.Open(o.ProcPath)
	if err != nil {
		_ = rootCloser.Close()
		return nil, nil, err
	}
	closer := multiCloser{rootCloser, procCloser}
	r, err := NewRunner(o.Timeout,
		HostCollector{Root: root, Proc: proc, Machine: unameMachine},
		OSReleaseCollector{Root: root},
		DpkgCollector{Root: root},
		DpkgFilesCollector{Root: root},
		PrivilegedCollector{Root: root, Caps: HostCaps(o.RootPath, root)},
		AptSourcesCollector{Root: root},
		KernelCollector{Root: root, Proc: proc},
		SystemdCollector{Root: root, Connect: ConnectSystemd},
		ContainersCollector{Runtime: "docker", Socket: o.DockerSocket, Root: root},
		ContainersCollector{Runtime: "podman", Socket: o.PodmanSocket, Root: root},
		ContainerPkgsCollector{OpenRoot: OpenProcRoot(o.ProcPath), Budget: o.ContainerBudget},
		ProcMapsCollector{Proc: proc},
		DpkgLogCollector{Root: root},
	)
	if err != nil {
		_ = closer.Close()
		return nil, nil, err
	}
	return r, closer, nil
}

type multiCloser []io.Closer

func (m multiCloser) Close() error {
	var errs []error
	for _, c := range m {
		errs = append(errs, c.Close())
	}
	return errors.Join(errs...)
}

func unameMachine() (string, error) {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return "", fmt.Errorf("uname: %w", err)
	}
	return cString(u.Machine[:]), nil
}

// cString converts a NUL-terminated C char array (int8 or uint8 depending
// on the architecture) to a string.
func cString[T int8 | uint8](a []T) string {
	b := make([]byte, 0, len(a))
	for _, c := range a {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}
