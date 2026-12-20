package model

import "time"

// SnapshotSchemaVersion is the version of the snapshot format produced by
// provenum-collect. Any incompatible change requires a new version and an ADR.
const SnapshotSchemaVersion = 1

// Snapshot is the complete local inventory of one host, produced by
// provenum-collect and delivered unchanged by every collection mode
// (SSH, upload, agent).
//
// Section rule: a section whose collector did not succeed is omitted, never
// sent empty. An empty list (`[]`) means the collector succeeded and found
// nothing. The per-collector status in Collectors is authoritative.
type Snapshot struct {
	Schema      int            `json:"schema" desc:"Snapshot schema version (1)."`
	CollectedAt time.Time      `json:"collected_at" desc:"When collection started (UTC)."`
	Agent       Agent          `json:"agent"`
	Collectors  []CollectorRun `json:"collectors" desc:"Status of every collector. Mandatory; consumers must check it before trusting a section."`
	Host        *Host          `json:"host,omitempty"`
	// Packages lists every entry in the dpkg database except those marked
	// not-installed (same set as `dpkg-query -W`), including config-files.
	Packages []Package `json:"packages,omitzero" desc:"dpkg packages (collector dpkg). Same set as dpkg-query -W."`
	AptLists []AptList `json:"apt_lists,omitzero" desc:"Package lists apt has downloaded (collector aptsources)."`
	// AptSources is empty, not nil, when apt has no sources configured;
	// nil means unknown (collector did not run, or an older collector).
	AptSources []AptSource        `json:"apt_sources,omitzero" desc:"Source entries apt is configured with: types, suites and components only (collector aptsources)."`
	Available  []AvailablePackage `json:"available,omitzero" desc:"Versions of installed packages present in apt's lists (collector aptsources). No pin/priority evaluation."`
	Units      []Unit             `json:"units,omitzero" desc:"systemd services and timers (collector systemd)."`
	// Containers are reported per runtime; see collectors containers.docker and containers.podman.
	Containers []Container    `json:"containers,omitzero" desc:"Containers of all runtimes whose collector succeeded."`
	Processes  []ProcessGroup `json:"processes,omitzero" desc:"Files in use by running processes, grouped by workload (collector procmaps)."`
	// PrivilegedFiles are the host's package files that start with raised
	// privileges (setuid or setgid bit, file capabilities), whether or not
	// they run at scan time.
	PrivilegedFiles []PrivilegedFile `json:"privileged_files,omitzero" desc:"Package files with the setuid or setgid bit or file capabilities (collector privileged)."`
	// PackageLog is nil when collector dpkglog did not succeed.
	PackageLog *PackageLog `json:"package_log,omitempty" desc:"Upgrades of the packages whose replaced files a running host process maps, from /var/log/dpkg.log (collector dpkglog)."`
	Runtime    *Runtime    `json:"runtime,omitempty" desc:"Resource use of the collect process itself."`
}

// Runtime describes the resource use of the process that produced the
// snapshot, measured when collection finished (encoding the JSON afterwards
// is not included).
type Runtime struct {
	MaxRSSKB int64 `json:"max_rss_kb" desc:"Peak resident set size in KiB (getrusage ru_maxrss)."`
}

// Agent identifies the binary that produced the snapshot.
type Agent struct {
	Name      string `json:"name" desc:"The collecting binary: always \"provenum-collect\"."`
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	Root      bool   `json:"root" desc:"Whether collection ran with effective UID 0. Several collectors need root."`
}

// CollectorStatus is the outcome of one collector run.
type CollectorStatus string

// Collector outcomes.
const (
	StatusOK          CollectorStatus = "ok"
	StatusFailed      CollectorStatus = "failed"
	StatusUnsupported CollectorStatus = "unsupported"
	StatusSkipped     CollectorStatus = "skipped"
)

// JSONSchemaEnum lists the allowed values for the JSON schema.
func (CollectorStatus) JSONSchemaEnum() []string {
	return []string{string(StatusOK), string(StatusFailed), string(StatusUnsupported), string(StatusSkipped)}
}

// CollectorRun records the outcome of one collector. It is mandatory for
// every collector that was configured, whatever its outcome.
type CollectorRun struct {
	Name       string          `json:"name"`
	Status     CollectorStatus `json:"status"`
	Error      string          `json:"error,omitempty" desc:"Why the collector failed, was unsupported or skipped."`
	Warnings   []string        `json:"warnings,omitempty" desc:"Problems that did not fail the collector but may make its data incomplete."`
	DurationMS int64           `json:"duration_ms"`
}

// Host describes the machine itself.
type Host struct {
	Hostname string `json:"hostname,omitempty"`
	// MachineID is /etc/machine-id. It is NOT guaranteed to be unique: cloned
	// VMs and images frequently share it. Never use it as the sole identity.
	MachineID string     `json:"machine_id,omitempty" desc:"/etc/machine-id. Not guaranteed unique (cloned VMs); never use as sole identity."`
	BootID    string     `json:"boot_id,omitempty"`
	Arch      string     `json:"arch,omitempty" desc:"Kernel machine architecture (uname -m)."`
	OS        *OSRelease `json:"os,omitempty"`
	Kernel    *Kernel    `json:"kernel,omitempty"`
}

// OSRelease holds the fields of os-release(5) Provenum uses.
type OSRelease struct {
	ID              string   `json:"id"`
	IDLike          []string `json:"id_like,omitempty"`
	Name            string   `json:"name,omitempty"`
	Version         string   `json:"version,omitempty"`
	VersionID       string   `json:"version_id,omitempty"`
	VersionCodename string   `json:"version_codename,omitempty"`
	PrettyName      string   `json:"pretty_name,omitempty"`
}

// Package is one entry of the dpkg database.
type Package struct {
	Name          string `json:"name"`
	Arch          string `json:"arch"`
	Version       string `json:"version"`
	SourceName    string `json:"source_name" desc:"From the Source field; defaults to the binary package name."`
	SourceVersion string `json:"source_version" desc:"From Source: name (version); defaults to the binary version."`
	Status        string `json:"status" desc:"dpkg package state, e.g. installed, config-files, half-configured."`
	Want          string `json:"want" desc:"dpkg selection state: install, hold, deinstall, purge, unknown."`
}

// Ref returns the package reference used throughout the snapshot: "name:arch".
func (p Package) Ref() string { return p.Name + ":" + p.Arch }

// AptSource is one source entry of apt's configuration (sources.list,
// sources.list.d). URIs and options are never reported: they can carry
// credentials.
type AptSource struct {
	File       string   `json:"file"`
	Types      []string `json:"types,omitempty" desc:"deb, deb-src."`
	Suites     []string `json:"suites,omitempty" desc:"e.g. bookworm-security."`
	Components []string `json:"components,omitempty"`
	Error      string   `json:"error,omitempty" desc:"Set when the file could not be read or parsed; its entries are missing."`
}

// AptList is one Packages index apt has downloaded, with metadata from the
// matching (In)Release file.
type AptList struct {
	ID                   string     `json:"id" desc:"File name in /var/lib/apt/lists without the _Packages suffix."`
	Origin               string     `json:"origin,omitempty"`
	Label                string     `json:"label,omitempty"`
	Suite                string     `json:"suite,omitempty"`
	Codename             string     `json:"codename,omitempty"`
	Component            string     `json:"component,omitempty"`
	Architecture         string     `json:"architecture,omitempty"`
	ReleaseDate          *time.Time `json:"release_date,omitempty" desc:"Date field of the Release file: when the archive was published."`
	ValidUntil           *time.Time `json:"valid_until,omitempty"`
	NotAutomatic         bool       `json:"not_automatic,omitempty" desc:"Release has NotAutomatic: yes (e.g. backports); apt does not upgrade to it by default."`
	ButAutomaticUpgrades bool       `json:"but_automatic_upgrades,omitempty"`
	ModifiedAt           time.Time  `json:"modified_at" desc:"Modification time of the list file."`
	Error                string     `json:"error,omitempty" desc:"Set when the list could not be read; its versions are then missing from available."`
}

// AvailablePackage lists the versions of one installed package that are
// present in apt's lists.
type AvailablePackage struct {
	Name     string             `json:"name"`
	Arch     string             `json:"arch"`
	Versions []AvailableVersion `json:"versions"`
}

// AvailableVersion is one version and the lists it appears in.
type AvailableVersion struct {
	Version string   `json:"version"`
	Lists   []string `json:"lists" desc:"AptList IDs containing this version."`
	// Phased is nil when the version is not phased (no list gives a
	// Phased-Update-Percentage below 100).
	Phased *int `json:"phased,omitempty" desc:"Lowest Phased-Update-Percentage (0 to 99) of this version in its lists: Ubuntu's phased update, which apt upgrade may hold back. Absent when not phased."`
}

// Kernel describes the running and installed kernels.
type Kernel struct {
	Running string `json:"running" desc:"Running kernel release (uname -r)."`
	// Build is empty when unknown. Debian kernels end it with the package
	// version they were built from: "... Debian 6.1.192-3 (2026-11-20)".
	Build string `json:"build,omitempty" desc:"Build of the running kernel (uname -v, /proc/sys/kernel/version). Absent when unknown."`
	// RunningPackage is the package that installed the running kernel image,
	// empty when the running kernel is not from a distribution package
	// (e.g. WSL or a custom build).
	RunningPackage string `json:"running_package,omitempty"`
	// Installed is nil when unknown (file index unavailable) and empty when
	// no kernel image package is installed (e.g. WSL, containers).
	Installed []KernelImage `json:"installed,omitzero" desc:"Installed kernel image packages (owning a /boot/vmlinuz-* file), newest first. Absent when unknown."`
	// NewestInstalled is empty when unknown (no kernel image packages).
	NewestInstalled string `json:"newest_installed,omitempty" desc:"Kernel release of the newest installed image of the running flavour. Absent when unknown."`
	// RunningIsNewest is nil when it cannot be determined.
	RunningIsNewest        *bool    `json:"running_is_newest,omitempty" desc:"Absent when unknown (e.g. running kernel not packaged)."`
	RebootRequired         bool     `json:"reboot_required" desc:"/run/reboot-required exists."`
	RebootRequiredPackages []string `json:"reboot_required_packages,omitempty" desc:"Contents of /run/reboot-required.pkgs."`
	// Livepatches is nil when unknown (/sys/kernel not readable) and empty
	// when no live patch is loaded.
	Livepatches []Livepatch `json:"livepatches,omitzero" desc:"Live patches loaded into the running kernel (/sys/kernel/livepatch). Absent when unknown."`
}

// Livepatch is one live patch loaded into the running kernel.
type Livepatch struct {
	Name       string `json:"name" desc:"Name of the patch module (its directory in /sys/kernel/livepatch)."`
	Enabled    bool   `json:"enabled" desc:"Its enabled file is 1."`
	Transition bool   `json:"transition,omitempty" desc:"Its transition file is 1: being applied or removed."`
}

// KernelImage is one installed kernel image package.
type KernelImage struct {
	Package string `json:"package"`
	Version string `json:"version"`
	Release string `json:"release" desc:"Kernel release, e.g. 6.1.0-28-amd64."`
}

// Unit is a systemd service or timer.
type Unit struct {
	Name         string `json:"name"`
	Type         string `json:"type" desc:"service or timer."`
	Description  string `json:"description,omitempty"`
	LoadState    string `json:"load_state"`
	ActiveState  string `json:"active_state"`
	SubState     string `json:"sub_state"`
	MainPID      int    `json:"main_pid,omitempty"`
	FragmentPath string `json:"fragment_path,omitempty"`
	// ExecPaths holds only the executable paths of ExecStart; arguments are
	// never collected because they may contain secrets.
	ExecPaths       []string `json:"exec_paths,omitempty" desc:"Executable paths of ExecStart (arguments are never collected)."`
	Package         string   `json:"package,omitempty" desc:"name:arch of the package owning the first resolvable ExecStart executable."`
	UnitFilePackage string   `json:"unit_file_package,omitempty" desc:"name:arch of the package owning the unit file."`
	Triggers        string   `json:"triggers,omitempty" desc:"For timers: the unit the timer activates."`
}

// Container is a container of a supported runtime.
type Container struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Runtime     string     `json:"runtime" desc:"docker or podman."`
	Image       string     `json:"image" desc:"Image reference as configured for the container."`
	ImageID     string     `json:"image_id"`
	RepoDigests []string   `json:"repo_digests,omitempty"`
	State       string     `json:"state"`
	PID         int        `json:"pid,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	Compose     *Compose   `json:"compose,omitempty"`
	// ImageMeta is what the container's image declares about the versions
	// of its software: the allowlisted environment variables of the image's
	// configuration (ImageVersionEnv) and its OCI version labels
	// (ImageVersionLabels). Nothing else of the environment is read, and
	// the container's own environment never.
	ImageMeta []ImageMeta `json:"image_meta,omitempty" desc:"Allowlisted version variables and OCI version labels of the image's configuration; nothing else of the environment."`
	// Inventory is the container's own OS and packages (collector
	// containerpkgs). Absent when that collector did not run successfully.
	Inventory *ContainerInventory `json:"inventory,omitempty"`
}

// ImageMeta is one version declaration of an image.
type ImageMeta struct {
	Kind  string `json:"kind" desc:"env (a variable of the image's configuration) or label."`
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Kinds of ImageMeta.
const (
	ImageMetaEnv   = "env"
	ImageMetaLabel = "label"
)

// ImageVersionEnv returns the environment variables of an image's
// configuration that are read: the versions official images declare for
// software they build from source or install from their own repository,
// checked against the official Dockerfiles (testdata/imagemeta/README.md).
func ImageVersionEnv() []string {
	return []string{
		"HTTPD_VERSION", "JAVA_VERSION", "MARIADB_VERSION", "MYSQL_VERSION", "NGINX_VERSION", "NODE_VERSION",
		"PG_VERSION", "PHP_VERSION", "PYTHON_VERSION", "REDIS_VERSION", "TOMCAT_VERSION",
	}
}

// ImageVersionLabels returns the image labels that are read: the OCI
// version, and the title and reference name that say whose version it is.
func ImageVersionLabels() []string {
	return []string{"org.opencontainers.image.ref.name", "org.opencontainers.image.title", "org.opencontainers.image.version"}
}

// Compose holds the Docker Compose labels of a container.
type Compose struct {
	Project     string `json:"project"`
	Service     string `json:"service"`
	WorkingDir  string `json:"working_dir,omitempty"`
	ConfigFiles string `json:"config_files,omitempty"`
}

// ContainerInventory is the package inventory read from a running
// container's root filesystem.
type ContainerInventory struct {
	Status   CollectorStatus `json:"status"`
	Error    string          `json:"error,omitempty"`
	OS       *OSRelease      `json:"os,omitempty"`
	Packages []Package       `json:"packages,omitzero"`
}

// Workload kinds used to attribute processes.
const (
	WorkloadUnit      = "unit"
	WorkloadContainer = "container"
	WorkloadOther     = "other"
)

// ProcessGroup aggregates the running processes of one workload: a systemd
// unit (service or scope), a container, or other processes, grouped by
// process name.
type ProcessGroup struct {
	Kind        string `json:"kind" desc:"unit, container or other."`
	Unit        string `json:"unit,omitempty"`
	ContainerID string `json:"container_id,omitempty"`
	Command     string `json:"command,omitempty" desc:"Process name (comm) of the group's other processes; empty for units, containers and other processes beyond the cap of named groups."`
	Processes   int    `json:"processes"`
	// PackageIndex says whether files could be mapped to packages:
	// "ok" or "unavailable" (e.g. container without a dpkg file index).
	PackageIndex     string          `json:"package_index" desc:"ok or unavailable."`
	InUse            []InUsePackage  `json:"in_use,omitzero" desc:"Packages whose executables or shared libraries are mapped."`
	UnownedFiles     []string        `json:"unowned_files,omitzero" desc:"Mapped executable files not owned by any package (capped)."`
	UnownedTruncated bool            `json:"unowned_truncated,omitempty"`
	RestartNeeded    []RestartNeeded `json:"restart_needed,omitzero" desc:"Processes still mapping deleted package files."`
}

// InUsePackage is a package with the files of it that are mapped.
type InUsePackage struct {
	Package string   `json:"package" desc:"name:arch."`
	Files   []string `json:"files"`
}

// RestartNeeded is a process that still maps replaced or removed package files.
type RestartNeeded struct {
	PID  int    `json:"pid"`
	Comm string `json:"comm"`
	// Start is when the process started, by the host's clock; absent when
	// unknown (older collector, /proc/stat unreadable).
	Start        time.Time     `json:"start,omitzero" desc:"When the process started (UTC, the host's clock): /proc/<pid>/stat starttime plus btime of /proc/stat. Absent when unknown."`
	DeletedFiles []DeletedFile `json:"deleted_files"`
}

// PackageLog is the upgrade history, from dpkg's log, of the host packages
// whose replaced files a running host process maps (collector dpkglog).
// It tells which version such a process loaded: the version an upgrade
// after its start replaced (ADR 0010).
type PackageLog struct {
	// Since is the time of the oldest entry read: the history is complete
	// from then on. Absent when there is no log, or nothing was to be
	// looked up.
	Since    time.Time        `json:"since,omitzero" desc:"Time of the oldest log entry read (UTC): the history is complete from then on. Absent when no log was read."`
	Upgrades []PackageUpgrade `json:"upgrades" desc:"Upgrades of the packages whose replaced files a running host process maps, oldest first."`
}

// PackageUpgrade is one "upgrade" action of dpkg's log.
type PackageUpgrade struct {
	// Time is when the new version's files were in place: the time of its
	// "status unpacked" entry, or of the "upgrade" entry when that is
	// missing (UTC, converted from the host's local time).
	Time    time.Time `json:"time" desc:"When the new version's files were unpacked (UTC): its status unpacked entry, else the upgrade entry."`
	Package string    `json:"package" desc:"name:arch, as dpkg logs it."`
	From    string    `json:"from" desc:"Version replaced."`
	To      string    `json:"to" desc:"Version installed."`
}

// PrivilegedFile is a package file with the setuid or setgid bit, file
// capabilities, or capabilities that could not be read.
type PrivilegedFile struct {
	Path         string            `json:"path"`
	Package      string            `json:"package" desc:"name:arch of the owning package."`
	Mode         string            `json:"mode" desc:"Permission bits in octal, special bits included, e.g. 4755."`
	Capabilities *FileCapabilities `json:"capabilities,omitempty" desc:"File capabilities (security.capability), if any."`
	// CapabilitiesUnknown says why the capabilities could not be read; the
	// file is listed because it may have any.
	CapabilitiesUnknown string `json:"capabilities_unknown,omitempty" desc:"Why the file's capabilities could not be read; the file is listed because it may have any."`
}

// FileCapabilities are the capabilities a file grants when started
// (capabilities(7)), by name, e.g. cap_net_raw.
type FileCapabilities struct {
	Permitted   []string `json:"permitted,omitzero"`
	Inheritable []string `json:"inheritable,omitzero"`
	Effective   bool     `json:"effective" desc:"The permitted capabilities are effective at once (the e in getcap output)."`
}

// DeletedFile is a mapped file that has been deleted or replaced on disk.
type DeletedFile struct {
	Path    string `json:"path"`
	Package string `json:"package" desc:"name:arch of the package that owns the path today."`
}
