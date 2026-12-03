// Command provenum-collect inventories the local host and prints one JSON
// snapshot to stdout. It is the only Provenum binary that runs on inventoried
// hosts, in every collection mode, and it only reads (ADR 0005, ADR 0006).
//
// It deliberately depends on nothing but the collectors, the snapshot model
// and the standard library (flag instead of cobra): no SQLite, no SSH or
// crypto, no YAML, no server code. deps_test.go enforces that.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/ropslabs/provenum/internal/collect"
	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/version"
)

const name = "provenum-collect"

const usage = `Usage: provenum-collect [flags]

Inventories this host (OS, kernel, packages, apt lists, systemd units,
containers and their packages, files in use by running processes) and prints
one JSON snapshot to stdout. It only reads; it never changes the system.

Run it as root for a complete inventory: reading other processes' memory
maps and container filesystems requires it. Every collector reports its
status in "collectors"; a section whose collector did not succeed is
omitted, never sent empty.

Flags:
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Geteuid() == 0)
	stop()
	os.Exit(code)
}

// run executes provenum-collect and returns the exit code: 0 on success,
// 1 on an error, 2 on wrong usage.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, root bool) int {
	opts := collect.DefaultOptions()
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	pretty := fs.Bool("pretty", false, "indent the JSON output")
	showVersion := fs.Bool("version", false, "print version, commit and build date, then exit")
	versionJSON := fs.Bool("json", false, "with -version: print build information as JSON")
	budgetMiB := fs.Int64("container-budget-mib", opts.ContainerBudget>>20, "dpkg data read from all container roots together, in MiB")
	fs.StringVar(&opts.RootPath, "root", opts.RootPath, "filesystem root to inventory")
	fs.StringVar(&opts.ProcPath, "proc", opts.ProcPath, "procfs mount of the host")
	fs.StringVar(&opts.DockerSocket, "docker-socket", opts.DockerSocket, "Docker Engine API socket")
	fs.StringVar(&opts.PodmanSocket, "podman-socket", opts.PodmanSocket, "Podman API socket (Docker-compatible)")
	fs.DurationVar(&opts.Timeout, "timeout", opts.Timeout, "hard time limit per collector")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "%s takes no arguments, got %q\n", name, fs.Args())
		return 2
	}
	if *showVersion {
		return printVersion(stdout, stderr, *versionJSON)
	}
	if *budgetMiB <= 0 {
		_, _ = fmt.Fprintf(stderr, "-container-budget-mib must be positive, got %d\n", *budgetMiB)
		return 2
	}
	opts.ContainerBudget = *budgetMiB << 20

	if err := collectSnapshot(ctx, opts, root, *pretty, stdout, stderr); err != nil {
		_, _ = fmt.Fprintln(stderr, "Error:", err)
		return 1
	}
	return 0
}

func collectSnapshot(ctx context.Context, opts collect.Options, root, pretty bool, stdout, stderr io.Writer) error {
	if !root {
		_, _ = fmt.Fprintln(stderr, "warning: not running as root; collectors that need root (containerpkgs, procmaps) will report failures. Run with sudo for a complete inventory.")
	}
	runner, closer, err := collect.NewDefaultRunner(opts)
	if err != nil {
		return fmt.Errorf("set up collectors: %w", err)
	}
	defer func() { _ = closer.Close() }()

	info := version.Get()
	snap := runner.Snapshot(ctx, model.Agent{
		Name: name, Version: info.Version, Commit: info.Commit, BuildDate: info.Date, Root: root,
	})
	snap.Runtime = processRuntime()

	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(snap); err != nil {
		return fmt.Errorf("write snapshot: %w", err)
	}
	return nil
}

func printVersion(stdout, stderr io.Writer, asJSON bool) int {
	info := version.Get()
	var err error
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(info)
	} else {
		_, err = fmt.Fprintf(stdout, "%s %s\ncommit:  %s\nbuilt:   %s\ngo:      %s\nplatform: %s\n",
			name, info.Version, info.Commit, info.Date, info.GoVersion, info.Platform)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "Error: write version:", err)
		return 1
	}
	return 0
}
