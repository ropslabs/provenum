package collect

import (
	"context"
	"os"
	"testing"
)

// BenchmarkReadAptListsHost reads the apt lists of a real root filesystem.
// It is skipped unless PROVENUM_BENCH_ROOT names one (e.g. "/"); it only reads.
//
//	PROVENUM_BENCH_ROOT=/ go test ./internal/collect -run '^$' -bench ReadAptListsHost -benchmem -cpuprofile cpu.out
func BenchmarkReadAptListsHost(b *testing.B) {
	rootPath := os.Getenv("PROVENUM_BENCH_ROOT")
	if rootPath == "" {
		b.Skip("set PROVENUM_BENCH_ROOT to a root filesystem with apt lists")
	}
	r, err := os.OpenRoot(rootPath)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = r.Close() })
	fsys := r.FS()
	pkgs, err := ReadDpkg(fsys, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := ReadAptLists(context.Background(), fsys, pkgs, nil); err != nil {
			b.Fatal(err)
		}
	}
}
