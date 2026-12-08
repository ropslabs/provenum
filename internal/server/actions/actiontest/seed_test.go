package actiontest

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

func TestSeed(t *testing.T) {
	st, err := store.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := Seed(t.Context(), st, time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	as, err := st.Actions(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range as {
		got = append(got, fmt.Sprintf("P%d %s", a.Priority, a.Key))
	}
	want := []string{
		"P0 package-upgrade:Debian:bookworm:policykit-1",
		"P0 apt-sources:add-security:id-db-01",
		"P1 package-upgrade:Debian:bookworm:openssl",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}
