package setup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Check tells the four states apart and changes nothing in any of them.
func TestCheck(t *testing.T) {
	ctx := context.Background()
	o := opts(t, System{Root: t.TempDir()})
	db := filepath.Join(o.DataDir, DatabaseName)
	// The data directory exists (as a new Docker volume does), nothing in it.
	if err := os.MkdirAll(o.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	err := Check(ctx, o.DataDir, o.KeyFile, "")
	if !errors.Is(err, ErrNotInitialised) || !strings.Contains(err.Error(), "docker compose run --rm provenum init") {
		t.Fatalf("before init: %v", err)
	}
	if _, err := os.Stat(db); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Check created the database")
	}

	if _, err := Init(ctx, o); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, o.DataDir, o.KeyFile, ""); err != nil {
		t.Fatalf("after init: %v", err)
	}

	// Database without its key.
	key, err := os.ReadFile(o.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(o.KeyFile, o.KeyFile+".away"); err != nil {
		t.Fatal(err)
	}
	err = Check(ctx, o.DataDir, o.KeyFile, "")
	if err == nil || errors.Is(err, ErrNotInitialised) || !strings.Contains(err.Error(), "master key "+o.KeyFile+" is missing") ||
		!strings.Contains(err.Error(), "Do not run init again") {
		t.Fatalf("database without key: %v", err)
	}
	if _, err := os.Stat(o.KeyFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Check created a master key")
	}

	// Key without its database.
	if err := os.Rename(o.KeyFile+".away", o.KeyFile); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{db, db + "-wal", db + "-shm"} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	err = Check(ctx, o.DataDir, o.KeyFile, "")
	if err == nil || errors.Is(err, ErrNotInitialised) || !strings.Contains(err.Error(), "no initialised database") ||
		!strings.Contains(err.Error(), "never overwrites") {
		t.Fatalf("key without database: %v", err)
	}
	if after, _ := os.ReadFile(o.KeyFile); string(after) != string(key) {
		t.Fatal("Check changed the master key")
	}
	if _, err := os.Stat(db); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Check created the database")
	}

	// The systemd credential counts as the key, as for the server.
	creds := t.TempDir()
	if err := os.Remove(o.KeyFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(creds, "master.key"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, o.DataDir, o.KeyFile, creds); err == nil || !strings.Contains(err.Error(), filepath.Join(creds, "master.key")) {
		t.Fatalf("credential without database: %v", err)
	}
}
