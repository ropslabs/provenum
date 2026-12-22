package setup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ropslabs/provenum/internal/server/secrets"
	"github.com/ropslabs/provenum/internal/server/store"
)

// InitHint names the command that initialises a server, for messages that
// tell the operator to run it: the packaged command and the one of the
// Docker Compose setup (docs/docker.md).
const InitHint = "run `provenum init` first (with Docker Compose: docker compose run --rm provenum init)"

// ErrNotInitialised means neither the database nor the master key exists:
// a new installation that init has not set up yet.
var ErrNotInitialised = errors.New("provenum is not initialised")

// DatabaseName is the SQLite file in the data directory.
const DatabaseName = "provenum.db"

// Check reports whether the two halves of an installation are both there,
// as the server needs them: an initialised database in dataDir and the
// master key (the systemd credential in credentialsDir, else keyFile).
// It never creates, changes or removes either; a missing database file is
// not created. The errors say what is missing and what to do.
func Check(ctx context.Context, dataDir, keyFile, credentialsDir string) error {
	db, err := databaseInitialised(ctx, filepath.Join(dataDir, DatabaseName))
	if err != nil {
		return err
	}
	key, keyAt, err := masterKeyPresent(keyFile, credentialsDir)
	if err != nil {
		return err
	}
	switch {
	case db && key:
		return nil
	case !db && !key:
		return fmt.Errorf("%w (no database in %s, no master key at %s): %s", ErrNotInitialised, dataDir, keyFile, InitHint)
	case db:
		return fmt.Errorf("the database in %s is initialised, but the master key %s is missing. "+
			"Restore the key from its backup (docs/server.md, Backup); without it the stored SSH key cannot be opened. "+
			"Do not run init again: it refuses an initialised database, and a new key could not open the stored secrets", dataDir, keyFile)
	default:
		return fmt.Errorf("the master key %s exists, but there is no initialised database in %s. "+
			"Restore the data directory that belongs to this key from its backup. "+
			"Only if the key is left over from a failed init and belongs to no data, remove it yourself, then run init; "+
			"Provenum never overwrites or replaces a master key", keyAt, dataDir)
	}
}

// databaseInitialised reports whether path is a database with users. A
// missing file is not created.
func databaseInitialised(ctx context.Context, path string) (bool, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("database: %w", err)
	}
	st, err := store.OpenSQLite(ctx, path)
	if err != nil {
		return false, err
	}
	defer func() { _ = st.Close() }()
	return st.Initialised(ctx)
}

// masterKeyPresent reports whether the master key exists where the server
// looks for it (secrets.LoadMasterKey) and where it found it. It does not
// read or check the key.
func masterKeyPresent(keyFile, credentialsDir string) (bool, string, error) {
	paths := []string{keyFile}
	if credentialsDir != "" {
		paths = []string{filepath.Join(credentialsDir, secrets.CredentialName), keyFile}
	}
	for _, p := range paths {
		_, err := os.Lstat(p)
		switch {
		case err == nil:
			return true, p, nil
		case !errors.Is(err, fs.ErrNotExist):
			return false, "", fmt.Errorf("master key: %w", err)
		}
	}
	return false, "", nil
}
