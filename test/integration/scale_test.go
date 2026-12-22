//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/ropslabs/provenum/internal/server/hostsetup"
	"github.com/ropslabs/provenum/internal/server/ingest"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/scan"
	"github.com/ropslabs/provenum/internal/server/secrets"
	"github.com/ropslabs/provenum/internal/server/store"
)

// targetImage is a Debian host prepared for SSH installed mode, built once;
// the key line comes from $KEYLINE at start.
const targetImage = `FROM debian:12
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server sudo >/dev/null \
 && useradd --create-home --shell /bin/bash provenum-collect \
 && install -d -m 700 -o provenum-collect -g provenum-collect /home/provenum-collect/.ssh \
 && printf '%s\n' 'provenum-collect ALL=(root) NOPASSWD: /usr/bin/provenum-collect ""' > /etc/sudoers.d/provenum \
 && chmod 440 /etc/sudoers.d/provenum && visudo -cf /etc/sudoers.d/provenum && mkdir -p /run/sshd
CMD printf '%s\n' "$KEYLINE" > /home/provenum-collect/.ssh/authorized_keys \
 && chown provenum-collect:provenum-collect /home/provenum-collect/.ssh/authorized_keys && chmod 600 /home/provenum-collect/.ssh/authorized_keys \
 && ssh-keygen -A && exec /usr/sbin/sshd -D -e
`

// TestSSHScale scans N sshd containers (PROVENUM_SSH_SCALE, default 6) with
// the real scan service, SSH provider and ingest, as the server does.
func TestSSHScale(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	n := 6
	if v := os.Getenv("PROVENUM_SSH_SCALE"); v != "" {
		var err error
		if n, err = strconv.Atoi(v); err != nil || n < 1 {
			t.Fatalf("PROVENUM_SSH_SCALE=%q", v)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "docker", "build", "-q", "-t", "provenum-test-sshd-target", "-")
	build.Stdin = strings.NewReader(targetImage)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("docker build: %v\n%s", err, out)
	}
	bin := buildBinary(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := gossh.NewSignerFromKey(priv)
	keyLine := secrets.ForcedCommand + " " + strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey())))

	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	type target struct {
		id, host string
		port     int
	}
	targets := make([]target, n)
	for i := range targets {
		args := []string{"run", "-d", "--rm", "-p", "127.0.0.1::22", "-e", "KEYLINE=" + keyLine,
			"-v", bin + ":/usr/bin/provenum-collect:ro", "provenum-test-sshd-target"}
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker run: %v\n%s", err, out)
		}
		id := strings.TrimSpace(string(out))
		cleanup := context.WithoutCancel(ctx)
		t.Cleanup(func() { _ = exec.CommandContext(cleanup, "docker", "stop", "-t", "1", id).Run() })
		pb, err := exec.CommandContext(ctx, "docker", "port", id, "22/tcp").Output()
		if err != nil {
			t.Fatal(err)
		}
		hp := strings.Split(strings.TrimSpace(strings.Split(string(pb), "\n")[0]), ":")
		port, _ := strconv.Atoi(hp[len(hp)-1])
		targets[i] = target{id, "127.0.0.1", port}
	}
	var wg sync.WaitGroup
	now := time.Now().UTC().Truncate(time.Second)
	for i, tg := range targets {
		wg.Go(func() {
			keys := waitForKeys(ctx, t, tg.id, hostsetup.User, tg.host, tg.port)
			h := store.Host{ID: "id-" + strconv.Itoa(i), Name: "scale-" + strconv.Itoa(i), Address: tg.host, Port: tg.port,
				User: hostsetup.User, Mode: store.ModeSSHInstalled, KeyStatus: store.KeyConfirmed, HostKey: sshprov.FormatKey(keys[0]),
				CreatedAt: now, UpdatedAt: now}
			if err := st.CreateHost(ctx, h, store.AuditEntry{Actor: "test", Action: "host.create"}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := scan.New(ctx, st, sshprov.Collector{Signer: signer}, log, scan.Options{Ingest: ingest.New(st, log, ingest.Options{})})
	lastSeen := map[string]time.Time{}
	for round := 1; round <= 2; round++ {
		if round == 2 { // receipt times have second resolution: let them differ
			time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
		}
		start := time.Now()
		job, err := svc.Start(ctx, nil, "manual")
		if err != nil {
			t.Fatal(err)
		}
		svc.Wait()
		j, _ := svc.Job(job.ID)
		changes := 0
		for _, h := range j.Hosts {
			if h.Status != scan.StatusOK {
				t.Errorf("round %d: %s %s: %s", round, h.Name, h.Status, h.Error)
			}
			changes += h.Changes
		}
		t.Logf("round %d: %d hosts scanned and ingested in %s, %d journal entries", round, n, time.Since(start).Round(time.Millisecond), changes)
		if round == 2 && changes != 0 {
			t.Errorf("an unchanged host produced %d journal entries", changes)
		}
		// Two real runs of an unchanged host are no duplicates: every run
		// counts as seen, so the host stays current.
		assets, _ := st.ListAssets(ctx)
		for id, a := range assets {
			if round == 2 && !a.LastSeen.After(lastSeen[id]) {
				t.Errorf("%s: last_seen stayed at %s after a second run", id, a.LastSeen)
			}
			lastSeen[id] = a.LastSeen
		}
	}
	assets, _ := st.ListAssets(ctx)
	if len(assets) != n {
		t.Errorf("%d assets, want %d", len(assets), n)
	}
}
