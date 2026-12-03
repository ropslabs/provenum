package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestHosts(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	audit := AuditEntry{At: t0, Actor: "test", Action: "host.create"}
	web := Host{ID: "h1", Name: "web-01", Address: "192.0.2.10", Port: 22, User: "provenum", Mode: ModeSSHInstalled,
		Labels: []string{"web", "prod"}, OfferedKeys: []string{"ssh-ed25519 AAAA"}, KeyStatus: KeyPending, CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateHost(ctx, web, audit); err != nil {
		t.Fatal(err)
	}
	dup := web
	dup.ID = "h2"
	if err := s.CreateHost(ctx, dup, audit); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate name: %v", err)
	}
	db := Host{ID: "h3", Name: "db-01", Address: "db-01.example", Port: 2222, User: "provenum", Mode: ModeSSHTemporary,
		KeyStatus: KeyPending, KeyError: "connection refused", CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateHost(ctx, db, audit); err != nil {
		t.Fatal(err)
	}

	got, err := s.HostByName(ctx, "web-01")
	if err != nil || !slices.Equal(got.Labels, web.Labels) || !slices.Equal(got.OfferedKeys, web.OfferedKeys) || got.KeyStatus != KeyPending || got.HostKey != "" {
		t.Fatalf("%+v %v", got, err)
	}
	got.HostKey, got.KeyStatus, got.OfferedKeys, got.UpdatedAt = "ssh-ed25519 AAAA", KeyConfirmed, nil, t0.Add(time.Hour)
	confirm := AuditEntry{At: t0, Actor: "test", Action: "host.key.confirm", Target: "host:web-01"}
	if err := s.UpdateHost(ctx, got, &confirm); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.HostByName(ctx, "web-01"); h.KeyStatus != KeyConfirmed || h.HostKey != "ssh-ed25519 AAAA" || len(h.OfferedKeys) != 0 || !h.UpdatedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("after update: %+v", h)
	}

	list, err := s.ListHosts(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "db-01" || list[1].Name != "web-01" || list[0].KeyError != "connection refused" {
		t.Fatalf("list: %+v %v", list, err)
	}

	if err := s.DeleteHost(ctx, "db-01", audit); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteHost(ctx, "db-01", audit); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
	if _, err := s.HostByName(ctx, "db-01"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted host found: %v", err)
	}
	if err := s.UpdateHost(ctx, Host{ID: "nope", Name: "x", Address: "x", Port: 22, User: "u", Mode: ModeSSHInstalled, KeyStatus: KeyPending}, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("update unknown: %v", err)
	}
	if a, _ := s.ListAudit(ctx, 10); len(a) != 4 {
		t.Errorf("audit entries: %d", len(a))
	}
}

// The database itself refuses a trusted state without a key, and SSH key
// states for upload hosts.
func TestHostConstraints(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	base := Host{ID: "h", Name: "h", Address: "a", Port: 22, User: "u", Mode: ModeSSHInstalled}
	for name, edit := range map[string]func(*Host){
		"confirmed without key": func(h *Host) { h.KeyStatus = KeyConfirmed },
		"mismatch without key":  func(h *Host) { h.KeyStatus = KeyMismatch },
		"pending with key":      func(h *Host) { h.KeyStatus, h.HostKey = KeyPending, "ssh-ed25519 AAAA" },
		"upload with key state": func(h *Host) { h.Mode, h.KeyStatus = ModeUpload, KeyPending },
		"ssh without key state": func(h *Host) { h.KeyStatus = KeyNone },
		"unknown mode":          func(h *Host) { h.Mode, h.KeyStatus = "telnet", KeyPending },
		"port 0":                func(h *Host) { h.Port, h.KeyStatus = 0, KeyPending },
	} {
		h := base
		edit(&h)
		if err := s.CreateHost(ctx, h, AuditEntry{Actor: "test", Action: "x"}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
