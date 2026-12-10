package store

import (
	"errors"
	"testing"
	"time"
)

func TestSessions(t *testing.T) {
	s, _ := openTest(t)
	ctx := t.Context()
	if err := s.Bootstrap(ctx, bootstrap()); err != nil {
		t.Fatal(err)
	}
	old := Session{ID: "s-old", SecretHash: []byte("old"), UserID: "u1", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	if err := s.CreateSession(ctx, old); err != nil {
		t.Fatal(err)
	}
	got, err := s.SessionByHash(ctx, []byte("old"))
	if err != nil || got.ID != "s-old" || got.UserID != "u1" || !got.ExpiresAt.Equal(old.ExpiresAt) {
		t.Fatalf("read %+v %v", got, err)
	}
	if err := s.CreateSession(ctx, Session{ID: "s-old", SecretHash: []byte("other"), UserID: "u1", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}); err == nil {
		t.Error("a session ID twice was accepted")
	}
	if err := s.CreateSession(ctx, Session{ID: "s-x", SecretHash: []byte("x"), UserID: "nobody", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}); err == nil {
		t.Error("a session of an unknown user was accepted")
	}

	// A login after the first expired deletes it.
	later := t0.Add(2 * time.Hour)
	if err := s.CreateSession(ctx, Session{ID: "s-new", SecretHash: []byte("new"), UserID: "u1", CreatedAt: later, ExpiresAt: later.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByHash(ctx, []byte("old")); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired session kept: %v", err)
	}

	if err := s.DeleteSession(ctx, "s-new"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByHash(ctx, []byte("new")); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted session found: %v", err)
	}
	if err := s.DeleteSession(ctx, "s-new"); err != nil {
		t.Errorf("deleting twice: %v", err)
	}
}
