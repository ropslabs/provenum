package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// writeTimeout cuts off a response that is not written in time; requests
// are answered before it (overload.go).
const writeTimeout = 60 * time.Second

// ServeOptions configure the listener.
type ServeOptions struct {
	Listener        net.Listener // already bound
	TLSCert, TLSKey string       // both empty: plain HTTP
	ShutdownTimeout time.Duration
}

// Serve runs h until ctx is cancelled, then shuts down gracefully: it stops
// accepting connections and waits up to ShutdownTimeout for running requests.
func Serve(ctx context.Context, log *slog.Logger, h http.Handler, o ServeOptions) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}
	errc := make(chan error, 1)
	go func() {
		var err error
		if o.TLSCert != "" {
			err = srv.ServeTLS(o.Listener, o.TLSCert, o.TLSKey)
		} else {
			err = srv.Serve(o.Listener)
		}
		errc <- err
	}()
	select {
	case err := <-errc:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}
	log.Info("shutting down", "timeout", o.ShutdownTimeout)
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), o.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}
