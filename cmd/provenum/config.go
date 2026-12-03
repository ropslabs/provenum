package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/ropslabs/provenum/internal/server/config"
)

// loadConfig reads the server configuration. The default path may be
// missing (defaults and PROVENUM_* apply); a path given with --config must
// exist.
func loadConfig(cmd *cobra.Command, path string) (config.Config, error) {
	c, err := config.Load(path, cmd.Flags().Changed("config"), os.Getenv)
	if err != nil {
		return config.Config{}, fmt.Errorf("configuration: %w", err)
	}
	return c, nil
}

func newLogger(w io.Writer, c config.Log) (*slog.Logger, error) {
	level, err := c.SlogLevel()
	if err != nil {
		return nil, err
	}
	o := &slog.HandlerOptions{Level: level}
	if c.Format == "json" {
		return slog.New(slog.NewJSONHandler(w, o)), nil
	}
	return slog.New(slog.NewTextHandler(w, o)), nil
}
