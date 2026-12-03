//go:build !linux

package main

import "github.com/ropslabs/provenum/internal/model"

// processRuntime is only implemented on Linux, the only supported target.
func processRuntime() *model.Runtime { return nil }
