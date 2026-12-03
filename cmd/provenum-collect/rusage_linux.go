package main

import (
	"syscall"

	"github.com/ropslabs/provenum/internal/model"
)

// processRuntime reports the peak RSS of this process. On Linux ru_maxrss is
// in KiB (getrusage(2)).
func processRuntime() *model.Runtime {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return nil
	}
	return &model.Runtime{MaxRSSKB: ru.Maxrss}
}
