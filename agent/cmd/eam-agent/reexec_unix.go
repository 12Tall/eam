//go:build !windows

package main

import (
	"os"
	"syscall"
)

// reexec replaces the process with the (updated) executable, keeping arguments and environment.
func reexec(exe string) error {
	return syscall.Exec(exe, os.Args, os.Environ())
}
