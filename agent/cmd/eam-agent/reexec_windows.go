//go:build windows

package main

import "errors"

// reexec: in foreground mode on Windows the user restarts the agent; as a service the SCM does
// (the service exits with a failure code and its recovery action restarts it with the new file).
func reexec(string) error {
	return errors.New("agent updated: start it again to run the new version")
}
