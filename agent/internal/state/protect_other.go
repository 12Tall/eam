//go:build !windows

package state

// Non-Windows builds are for development/e2e tests only: plain JSON with 0600 permissions.
const stateFileName = "state.json"

func protect(plain []byte) ([]byte, error) { return plain, nil }
func unprotect(enc []byte) ([]byte, error) { return enc, nil }
