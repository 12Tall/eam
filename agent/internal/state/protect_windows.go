//go:build windows

package state

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const stateFileName = "state.bin"

const cryptprotectLocalMachine = 0x4
const cryptprotectUIForbidden = 0x1

var entropy = []byte("wdga-eam agent state v1")

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func takeBlob(b *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(b.Data)))
	out := make([]byte, b.Size)
	copy(out, unsafe.Slice(b.Data, b.Size))
	return out
}

// protect encrypts with DPAPI machine scope: only code running on this machine can decrypt,
// and the file itself is ACL'd to SYSTEM + Administrators by the installer.
func protect(plain []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptProtectData(blob(plain), nil, blob(entropy), 0, nil,
		cryptprotectLocalMachine|cryptprotectUIForbidden, &out); err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

func unprotect(enc []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blob(enc), nil, blob(entropy), 0, nil, cryptprotectUIForbidden, &out); err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}
