// Package state persists the agent's identity and protocol counters.
// On Windows the file is DPAPI-protected (machine scope) and ACL'd to SYSTEM/Administrators.
package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"wdga-eam/agent/internal/protocol"
)

const maxDone = 1000

type State struct {
	SignSeed     []byte `json:"sign_seed"`
	BoxPriv      []byte `json:"box_priv"`
	DeviceID     string `json:"device_id"`
	EnrollStatus string `json:"enroll_status"` // "", pending, approved, rejected

	OutSeq      uint64 `json:"out_seq"`
	InSeq       uint64 `json:"in_seq"`
	ClockOffset int64  `json:"clock_offset"` // server_time - local_time, seconds

	LastServerContact int64 `json:"last_server_contact"` // unix (server-corrected)
	OfflineAccumS     int64 `json:"offline_accum_s"`     // powered-on seconds since last contact

	EscrowAcked   []string           `json:"escrow_acked"`   // protector ids the server confirmed
	EscrowCurrent []string           `json:"escrow_current"` // recovery protector ids present at last check
	EscrowPending bool               `json:"escrow_pending"`
	DoneCommands  []string           `json:"done_commands"`
	Results       map[string][]byte  `json:"results"` // command_id -> marshalled CmdResult (bounded)
	Policy        protocol.Policy    `json:"policy"`
	Endpoint      *protocol.Endpoint `json:"endpoint,omitempty"`
	Lock          LockState          `json:"lock"`
	// Wiped is set before a crypto-erase: from then on recovery passwords are never escrowed again.
	Wiped  bool         `json:"wiped,omitempty"`
	Update *UpdateState `json:"update,omitempty"`
	// UninstallHash verifies the per-device uninstall code (from the server, kept across policies).
	UninstallHash  string  `json:"uninstall_hash,omitempty"`
	UninstallFails []int64 `json:"uninstall_fails,omitempty"` // unix times of wrong codes (rate limit)
	// Server keys learned from a signed server.rotate message; they replace the ones in the config.
	ServerGen     int    `json:"server_gen,omitempty"`
	ServerSignPub string `json:"server_sign_pub,omitempty"`
	ServerBoxPub  string `json:"server_box_pub,omitempty"`
}

// UpdateState is an agent self-update waiting to be confirmed by the new version.
type UpdateState struct {
	From string `json:"from"`
	To   string `json:"to"`
	At   int64  `json:"at"`
	Old  string `json:"old"` // previous executable, kept until the new version has talked to the server
}

// LockState remembers what lock.os / lock.recovery changed so unlock can undo exactly that.
// It is written *before* each change, so a crash mid-lock still unlocks correctly.
type LockState struct {
	OSLocked         bool     `json:"os_locked"`
	DisabledSIDs     []string `json:"disabled_sids"`
	NoticeSaved      bool     `json:"notice_saved"`
	PrevCaption      string   `json:"prev_caption"`
	PrevText         string   `json:"prev_text"`
	RecoveryLocked   bool     `json:"recovery_locked"`
	RecoveryMount    string   `json:"recovery_mount"`
	LockedAt         int64    `json:"locked_at"`
	OfflineWarned    bool     `json:"offline_warned"`
	OfflineLockFired bool     `json:"offline_lock_fired"`
	OfflineReported  bool     `json:"offline_reported"`
}

// Store guards State and writes it atomically.
type Store struct {
	mu   sync.Mutex
	path string
	s    State
}

func Open(dataDir string) (*Store, error) {
	st := &Store{path: filepath.Join(dataDir, stateFileName)}
	raw, err := os.ReadFile(st.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		st.s.Policy = protocol.DefaultPolicy()
		return st, nil
	case err != nil:
		return nil, err
	}
	plain, err := unprotect(raw)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(plain, &st.s); err != nil {
		return nil, err
	}
	if st.s.Policy.HeartbeatS == 0 {
		st.s.Policy = protocol.DefaultPolicy()
	}
	return st, nil
}

// Update runs fn under the lock and persists the result.
func (st *Store) Update(fn func(s *State)) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	fn(&st.s)
	return st.saveLocked()
}

// View runs fn under the lock without saving.
func (st *Store) View(fn func(s *State)) {
	st.mu.Lock()
	defer st.mu.Unlock()
	fn(&st.s)
}

func (st *Store) saveLocked() error {
	raw, err := json.Marshal(&st.s)
	if err != nil {
		return err
	}
	enc, err := protect(raw)
	if err != nil {
		return err
	}
	tmp := st.path + ".tmp"
	if err := os.WriteFile(tmp, enc, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, st.path)
}

// MarkDone records a finished command id and its result.
func (s *State) MarkDone(id string, result []byte) {
	if !slices.Contains(s.DoneCommands, id) {
		s.DoneCommands = append(s.DoneCommands, id)
	}
	if len(s.DoneCommands) > maxDone {
		s.DoneCommands = s.DoneCommands[len(s.DoneCommands)-maxDone:]
	}
	if s.Results == nil {
		s.Results = map[string][]byte{}
	}
	s.Results[id] = result
	if len(s.Results) > 100 { // keep only results of the most recent commands
		keep := map[string]bool{}
		for _, d := range s.DoneCommands[max(0, len(s.DoneCommands)-100):] {
			keep[d] = true
		}
		for k := range s.Results {
			if !keep[k] {
				delete(s.Results, k)
			}
		}
	}
}

func (s *State) IsDone(id string) bool { return slices.Contains(s.DoneCommands, id) }
