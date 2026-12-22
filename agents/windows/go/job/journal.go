package job

import (
	"encoding/json"
	"errors"
	"os"
	"time"
)

// load reads the journal strictly. Missing: (nil, nil). Unreadable or invalid: errInvalidJournal.
func load(path string) (*entry, error) {
	data, err := readLimited(path, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errInvalidJournal
	}
	var current entry
	if err := strictDecode(data, &current, 1<<20); err != nil || !validEntry(current) {
		return nil, errInvalidJournal
	}
	return &current, nil
}

func validEntry(e entry) bool {
	if e.Schema != journalSchema || !idPattern.MatchString(e.Offer.ID) {
		return false
	}
	switch e.Phase {
	case "claiming", "executing", "reboot":
		return e.Result.State == ""
	case "result":
		return validState(e.Result.State) && e.Result.ID == e.Offer.ID && e.Result.Message != ""
	}
	return false
}

func validState(s string) bool {
	switch s {
	case "installed", "noop", "failed", "action", "unknown", "verified":
		return true
	}
	return false
}

func save(path string, current *entry) error {
	data, err := json.Marshal(current)
	if err != nil {
		return err
	}
	return writeAtomic(path, data)
}

func clear(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

var errInvalidJournal = errors.New("invalid Windows job journal")

// executorStartWait covers the gap between launching the PowerShell execute worker and the
// moment it holds executor.lock.
var executorStartWait = 90 * time.Second

// restartWait is the time in which a requested restart is expected to take the host down.
var restartWait = 2 * time.Minute
