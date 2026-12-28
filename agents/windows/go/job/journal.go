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
		return validState(e.Result.State) && e.Result.ID == e.Offer.ID && e.Result.Message != "" && e.Result.consistent()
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

// RestartPending reports a restart that this agent directory requested and that may still happen:
// the host has not started again since. Time does not answer that question. Windows can delay a
// restart for a long time (updates, a program that does not close), so only a new boot or the local
// administrator, who releases the hold, ends it. boot "" means unknown and never counts as new.
func RestartPending(dir, boot string) (bool, string) {
	if current, err := load(statePath(dir, "pending-go.json")); err == nil && current != nil && current.Phase == "reboot" && !NewBootObserved(current.Boot, boot) {
		return true, "restart requested"
	}
	if h, err := ReadHold(dir); err == nil && h != nil && h.Code == HoldRestart && !NewBootObserved(h.Boot, boot) {
		return true, "a requested restart was not observed and may still happen; restart the host, or release the hold after checking"
	}
	return false, ""
}
