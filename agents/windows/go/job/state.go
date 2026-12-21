package job

// Local state next to the Windows job journal (the agent directory, SYSTEM and
// Administrators only), with the same meaning as on Linux (3.3.0):
//
//   pending-go.json        job journal, schema 2
//   hold.json              persistent local mutation hold; lifted only by a local administrator
//   diagnostic.json        one advisory delivery diagnostic for the server
//   rejected-<id>-<n>.json result that the server rejected permanently, kept as evidence
//   quarantine-<n>.json    unreadable journal, kept unchanged as evidence
//   last-result-go.json    last acknowledged result
//   executor.lock          held exclusively by the PowerShell execute worker while it runs

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const journalSchema = 2

// Hold codes, identical to the Linux agent.
const (
	HoldJournalQuarantined = "JOURNAL_QUARANTINED"
	HoldOutcomeUnknown     = "OUTCOME_UNKNOWN"
	HoldUnreadable         = "HOLD_UNREADABLE"
)

type Hold struct {
	Schema int    `json:"schema"`
	Code   string `json:"code"`
	Since  int64  `json:"since"`
	Job    string `json:"job,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type Diagnostic struct {
	ID     string `json:"id"`
	Status int    `json:"status"`
	State  string `json:"state"`
}

func statePath(dir, name string) string { return filepath.Join(dir, name) }

// writeAtomic writes to a temporary file, flushes it and replaces the target.
func writeAtomic(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".patchplan-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return replace(file.Name(), path)
}

func readLimited(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("unexpected local state file: " + filepath.Base(path))
	}
	return os.ReadFile(path)
}

// ReadHold returns the persistent hold. An unreadable hold file counts as a hold.
func ReadHold(dir string) (*Hold, error) {
	b, err := readLimited(statePath(dir, "hold.json"), 8192)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var h Hold
	if err != nil || strictDecode(b, &h, 8192) != nil || h.Code == "" {
		return &Hold{Schema: 1, Code: HoldUnreadable, Detail: "hold.json is unreadable; local review required"}, errors.New("unreadable hold")
	}
	return &h, nil
}

// EnsureHold creates the hold unless one already exists; an existing hold is never replaced.
func EnsureHold(dir, code, job, detail string, now time.Time) error {
	if h, _ := ReadHold(dir); h != nil {
		return nil
	}
	if len(detail) > 500 {
		detail = detail[:500]
	}
	b, err := json.Marshal(Hold{Schema: 1, Code: code, Since: now.UnixMilli(), Job: job, Detail: detail})
	if err != nil {
		return err
	}
	return writeAtomic(statePath(dir, "hold.json"), b)
}

func writeDiagnostic(dir string, d Diagnostic) {
	if b, err := json.Marshal(d); err == nil {
		_ = writeAtomic(statePath(dir, "diagnostic.json"), b)
	}
}

// ReadDiagnostic returns the pending delivery diagnostic, if any.
func ReadDiagnostic(dir string) *Diagnostic {
	b, err := readLimited(statePath(dir, "diagnostic.json"), 4096)
	if err != nil {
		return nil
	}
	var d Diagnostic
	if strictDecode(b, &d, 4096) != nil || !idPattern.MatchString(d.ID) {
		return nil
	}
	return &d
}

const keepRejected = 50

// pruneRejected bounds the archive of rejected results, as on Linux: the server controls how many
// there are and most of their contents. Unknown outcomes are kept; their hold stops new claims.
func pruneRejected(dir string, keep int) {
	type archived struct {
		path string
		mod  time.Time
	}
	matches, err := filepath.Glob(filepath.Join(dir, "rejected-*.json"))
	if err != nil || len(matches) <= keep {
		return
	}
	var files []archived
	for _, path := range matches {
		b, err := readLimited(path, 4<<20)
		if err != nil || strings.Contains(string(b), `"state":"unknown"`) {
			continue
		}
		if st, err := os.Lstat(path); err == nil {
			files = append(files, archived{path, st.ModTime()})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	for i := keep; i < len(files); i++ {
		_ = os.Remove(files[i].path)
	}
}

// quarantine keeps an unreadable journal unchanged under a new name and sets a hold.
func quarantine(path string, now time.Time) error {
	dir := filepath.Dir(path)
	target := statePath(dir, fmt.Sprintf("quarantine-%d.json", now.UnixNano()))
	if err := os.Rename(path, target); err != nil {
		return err
	}
	return EnsureHold(dir, HoldJournalQuarantined, "", "The job journal was unreadable and was kept as "+filepath.Base(target), now)
}
