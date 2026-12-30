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
	HoldRestart            = "RESTART_NOT_OBSERVED" // lifted by a new boot or by the local administrator
)

type Hold struct {
	Schema int    `json:"schema"`
	Code   string `json:"code"`
	Since  int64  `json:"since"`
	Job    string `json:"job,omitempty"`
	Detail string `json:"detail,omitempty"`
	Boot   string `json:"boot,omitempty"` // boot identity before a requested restart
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
	return ensureHold(dir, Hold{Schema: 1, Code: code, Since: now.UnixMilli(), Job: job, Detail: detail})
}

func ensureHold(dir string, h Hold) error {
	if present, _ := ReadHold(dir); present != nil {
		return nil
	}
	if len(h.Detail) > 500 {
		h.Detail = h.Detail[:500]
	}
	b, err := json.Marshal(h)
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

const (
	keepRejected      = 50
	keepRejectedBytes = 16 << 20
)

// removeFile is replaced by tests that simulate a failing removal.
var removeFile = os.Remove

// pruneArchives bounds the two local archives (results the server rejected, unreadable journals)
// by number and by total size. The server decides how many results it rejects and most of what
// each contains, so without limits a compromised server could fill the disk even of an Inventory
// only host.
//
// Evidence that a local administrator still has to decide about is never removed: an unknown
// outcome and an unreadable journal set the local hold, and are kept until that hold is released
// on the host. From then on they count like every other archived file, so that repeated local
// recoveries cannot grow the archive without limit either. Results are classified by strict JSON
// decoding of the archived journal, never by searching their text; a file that is not a valid
// archived journal is not written by this agent and is left for local review. A file that cannot
// be removed is tried again next time.
func pruneArchives(dir string, keep int, keepBytes int64) {
	for _, pattern := range archivePatterns {
		pruneArchive(dir, pattern, keep, keepBytes)
	}
}

func pruneArchive(dir, pattern string, keep int, keepBytes int64) {
	type archived struct {
		path string
		mod  time.Time
		size int64
	}
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		return
	}
	var files []archived
	for _, path := range matches {
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || !decided(dir, path) {
			continue
		}
		files = append(files, archived{path, st.ModTime(), st.Size()})
	}
	sort.Slice(files, func(i, j int) bool {
		if !files[i].mod.Equal(files[j].mod) {
			return files[i].mod.After(files[j].mod)
		}
		return files[i].path > files[j].path
	})
	var total int64
	for i, f := range files {
		if i > 0 && (i >= keep || total+f.size > keepBytes) && removeFile(f.path) == nil {
			continue
		}
		total += f.size
	}
}

var archivePatterns = []string{"rejected-*.json", "quarantine-*.json"}

// decided reports whether the archived file needs no local decision any more.
func decided(dir, path string) bool {
	hold, err := ReadHold(dir)
	if err != nil {
		return false
	}
	if strings.HasPrefix(filepath.Base(path), "quarantine-") {
		return hold == nil
	}
	b, err := readLimited(path, 4<<20)
	if err != nil {
		return false
	}
	var archived entry
	if strictDecode(b, &archived, 4<<20) != nil || !validEntry(archived) || archived.Phase != "result" {
		return false
	}
	return archived.Result.State != "unknown" || hold == nil || hold.Job != "" && hold.Job != archived.Offer.ID
}

// quarantine sets a hold and then keeps an unreadable journal unchanged under a new name.
func quarantine(path string, now time.Time) error {
	dir := filepath.Dir(path)
	target := statePath(dir, fmt.Sprintf("quarantine-%d.json", now.UnixNano()))
	if err := EnsureHold(dir, HoldJournalQuarantined, "", "The job journal was unreadable and was kept as "+filepath.Base(target), now); err != nil {
		return err
	}
	return os.Rename(path, target)
}
