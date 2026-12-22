package main

// Local job state for Home 3.3.0 (P0-B/C: H-04, H-07, H-10, N-03, N-08).
//
// Journal phases (pending.json, schema 2):
//   claiming  – a reservation was offered; nothing has been admitted or executed yet.
//   executing – the job was claimed; mutationStarted=false until immediately before the
//               package manager (via the executor) or the restart command is started.
//   reboot    – a restart was requested; verified by a new boot ID.
//   result    – the final local result waits for server acknowledgement.
// "reserved" is the server-side offer before any journal exists; "unknown" is a result state.
//
// Additional durable files in the state directory:
//   hold.json            persistent local mutation hold; removed only by the local
//                        "--release-hold" command after process and package checks.
//   active-job.json      written with the executing journal and removed only after the result
//                        is archived. Its presence without a journal means a lost journal.
//   executor-result.json written by the executor; merged into the journal by the agent.
//   executor.lock        flock held by the executor process for its whole life.
//   rejected-*.json      results the server permanently rejected, with the reason.
//   diagnostic.json      one pending delivery diagnostic for the server (advisory).

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const journalSchema = 2

var uuidPattern = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

type hold struct {
	Schema int    `json:"schema"`
	Code   string `json:"code"`
	Since  int64  `json:"since"`
	Job    string `json:"job,omitempty"`
	Detail string `json:"detail,omitempty"`
	Boot   string `json:"boot,omitempty"` // boot ID before a requested restart
}

type activeJob struct {
	ID    string `json:"id"`
	Since int64  `json:"since"`
}

type executorResult struct {
	ID     string `json:"id"`
	Result result `json:"result"`
}

type deliveryDiagnostic struct {
	ID     string `json:"id"`
	Status int    `json:"status"`
	State  string `json:"state"`
}

// Hold codes. They are reported to the server as advisory status only.
const (
	holdJournalQuarantined = "JOURNAL_QUARANTINED"
	holdJournalMissing     = "JOURNAL_MISSING"
	holdOutcomeUnknown     = "OUTCOME_UNKNOWN"
	holdRestart            = "RESTART_NOT_OBSERVED" // lifted by a new boot or by the local administrator
	holdExecutorActive     = "EXECUTOR_ACTIVE"    // dynamic, never persisted
	holdResultUndelivered  = "RESULT_UNDELIVERED" // dynamic, never persisted
	holdUpgradeIncomplete  = "UPGRADE_INCOMPLETE"
)

func statePath(dir, name string) string { return filepath.Join(dir, name) }

// writeAtomic writes a private file durably: temp file, fsync, rename, fsync directory.
func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// readPrivate reads a small root-owned private regular file without following links.
// State files are replaced by rename. A reader that opened the earlier file just before that sees a
// file without a name (link count 0): not unsafe, only outdated. It reads the new one instead.
func readPrivate(path string, limit int64) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		b, err := readPrivateOnce(path, limit)
		if !errors.Is(err, errReplaced) || attempt == 20 {
			return b, err
		}
	}
}

var errReplaced = errors.New("local state file was replaced while it was opened")

func readPrivateOnce(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if ok && sys.Nlink == 0 {
		return nil, errReplaced
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || !ok || sys.Uid != uint32(os.Geteuid()) || sys.Nlink != 1 || st.Size() > limit {
		return nil, errors.New("unsafe or oversized local state file")
	}
	b := make([]byte, st.Size())
	if _, err := f.ReadAt(b, 0); err != nil && st.Size() > 0 {
		return nil, err
	}
	return b, nil
}

func readHold(dir string) (*hold, error) {
	b, err := readPrivate(statePath(dir, "hold.json"), 8192)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var h hold
	if err != nil || strictDecode(b, &h, 8192) != nil || h.Schema != 1 || !regexp.MustCompile(`^[A-Z_]{1,60}$`).MatchString(h.Code) {
		// An unreadable hold is still a hold: never interpret it as "no hold".
		return &hold{Schema: 1, Code: "HOLD_UNREADABLE", Since: time.Now().UnixMilli()}, nil
	}
	return &h, nil
}

// ensureHold creates a persistent hold unless one already exists (the first reason is kept).
func ensureHold(dir, code, id, detail string) error {
	return saveHold(dir, hold{Schema: 1, Code: code, Since: time.Now().UnixMilli(), Job: id, Detail: detail})
}

func saveHold(dir string, h hold) error {
	if existing, _ := readHold(dir); existing != nil {
		return nil
	}
	h.Detail = limitReportText(h.Detail, 500)
	b, err := jsonMarshal(h)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "PPH_LOCAL_HOLD:", h.Code, h.Job)
	return writeAtomic(statePath(dir, "hold.json"), b)
}

// saveResult ends a job in the journal. An unknown outcome closes the host first: a stop between the
// two writes leaves the earlier phase with the hold, and the next cycle decides again. The other
// order left a finished job on an open host. Delivery never sets a hold, so one that a local
// administrator released does not come back while the result still waits for the server.
func saveResult(path string, entry *journal) error {
	if entry.Result.State == "unknown" {
		h := hold{Schema: 1, Code: holdOutcomeUnknown, Since: time.Now().UnixMilli(), Job: entry.ID, Detail: entry.Result.Message}
		if entry.Result.Code == holdRestart {
			h.Code, h.Boot = holdRestart, entry.Boot
		}
		if err := saveHold(filepath.Dir(path), h); err != nil {
			return err
		}
	}
	entry.Phase = "result"
	return saveJournal(path, *entry)
}

// loadJournal reads pending.json strictly. Missing → (nil,nil). Invalid → error.
func loadJournal(path string) (*journal, error) {
	b, err := readPrivate(path, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j journal
	if err := strictDecode(b, &j, 1<<20); err != nil || !validJournal(j) {
		return nil, errors.New("invalid job journal")
	}
	return &j, nil
}

func validJournal(entry journal) bool {
	if !uuidPattern.MatchString(entry.ID) || entry.Job == nil || entry.Job.ID != entry.ID ||
		entry.Schema != journalSchema {
		return false
	}
	if entry.Job.Action != "linux" && entry.Job.Action != "reboot" {
		return false
	}
	switch entry.Phase {
	case "claiming", "executing", "reboot":
		return entry.Result.State == ""
	case "result":
		switch entry.Result.State {
		case "installed", "noop", "failed", "action", "unknown", "verified":
			return true
		}
	}
	return false
}

// mutationPossible is true when the package manager or restart may have started.
func (e journal) mutationPossible() bool { return e.MutationStarted }

func writeActive(dir, id string) error {
	b, err := jsonMarshal(activeJob{ID: id, Since: time.Now().UnixMilli()})
	if err != nil {
		return err
	}
	return writeAtomic(statePath(dir, "active-job.json"), b)
}

func readActive(dir string) (*activeJob, bool) {
	b, err := readPrivate(statePath(dir, "active-job.json"), 4096)
	if errors.Is(err, os.ErrNotExist) {
		return nil, true
	}
	var a activeJob
	if err != nil || strictDecode(b, &a, 4096) != nil || !uuidPattern.MatchString(a.ID) {
		return nil, false
	}
	return &a, true
}

func readExecutorResult(dir, id string) (*result, bool) {
	b, err := readPrivate(statePath(dir, "executor-result.json"), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, true
	}
	var r executorResult
	if err != nil || strictDecode(b, &r, 1<<20) != nil || r.ID != id {
		return nil, false
	}
	switch r.Result.State {
	case "installed", "noop", "failed", "action", "unknown":
		return &r.Result, true
	}
	return nil, false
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

var archivePatterns = []string{"rejected-*.json", "pending.json.invalid-*"}

// decided reports whether the archived file needs no local decision any more.
func decided(dir, path string) bool {
	hold, err := readHold(dir)
	if err != nil {
		return false
	}
	if strings.HasPrefix(filepath.Base(path), "pending.json.invalid-") {
		return hold == nil
	}
	b, err := readPrivate(path, 4<<20)
	if err != nil {
		return false
	}
	var archived struct {
		Journal    journal `json:"journal"`
		Status     int     `json:"status"`
		RejectedAt int64   `json:"rejectedAt"`
		Reason     string  `json:"reason"`
	}
	if strictDecode(b, &archived, 4<<20) != nil || archived.Journal.Phase != "result" || archived.Status < 400 || archived.Status > 499 {
		return false
	}
	switch archived.Journal.Result.State {
	case "installed", "noop", "failed", "action", "verified":
		return true
	case "unknown":
		return hold == nil || hold.Job != "" && hold.Job != archived.Journal.ID
	}
	return false
}

func clearCompleted(dir string) {
	for _, name := range []string{"active-job.json", "executor-result.json"} {
		_ = os.Remove(statePath(dir, name))
	}
	_ = syncDir(dir)
}

// --- process and package-manager activity ------------------------------------------------

// lockedPaths reports which of the given files currently carry any lock (flock, POSIX or OFD)
// according to /proc/locks. Nothing is acquired, so a probe can never disturb a package manager.
func lockedPaths(paths []string) (map[string]bool, error) {
	type key struct {
		major, minor uint64
		ino          uint64
	}
	want := map[key]string{}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		sys := st.Sys().(*syscall.Stat_t)
		dev := uint64(sys.Dev)
		major := ((dev >> 8) & 0xfff) | ((dev >> 32) &^ 0xfff)
		minor := (dev & 0xff) | ((dev >> 12) &^ 0xff)
		want[key{major, minor, sys.Ino}] = p
	}
	out := map[string]bool{}
	if len(want) == 0 {
		return out, nil
	}
	f, err := os.Open("/proc/locks")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		// "1: POSIX ADVISORY WRITE 123 08:01:1234 0 EOF"; blocked waiters start with "->".
		for i, field := range fields {
			parts := strings.Split(field, ":")
			if i < 4 || len(parts) != 3 {
				continue
			}
			maj, e1 := strconv.ParseUint(parts[0], 16, 64)
			min, e2 := strconv.ParseUint(parts[1], 16, 64)
			ino, e3 := strconv.ParseUint(parts[2], 10, 64)
			if e1 == nil && e2 == nil && e3 == nil {
				if p, ok := want[key{maj, min, ino}]; ok {
					out[p] = true
				}
			}
			break
		}
	}
	return out, s.Err()
}

var packageLockFiles = []string{
	"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock",
	"/var/lib/rpm/.rpm.lock", "/usr/lib/sysimage/rpm/.rpm.lock", "/lib/apk/db/lock",
}

// Process names (as in /proc/<pid>/comm, truncated to 15 bytes) of package-manager frontends.
// packagekitd is excluded: it idles permanently on desktops; its transactions take the locks above.
var packageProcessNames = map[string]bool{"apt": true, "apt-get": true, "aptitude": true, "dpkg": true,
	"unattended-upgr": true, "dnf": true, "dnf5": true, "yum": true, "microdnf": true, "rpm": true,
	"zypper": true, "apk": true}

var procRoot = "/proc"

// packageManagerBusy reports whether any package-manager lock is held or a frontend runs.
// It is conservative: an administrator's interactive apt also counts as busy.
func packageManagerBusy() (bool, string) {
	locked, err := lockedPaths(packageLockFiles)
	if err != nil {
		return true, "lock table unreadable"
	}
	for p := range locked {
		return true, "lock held: " + p
	}
	if b, err := os.ReadFile("/run/zypp.pid"); err == nil {
		if pid := strings.TrimSpace(string(b)); regexp.MustCompile(`^[0-9]{1,10}$`).MatchString(pid) {
			if _, err := os.Stat(filepath.Join(procRoot, pid)); err == nil {
				return true, "zypp lock owner running"
			}
		}
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return true, "process table unreadable"
	}
	self := strconv.Itoa(os.Getpid())
	for _, e := range entries {
		if !e.IsDir() || e.Name() == self || strings.Trim(e.Name(), "0123456789") != "" {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "comm"))
		if err == nil && packageProcessNames[strings.TrimSpace(string(comm))] {
			return true, "package manager process running: " + strings.TrimSpace(string(comm))
		}
	}
	return false, ""
}

// Indirection for tests.
var (
	executorLockHeld = func(dir string) bool {
		locked, err := lockedPaths([]string{statePath(dir, "executor.lock")})
		return err != nil || locked[statePath(dir, "executor.lock")]
	}
	unitActive        = systemdUnitActive
	pmBusy            = packageManagerBusy
	executorStartWait = 90 * time.Second
)

// executorActive reports whether the job may still be running. Any doubt counts as active.
func executorActive(dir string, e journal) (bool, string) {
	if executorLockHeld(dir) {
		return true, "executor running"
	}
	if e.Executor != "" && unitActive(e.Executor) {
		return true, "executor unit active"
	}
	if busy, why := pmBusy(); busy {
		return true, why
	}
	if e.ExecutorLaunched > 0 && time.Since(time.UnixMilli(e.ExecutorLaunched)) < executorStartWait {
		return true, "executor starting"
	}
	return false, ""
}
