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
	holdExecutorActive     = "EXECUTOR_ACTIVE"      // dynamic, never persisted
	holdResultUndelivered  = "RESULT_UNDELIVERED"   // dynamic, never persisted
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
// State files are replaced by rename. A reader that opened the file just before that holds a complete
// earlier version without a name (link count 0). That is safe to use, as if it had been read a moment
// earlier; a second name (link count above 1) is not.
func readPrivate(path string, limit int64) ([]byte, error) {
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
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || !ok || sys.Uid != uint32(os.Geteuid()) || sys.Nlink > 1 || st.Size() > limit {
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
		entry.Schema != journalSchema || !entry.Result.consistent() {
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
	if err != nil || strictDecode(b, &r, 1<<20) != nil || r.ID != id || !r.Result.consistent() {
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
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err // it may exist and be locked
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
	f, err := os.Open(lockTable)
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
	"unattended-upgr": true, "dnf": true, "dnf5": true, "dnf-automatic": true, "yum": true, "microdnf": true, "rpm": true,
	"zypper": true, "apk": true}

var procRoot = "/proc"
var lockTable = "/proc/locks"
var zyppPid = "/run/zypp.pid"

// What can be said about other package operations. Only a confirmed one is a reason to wait and to
// try again; a host that cannot be read starts nothing, and nobody is told that it is merely busy.
type activity int

const (
	pmIdle activity = iota
	pmConfirmed
	pmUnreadable
)

// packageManagerState looks for a held package-manager lock and for a running frontend. A lock file
// without a lock and a process that has ended (a zombie) are no activity. It is conservative: an
// administrator's interactive apt also counts, and so does one in a container of this host.
func packageManagerState() (activity, string) {
	locked, err := lockedPaths(packageLockFiles)
	if err != nil {
		return pmUnreadable, "lock table unreadable"
	}
	for p := range locked {
		return pmConfirmed, "lock held: " + p
	}
	state, why := pmIdle, ""
	unreadable := func(what string) {
		if state == pmIdle {
			state, why = pmUnreadable, what
		}
	}
	if b, err := os.ReadFile(zyppPid); err == nil {
		if pid := strings.TrimSpace(string(b)); regexp.MustCompile(`^[0-9]{1,10}$`).MatchString(pid) {
			if _, err := os.Stat(filepath.Join(procRoot, pid)); err == nil {
				return pmConfirmed, "zypp lock owner running"
			} else if !errors.Is(err, os.ErrNotExist) {
				unreadable("zypp lock owner unreadable")
			}
		} else if pid != "" {
			unreadable("zypp lock file invalid")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		unreadable("zypp lock file unreadable")
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return pmUnreadable, "process table unreadable"
	}
	self := strconv.Itoa(os.Getpid())
	for _, e := range entries {
		if !e.IsDir() || e.Name() == self || strings.Trim(e.Name(), "0123456789") != "" {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "comm"))
		if err != nil {
			if !gone(err) {
				unreadable("process " + e.Name() + " unreadable")
			}
			continue
		}
		if name := strings.TrimSpace(string(comm)); packageProcessNames[name] && !ended(e.Name()) && !waitsForShutdown(e.Name(), name) {
			return pmConfirmed, "package manager process running: " + name
		}
	}
	return state, why
}

// gone: the process ended while the table was read.
func gone(err error) bool { return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) }

// waitsForShutdown reports the service of the package unattended-upgrades. It runs all the time on a host with
// that package, has the same short name as a running update, and only waits for the computer to shut down. What
// it starts then has a command line of its own. Only the exact command line of the service counts, which is the
// same in Debian 12 and 13 and in Ubuntu 20.04 to 26.04; anything else with that name is an update. The locks of
// the package manager are asked first and count for every process. Until 3.4.0 the service made such a host busy
// forever.
func waitsForShutdown(pid, name string) bool {
	if name != "unattended-upgr" {
		return false
	}
	b, err := os.ReadFile(filepath.Join(procRoot, pid, "cmdline"))
	if err != nil {
		return false
	}
	args := strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
	return len(args) == 3 && pythonPath.MatchString(args[0]) &&
		args[1] == "/usr/share/unattended-upgrades/unattended-upgrade-shutdown" && args[2] == "--wait-for-signal"
}

var pythonPath = regexp.MustCompile(`^/usr/bin/python3(\.[0-9]{1,3})?$`)

// ended reports a process that has exited and only waits for its parent. Any doubt means that it runs.
func ended(pid string) bool {
	b, err := os.ReadFile(filepath.Join(procRoot, pid, "stat"))
	if err != nil {
		return false
	}
	// "123 (name) Z 1 ...": the name can contain anything, so the state follows the last bracket.
	i := strings.LastIndexByte(string(b), ')')
	fields := strings.Fields(string(b)[i+1:])
	return i > 0 && len(fields) > 0 && (fields[0] == "Z" || fields[0] == "X")
}

// safeBusy says that another package operation is confirmed and that this attempt has started nothing that
// changes a package. Only the code that has not yet reached the package manager may say it, never a
// conclusion from an exit code or a text. The server then offers a new attempt with a new ID.
const safeBusy = "SAFE_PRE_MUTATION_BUSY"

// refusal is nil when a package operation may start now.
func refusal() *result {
	switch state, why := pmProbe(); state {
	case pmConfirmed:
		return &result{State: "action", Code: "PACKAGE_MANAGER_BUSY", RetryDisposition: safeBusy, Message: "Another package operation is active: " + why}
	case pmUnreadable:
		return &result{State: "action", Code: "PACKAGE_STATE_UNREADABLE", Message: "Could not determine whether another package operation is active: " + why}
	}
	return nil
}

// refusalFor is the refusal of one job. Named packages are tried again only where the exact version is given to the
// package manager. APK cannot take one. DNF can since 3.4.1, but retries stay off for it: they are a decision of
// their own, after a test on Fedora and RHEL.
func refusalFor(j job) *result {
	r := refusal()
	if m := managerName(); r != nil && r.RetryDisposition != "" && len(j.Packages) > 0 && (m == "dnf" || m == "dnf5" || m == "apk") {
		r.RetryDisposition = ""
	}
	return r
}

var managerName = detectManager

// busyOr is for a preparation that failed before the package manager was started: when another operation is
// confirmed that is the reason, otherwise the failure stands.
func busyOr(j job, failed *result) *result {
	if r := refusalFor(j); r != nil && r.Code == "PACKAGE_MANAGER_BUSY" {
		return r
	}
	return failed
}

// consistent: a result that claims that nothing was started contains nothing that was.
func (r result) consistent() bool {
	return r.RetryDisposition == "" || r.RetryDisposition == safeBusy && r.State == "action" && r.Code == "PACKAGE_MANAGER_BUSY" &&
		r.Installed == "" && r.PackageOutput == "" && !r.Reboot && r.Changes == nil && r.Outcomes == nil
}

// pmBusy: any doubt counts as active. For observing a job, never for a retry.
func pmBusy() (bool, string) {
	state, why := pmProbe()
	return state != pmIdle, why
}

// Indirection for tests.
var (
	executorLockHeld = func(dir string) bool {
		locked, err := lockedPaths([]string{statePath(dir, "executor.lock")})
		return err != nil || locked[statePath(dir, "executor.lock")]
	}
	unitActive        = systemdUnitActive
	pmProbe           = packageManagerState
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
