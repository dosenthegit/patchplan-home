package main

// Home 3.3.0 regression tests for local job integrity (H-04, H-07, H-10, N-03, N-08, N-06).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const testID = "12345678-1234-1234-1234-123456789012"

// fakeServer records requests and answers report calls with the given statuses in order.
type fakeServer struct {
	mu       sync.Mutex
	reports  []map[string]any
	polls    []map[string]any
	statuses []int
	job      map[string]any
}

func (f *fakeServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/api/runner/report":
			f.reports = append(f.reports, p)
			status := 200
			if len(f.statuses) > 0 {
				status, f.statuses = f.statuses[0], f.statuses[1:]
			}
			if status != 200 {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"x"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/runner/poll":
			f.polls = append(f.polls, p)
			if _, claim := p["claim"]; claim {
				_, _ = w.Write([]byte(`{"accepted":true}`))
				return
			}
			reply := map[string]any{"job": f.job}
			b, _ := json.Marshal(reply)
			_, _ = w.Write(b)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}
}

func testAgent(t *testing.T, f *fakeServer) *agent {
	srv := httptest.NewTLSServer(f.handler(t))
	t.Cleanup(srv.Close)
	return &agent{cfg: config{URL: srv.URL}, client: srv.Client()}
}

// quiet stubs: no executor, no package manager activity, fast backoff.
func stubActivity(t *testing.T, lockHeld, unit, busy bool) {
	oldLock, oldUnit, oldBusy, oldBackoff, oldWait := executorLockHeld, unitActive, pmProbe, deliveryBackoff, executorStartWait
	executorLockHeld = func(string) bool { return lockHeld }
	unitActive = func(string) bool { return unit }
	pmProbe = func() (activity, string) {
		if busy {
			return pmConfirmed, "stub"
		}
		return pmIdle, ""
	}
	deliveryBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	executorStartWait = 0
	t.Cleanup(func() {
		executorLockHeld, unitActive, pmProbe, deliveryBackoff, executorStartWait = oldLock, oldUnit, oldBusy, oldBackoff, oldWait
	})
}

func journalAt(t *testing.T, dir string, e journal) string {
	path := filepath.Join(dir, "pending.json")
	if err := saveJournal(path, e); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestClaimingIsAbandonedLocallyWithoutClaimingAgain(t *testing.T) {
	stubActivity(t, false, false, false)
	dir := t.TempDir()
	path := journalAt(t, dir, journal{Schema: journalSchema, ID: testID, Phase: "claiming", Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}, Reservation: strings.Repeat("a", 32)}})
	f := &fakeServer{}
	a := testAgent(t, f)
	if err := a.resume(path, journal{}); err == nil {
		t.Log("resume of empty journal returned nil")
	}
	e, _ := loadJournal(path)
	if err := a.resume(path, *e); err != nil {
		t.Fatal(err)
	}
	if len(f.polls) != 0 {
		t.Fatal("claiming recovery must not claim again")
	}
	if len(f.reports) != 1 || f.reports[0]["state"] != "action" || f.reports[0]["code"] != "CLAIM_ABANDONED" {
		t.Fatalf("reports %v", f.reports)
	}
	if h, _ := readHold(dir); h != nil {
		t.Fatal("abandoned claim must not hold")
	}
}

func TestClaimingOfflineStaysJournaledAsResult(t *testing.T) {
	stubActivity(t, false, false, false)
	dir := t.TempDir()
	path := journalAt(t, dir, journal{Schema: journalSchema, ID: testID, Phase: "claiming", Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}}})
	a := &agent{cfg: config{URL: "https://127.0.0.1:1"}, client: &http.Client{Timeout: 200 * time.Millisecond}}
	e, _ := loadJournal(path)
	if err := a.resume(path, *e); !errors.Is(err, errUndelivered) {
		t.Fatalf("offline: %v", err)
	}
	e, _ = loadJournal(path)
	if e == nil || e.Phase != "result" || e.Result.Code != "CLAIM_ABANDONED" {
		t.Fatalf("journal %+v", e)
	}
}

func TestExecutingBeforeMutationIsActionWithoutHold(t *testing.T) {
	stubActivity(t, false, false, false)
	dir := t.TempDir()
	path := journalAt(t, dir, journal{Schema: journalSchema, ID: testID, Phase: "executing", Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}}})
	f := &fakeServer{}
	e, _ := loadJournal(path)
	if err := testAgent(t, f).resume(path, *e); err != nil {
		t.Fatal(err)
	}
	if f.reports[0]["code"] != "INTERRUPTED_BEFORE_MUTATION" || f.reports[0]["state"] != "action" {
		t.Fatalf("%v", f.reports)
	}
	if h, _ := readHold(dir); h != nil {
		t.Fatal("no mutation happened; no hold expected")
	}
}

func TestActiveExecutorIsObservedNotReplaced(t *testing.T) {
	for _, c := range []struct{ lock, unit, busy bool }{{true, false, false}, {false, true, false}, {false, false, true}} {
		stubActivity(t, c.lock, c.unit, c.busy)
		dir := t.TempDir()
		e := journal{Schema: journalSchema, ID: testID, Phase: "executing", MutationStarted: true, Executor: executorUnit(testID), Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}}}
		path := journalAt(t, dir, e)
		before, _ := os.ReadFile(path)
		f := &fakeServer{}
		if err := testAgent(t, f).resume(path, e); !errors.Is(err, errStillActive) {
			t.Fatalf("%+v: %v", c, err)
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) || len(f.reports) != 0 {
			t.Fatalf("%+v: journal changed or result reported while active", c)
		}
	}
}

func TestExecutorResultIsMergedAndDelivered(t *testing.T) {
	stubActivity(t, false, false, false)
	dir := t.TempDir()
	e := journal{Schema: journalSchema, ID: testID, Phase: "executing", MutationStarted: true, Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}}}
	path := journalAt(t, dir, e)
	_ = writeActive(dir, testID)
	b, _ := json.Marshal(executorResult{ID: testID, Result: result{State: "installed", Installed: "curl 1 → 2"}})
	_ = writeAtomic(filepath.Join(dir, "executor-result.json"), b)
	f := &fakeServer{}
	if err := testAgent(t, f).resume(path, e); err != nil {
		t.Fatal(err)
	}
	if f.reports[0]["state"] != "installed" {
		t.Fatalf("%v", f.reports)
	}
	for _, name := range []string{"pending.json", "active-job.json", "executor-result.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s not cleaned up", name)
		}
	}
}

func TestVanishedExecutorWithoutResultIsUnknownAndHolds(t *testing.T) {
	stubActivity(t, false, false, false)
	dir := t.TempDir()
	e := journal{Schema: journalSchema, ID: testID, Phase: "executing", MutationStarted: true, Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}}}
	path := journalAt(t, dir, e)
	f := &fakeServer{}
	if err := testAgent(t, f).resume(path, e); err != nil {
		t.Fatal(err)
	}
	if f.reports[0]["state"] != "unknown" || f.reports[0]["code"] != "OUTCOME_UNKNOWN" {
		t.Fatalf("%v", f.reports)
	}
	h, _ := readHold(dir)
	if h == nil || h.Code != holdOutcomeUnknown || h.Job != testID {
		t.Fatalf("hold %+v", h)
	}
	// The hold survives delivery and restart.
	h2, _ := readHold(dir)
	if h2 == nil {
		t.Fatal("hold lost")
	}
}

func TestCorruptAndAmbiguousJournalsAreQuarantinedWithHold(t *testing.T) {
	stubActivity(t, false, false, false)
	cases := map[string]string{
		"truncated":    `{"id":"` + testID,
		"duplicate":    `{"id":"` + testID + `","id":"` + testID + `","phase":"result","job":{"id":"` + testID + `","action":"linux","packages":[]},"result":{"state":"installed","message":"x"}}`,
		"case variant": `{"ID":"` + testID + `","phase":"result","job":{"id":"` + testID + `","action":"linux","packages":[]},"result":{"state":"installed","message":"x"}}`,
		"bad phase":    `{"id":"` + testID + `","phase":"done","job":{"id":"` + testID + `","action":"linux","packages":[]}}`,
	}
	for name, raw := range cases {
		dir := t.TempDir()
		path := filepath.Join(dir, "pending.json")
		_ = os.WriteFile(path, []byte(raw), 0600)
		a := testAgent(t, &fakeServer{})
		s, err := a.recoverState(path)
		if err != nil || !s.journalInvalid || s.persistent == nil || s.persistent.Code != holdJournalQuarantined || !s.blocksNewWork() {
			t.Fatalf("%s: %+v %v", name, s, err)
		}
		archives, _ := filepath.Glob(path + ".invalid-*")
		if len(archives) != 1 {
			t.Fatalf("%s: original not preserved", name)
		}
		if got, _ := os.ReadFile(archives[0]); string(got) != raw {
			t.Fatalf("%s: preserved bytes changed", name)
		}
	}
}

func TestMissingJournalAfterStartHolds(t *testing.T) {
	stubActivity(t, false, false, false)
	dir := t.TempDir()
	_ = writeActive(dir, testID)
	s, err := testAgent(t, &fakeServer{}).recoverState(filepath.Join(dir, "pending.json"))
	if err != nil || s.persistent == nil || s.persistent.Code != holdJournalMissing {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestDeliveryClassification(t *testing.T) {
	stubActivity(t, false, false, false)
	base := journal{Schema: journalSchema, ID: testID, Phase: "result", Job: &job{ID: testID, Action: "linux", Packages: []string{}}}
	t.Run("404 certain result archived, diagnostic queued, no hold", func(t *testing.T) {
		dir := t.TempDir()
		e := base
		e.Result = result{State: "installed"}
		path := journalAt(t, dir, e)
		class, err := testAgent(t, &fakeServer{statuses: []int{404}}).deliver(path, e)
		if class != rejected || err != nil {
			t.Fatal(class, err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("journal kept after permanent rejection")
		}
		if m, _ := filepath.Glob(filepath.Join(dir, "rejected-*.json")); len(m) != 1 {
			t.Fatal("rejected result not archived")
		}
		if d := readDiagnostic(dir); d == nil || d.Status != 404 {
			t.Fatal("diagnostic missing")
		}
		if h, _ := readHold(dir); h != nil {
			t.Fatal("certain result must not hold")
		}
	})
	t.Run("400 unknown result keeps the hold", func(t *testing.T) {
		dir := t.TempDir()
		e := base
		e.Result = result{State: "unknown"}
		path := filepath.Join(dir, "pending.json")
		if err := saveResult(path, &e); err != nil {
			t.Fatal(err)
		}
		if class, _ := testAgent(t, &fakeServer{statuses: []int{400}}).deliver(path, e); class != rejected {
			t.Fatal(class)
		}
		if h, _ := readHold(dir); h == nil || h.Code != holdOutcomeUnknown {
			t.Fatal("unknown result rejected without hold")
		}
	})
	t.Run("the evidence arrives with the result", func(t *testing.T) {
		for _, n := range []int{1, maxChanges} {
			dir, e, many := t.TempDir(), base, map[string]string{}
			for i := range n {
				many[fmt.Sprintf("package-%d", i)] = "1.2.3-4ubuntu5.6"
			}
			e.Result = result{State: "installed", Message: "x", Installed: strings.Repeat(map[bool]string{true: "x"}[n == 1]+"<", n*14), Changes: listChanges(nil, many), Outcomes: []outcome{{ID: "curl", State: "updated", From: "1", To: "2"}}}
			f := &fakeServer{}
			if class, err := testAgent(t, f).deliver(journalAt(t, dir, e), e); class != delivered || err != nil {
				t.Fatal(class, err)
			}
			raw, _ := json.Marshal(f.reports[0])
			list := f.reports[0]["changes"].(map[string]any)
			if complete := n == 1; list["complete"] != complete || len(list["rows"].([]any)) != map[bool]int{true: 1}[complete] || !strings.Contains(string(raw), `"outcomes":[{"from":"1","id":"curl","state":"updated","to":"2"}]`) {
				t.Fatal(n, list["complete"], len(raw))
			}
		}
	})
	t.Run("401 keeps journal", func(t *testing.T) {
		dir := t.TempDir()
		e := base
		e.Result = result{State: "noop"}
		path := journalAt(t, dir, e)
		f := &fakeServer{statuses: []int{401, 401}}
		class, err := testAgent(t, f).deliver(path, e)
		if class != authProblem || !errors.Is(err, errUndelivered) || len(f.reports) != 1 {
			t.Fatal(class, err, len(f.reports))
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal("journal lost on 401")
		}
	})
	t.Run("503 bounded retries keep journal", func(t *testing.T) {
		dir := t.TempDir()
		e := base
		e.Result = result{State: "noop"}
		path := journalAt(t, dir, e)
		f := &fakeServer{statuses: []int{503, 503, 503, 503, 503, 503}}
		class, err := testAgent(t, f).deliver(path, e)
		if class != retryLater || !errors.Is(err, errUndelivered) || len(f.reports) != len(deliveryBackoff)+1 {
			t.Fatal(class, err, len(f.reports))
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal("journal lost on 503")
		}
	})
	t.Run("429 then success", func(t *testing.T) {
		dir := t.TempDir()
		e := base
		e.Result = result{State: "noop"}
		path := journalAt(t, dir, e)
		if class, err := testAgent(t, &fakeServer{statuses: []int{429}}).deliver(path, e); class != delivered || err != nil {
			t.Fatal(class, err)
		}
	})
}

func TestHeldAgentReportsHoldAndDoesNotClaim(t *testing.T) {
	stubActivity(t, false, false, false)
	dir := t.TempDir()
	old := stateDir
	stateDir = dir
	t.Cleanup(func() { stateDir = old })
	if err := ensureHold(dir, holdOutcomeUnknown, testID, "test"); err != nil {
		t.Fatal(err)
	}
	other := "22345678-1234-1234-1234-123456789012"
	f := &fakeServer{job: map[string]any{"id": other, "action": "linux", "packages": []string{"curl"}, "excluded": []string{}, "deadline": time.Now().Add(time.Hour).UnixMilli(), "reservation": strings.Repeat("b", 32)}}
	a := testAgent(t, f)
	if err := a.work(); err != nil {
		t.Fatal(err)
	}
	for _, p := range f.polls {
		if _, claimed := p["claim"]; claimed {
			t.Fatal("held agent claimed a job")
		}
	}
	hold, _ := f.polls[0]["localHold"].(map[string]any)
	if hold == nil || hold["code"] != holdOutcomeUnknown || f.polls[0]["reserveJob"] != true {
		t.Fatalf("poll %v", f.polls[0])
	}
	if _, err := os.Stat(filepath.Join(dir, "pending.json")); !os.IsNotExist(err) {
		t.Fatal("journal created for an unclaimed job")
	}
}

func TestReleaseHoldIsLocalAndChecked(t *testing.T) {
	dir := t.TempDir()
	_ = ensureHold(dir, holdOutcomeUnknown, testID, "x")
	oldConsistent := packageStateConsistent
	t.Cleanup(func() { packageStateConsistent = oldConsistent })
	stubActivity(t, false, false, true)
	if releaseHold(dir, []string{holdOutcomeUnknown}) != 4 {
		t.Fatal("released while a package manager is busy")
	}
	stubActivity(t, false, false, false)
	if releaseHold(dir, []string{"WRONG_CODE"}) != 3 {
		t.Fatal("wrong confirmation accepted")
	}
	packageStateConsistent = func(string) bool { return false }
	if releaseHold(dir, []string{holdOutcomeUnknown}) != 5 {
		t.Fatal("released with failed package check")
	}
	if releaseHold(dir, []string{holdOutcomeUnknown, "--package-state-repaired"}) != 0 {
		t.Fatal("explicit repaired confirmation refused")
	}
	if h, _ := readHold(dir); h != nil {
		t.Fatal("hold still present")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "hold-released-*.json")); len(m) != 1 {
		t.Fatal("release record missing")
	}
}

func TestUnreadableHoldStillHolds(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "hold.json"), []byte("{"), 0600)
	if h, _ := readHold(dir); h == nil || h.Code != "HOLD_UNREADABLE" {
		t.Fatal("corrupt hold treated as no hold")
	}
}

func TestRunBoundedDoesNotWaitForDetachedChildren(t *testing.T) {
	old := waitDelay
	waitDelay = 300 * time.Millisecond
	t.Cleanup(func() { waitDelay = old })
	var out bytes.Buffer
	cmd := exec.Command("/bin/sh", "-c", "sleep 5 & echo started")
	cmd.Stdout, cmd.Stderr = &out, &out
	start := time.Now()
	err, started := runBounded(cmd)
	if !started || !errors.Is(err, exec.ErrWaitDelay) || time.Since(start) > 3*time.Second {
		t.Fatalf("err=%v started=%v elapsed=%v", err, started, time.Since(start))
	}
	cmd = exec.Command("/bin/sh", "-c", "kill -9 $$")
	err, _ = runBounded(cmd)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !exit.ProcessState.Sys().(syscall.WaitStatus).Signaled() {
		t.Fatalf("signal not reported: %v", err)
	}
	if _, started := runBounded(exec.Command("/nonexistent/binary")); started {
		t.Fatal("missing binary reported as started")
	}
}

func TestFailureStateRules(t *testing.T) {
	if failureState(false, false, false, false, true) != "failed" {
		t.Fatal("clean failure")
	}
	for _, c := range [][5]bool{{true, false, false, false, true}, {false, true, false, false, true}, {false, false, true, false, true}, {false, false, false, true, true}, {false, false, false, false, false}} {
		if failureState(c[0], c[1], c[2], c[3], c[4]) != "unknown" {
			t.Fatalf("%v must be unknown", c)
		}
	}
}

func TestLockedPathsSeesFlockWithoutAcquiring(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if locked, err := lockedPaths([]string{path}); err != nil || locked[path] {
		t.Fatalf("unlocked file reported locked: %v %v", locked, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if locked, err := lockedPaths([]string{path}); err != nil || !locked[path] {
		t.Fatalf("flock not detected: %v %v", locked, err)
	}
	lk := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0}
	g, _ := os.OpenFile(path+"2", os.O_CREATE|os.O_RDWR, 0600)
	defer g.Close()
	if err := syscall.FcntlFlock(g.Fd(), syscall.F_SETLK, &lk); err != nil {
		t.Fatal(err)
	}
	if locked, _ := lockedPaths([]string{path + "2"}); !locked[path+"2"] {
		t.Fatal("POSIX lock not detected")
	}
}

func TestPackageProcessDetection(t *testing.T) {
	root := t.TempDir()
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
	_ = os.MkdirAll(filepath.Join(root, "4242"), 0700)
	_ = os.WriteFile(filepath.Join(root, "4242", "comm"), []byte("bash\n"), 0600)
	if state, why := packageManagerState(); state != pmIdle && strings.Contains(why, "process") {
		t.Fatal("bash counted as package manager")
	}
	_ = os.WriteFile(filepath.Join(root, "4242", "comm"), []byte("dpkg\n"), 0600)
	if state, _ := packageManagerState(); state != pmConfirmed {
		t.Fatal("dpkg not detected")
	}
}

func TestSharedSourceIsIdenticalToGuard(t *testing.T) {
	a, err1 := os.ReadFile("shared_strict.go")
	b, err2 := os.ReadFile("../../guard/shared_strict.go")
	if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
		t.Fatal("agents/go/shared_strict.go and guard/shared_strict.go differ")
	}
}

func TestAgentUsesSharedGrammar(t *testing.T) {
	for _, bad := range []string{"so:libc.so.6", "pattern:base", "cmd:sh", "curl-", "curl+", "a..b"} {
		if validOffer(job{Action: "linux", Packages: []string{bad}}) {
			t.Errorf("%q accepted", bad)
		}
	}
	if !validOffer(job{Action: "linux", Packages: []string{"libc6:amd64", "openssl.x86_64"}}) {
		t.Fatal("valid names rejected")
	}
}

func TestExecutorCommandsAreFixed(t *testing.T) {
	if !authorizedCommand(executorRunArgs(executorUnit(testID), testID)) {
		t.Fatal("executor launch rejected")
	}
	bad := append(executorRunArgs(executorUnit(testID), testID), "--extra")
	if authorizedCommand(bad) {
		t.Fatal("modified executor launch accepted")
	}
	tampered := executorRunArgs(executorUnit(testID), testID)
	tampered[len(tampered)-3] = "/bin/sh"
	if authorizedCommand(tampered) {
		t.Fatal("executor launch with another binary accepted")
	}
	if !authorizedCommand([]string{"systemctl", "show", "-p", "ActiveState", "--value", executorUnit(testID)}) ||
		authorizedCommand([]string{"systemctl", "show", "-p", "ActiveState", "--value", "sshd.service"}) ||
		authorizedCommand([]string{"systemctl", "stop", executorUnit(testID)}) {
		t.Fatal("systemctl allowlist")
	}
	for _, unit := range []string{"--property=ProtectKernelModules=yes", "ProtectKernelTunables"} {
		if strings.Contains(strings.Join(executorRunArgs(executorUnit(testID), testID), " "), unit) {
			t.Fatal("executor must not inherit kernel sandboxing")
		}
	}
}

func TestReadConfigRejectsDuplicateKeys(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned config required")
	}
	path := filepath.Join(t.TempDir(), "runner.json")
	_ = os.WriteFile(path, []byte(`{"url":"https://a.example","url":"https://b.example","token":"`+strings.Repeat("a", 64)+`"}`), 0600)
	if _, err := readConfig(path); err == nil {
		t.Fatal("duplicate url accepted")
	}
	_ = os.WriteFile(path, []byte(`{"url":"https://a.example","token":"`+strings.Repeat("a", 64)+`","futureSetting":1}`), 0600)
	if _, err := readConfig(path); err != nil {
		t.Fatalf("unknown future field rejected: %v", err)
	}
}

func TestMaintenanceCheckUsesAgentRules(t *testing.T) {
	dir := t.TempDir()
	if code := maintenanceCheck(dir, false); code != maintSafe {
		t.Fatalf("no state: %d", code)
	}
	if err := os.WriteFile(filepath.Join(dir, "lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stubActivity(t, false, false, false)
	// A stale claim (H-04) and a finished result do not block local repair.
	for _, phase := range []string{"claiming", "executing"} {
		journalAt(t, dir, journal{Schema: journalSchema, ID: testID, Phase: phase, Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}}})
		if code := maintenanceCheck(dir, true); code != maintSafe {
			t.Fatalf("%s idle: %d", phase, code)
		}
	}
	for _, c := range []struct{ lock, unit, busy bool }{{true, false, false}, {false, true, false}, {false, false, true}} {
		stubActivity(t, c.lock, c.unit, c.busy)
		e := journal{Schema: journalSchema, ID: testID, Phase: "executing", MutationStarted: true, Executor: executorUnit(testID), Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}}}
		path := journalAt(t, dir, e)
		before, _ := os.ReadFile(path)
		if code := maintenanceCheck(dir, true); code != maintActive {
			t.Fatalf("%+v: %d", c, code)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
			t.Fatal("maintenance check changed the journal")
		}
	}
	stubActivity(t, false, false, false)
	if err := os.WriteFile(filepath.Join(dir, "pending.json"), []byte(`{"id":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := maintenanceCheck(dir, true); code != maintInvalidJob {
		t.Fatalf("invalid journal: %d", code)
	}
	// Agent cycle running: lock held by another open file description.
	os.Remove(filepath.Join(dir, "pending.json"))
	held, _ := os.OpenFile(filepath.Join(dir, "lock"), os.O_RDWR, 0)
	defer held.Close()
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if code := maintenanceCheck(dir, false); code != maintLockBusy {
		t.Fatalf("busy lock: %d", code)
	}
}

func TestInterruptedUpgradeMarkerBlocksClaims(t *testing.T) {
	stubActivity(t, false, false, false)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "upgrade.json"), []byte(`{"schema":1,"phase":"replacing"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{}
	s, err := testAgent(t, f).recoverState(filepath.Join(dir, "pending.json"))
	if err != nil || !s.blocksNewWork() || s.reason() != holdUpgradeIncomplete {
		t.Fatalf("%v %+v", err, s)
	}
	if _, err := os.Stat(filepath.Join(dir, "hold.json")); !os.IsNotExist(err) {
		t.Fatal("the upgrade hold is dynamic; it must not be persisted")
	}
}

func rejectedFixture(t *testing.T, dir, name, id, state string, size int, age time.Duration) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"journal": journal{Schema: journalSchema, ID: id, Phase: "result", Result: result{State: state, Message: "m", PackageOutput: strings.Repeat("x", size)}}, "status": 409, "rejectedAt": 1, "reason": "r"})
	if err != nil {
		t.Fatal(err)
	}
	return archiveFixture(t, dir, name, string(b), age)
}

func archiveFixture(t *testing.T, dir, name, text string, age time.Duration) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-age)
	if err := os.Chtimes(p, at, at); err != nil {
		t.Fatal(err)
	}
	return p
}

// F3: number and total size are bounded; evidence that needs a local decision is not removed.
func TestArchivesAreBounded(t *testing.T) {
	const other = "87654321-4321-4321-4321-210987654321"
	count := func(dir string) (n int, size int64) {
		files, _ := filepath.Glob(filepath.Join(dir, "*"))
		for _, f := range files {
			if st, err := os.Stat(f); err == nil && filepath.Base(f) != "hold.json" {
				n, size = n+1, size+st.Size()
			}
		}
		return
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }

	// Number. The text "state":"unknown" inside a message does not protect a file, and unusual
	// JSON spacing does not hide an unknown outcome.
	dir := t.TempDir()
	_ = ensureHold(dir, holdOutcomeUnknown, testID, "")
	open := rejectedFixture(t, dir, "rejected-open.json", testID, "unknown", 0, 1000*time.Hour)
	spaced := rejectedFixture(t, dir, "rejected-spaced.json", testID, "unknown", 0, 999*time.Hour)
	b, _ := os.ReadFile(spaced)
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, b, "", "  ")
	archiveFixture(t, dir, "rejected-spaced.json", pretty.String(), 999*time.Hour)
	quoted := rejectedFixture(t, dir, "rejected-quoted.json", other, "action", 0, 998*time.Hour)
	b, _ = os.ReadFile(quoted)
	archiveFixture(t, dir, "rejected-quoted.json", strings.Replace(string(b), `"message":"m"`, `"message":"\"state\":\"unknown\""`, 1), 998*time.Hour)
	corrupt := archiveFixture(t, dir, "rejected-corrupt.json", `{"state":`, 997*time.Hour)
	for i := 0; i < 60; i++ {
		rejectedFixture(t, dir, fmt.Sprintf("rejected-%02d.json", i), other, "action", 0, time.Duration(i)*time.Hour)
	}
	pruneArchives(dir, 50, 1<<30)
	if n, _ := count(dir); n != 53 || !exists(open) || !exists(spaced) || !exists(corrupt) || exists(quoted) ||
		!exists(filepath.Join(dir, "rejected-49.json")) || exists(filepath.Join(dir, "rejected-50.json")) {
		t.Fatalf("number limit: kept %d", n)
	}

	// Once the hold is released locally, the outcome is decided and counts like the others.
	if err := os.Remove(filepath.Join(dir, "hold.json")); err != nil {
		t.Fatal(err)
	}
	pruneArchives(dir, 50, 1<<30)
	if n, _ := count(dir); n != 51 || exists(open) || exists(spaced) || !exists(corrupt) {
		t.Fatalf("released hold: kept %d", n)
	}

	// Total size: the newest result is always kept, even if it alone is over the limit.
	dir = t.TempDir()
	for i := 0; i < 20; i++ {
		rejectedFixture(t, dir, fmt.Sprintf("rejected-%02d.json", i), other, "failed", 100_000, time.Duration(i)*time.Hour)
	}
	pruneArchives(dir, 50, 1_000_000)
	if n, size := count(dir); n != 9 || size > 1_000_000 {
		t.Fatalf("size limit: %d files, %d bytes", n, size)
	}
	pruneArchives(dir, 50, 10)
	if n, _ := count(dir); n != 1 || !exists(filepath.Join(dir, "rejected-00.json")) {
		t.Fatalf("newest result removed: %d", n)
	}

	// 500 rounds of an unknown outcome or an unreadable journal, each released locally.
	dir = t.TempDir()
	for i := 0; i < 500; i++ {
		id := fmt.Sprintf("12345678-1234-1234-1234-%012d", i)
		_ = ensureHold(dir, holdOutcomeUnknown, id, "")
		rejectedFixture(t, dir, fmt.Sprintf("rejected-%s-1.json", id), id, "unknown", 10, time.Duration(1000-i)*time.Hour)
		archiveFixture(t, dir, fmt.Sprintf("pending.json.invalid-%d", i), "{", time.Duration(1000-i)*time.Hour)
		pruneArchives(dir, 50, 1<<30)
		if !exists(filepath.Join(dir, fmt.Sprintf("rejected-%s-1.json", id))) || !exists(filepath.Join(dir, fmt.Sprintf("pending.json.invalid-%d", i))) {
			t.Fatal("evidence of an active hold removed")
		}
		if err := os.Remove(filepath.Join(dir, "hold.json")); err != nil {
			t.Fatal(err)
		}
		pruneArchives(dir, 50, 1<<30)
		if n, _ := count(dir); n > 100 {
			t.Fatalf("repeated local recovery: %d files after %d rounds", n, i+1)
		}
	}

	// A removal that fails (full or read-only disk) changes nothing else and is tried again.
	dir = t.TempDir()
	for i := 0; i < 60; i++ {
		rejectedFixture(t, dir, fmt.Sprintf("rejected-%02d.json", i), other, "noop", 0, time.Duration(i)*time.Hour)
	}
	removeFile = func(string) error { return errors.New("disk error") }
	pruneArchives(dir, 50, 1<<30)
	removeFile = os.Remove
	if n, _ := count(dir); n != 60 {
		t.Fatalf("failed removal: %d", n)
	}
	pruneArchives(dir, 50, 1<<30)
	if n, _ := count(dir); n != 50 {
		t.Fatalf("second attempt: %d", n)
	}
}

// The agent and its executor share the journal. A read during a replacement must return one of the
// complete versions, never "unsafe file" (which refused an admitted job).
func TestStateFileIsReadableWhileItIsReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pending.json")
	old, next := bytes.Repeat([]byte("a"), 3000), bytes.Repeat([]byte("b"), 5000)
	if err := writeAtomic(path, old); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			data := old
			if i%2 == 0 {
				data = next
			}
			// Same steps as writeAtomic without the disk sync, to meet the reader often.
			if err := os.WriteFile(path+".tmp", data, 0600); err != nil {
				done <- err
				return
			}
			if err := os.Rename(path+".tmp", path); err != nil {
				done <- err
				return
			}
		}
	}()
	for i := 0; i < 20000; i++ {
		b, err := readPrivate(path, 1<<20)
		if err != nil || !bytes.Equal(b, old) && !bytes.Equal(b, next) {
			t.Fatal(i, len(b), err)
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, path+".second"); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivate(path, 1<<20); err == nil {
		t.Fatal("a state file with a second name was accepted")
	}
}
