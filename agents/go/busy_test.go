package main

// 3.4.1: when a busy package manager may be waited for, and when never. Everything outside the agent is
// simulated here (Guard, executor, process table); scripts/agent-container.test.py uses the real ones.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// table points the probe to a process table and lock files of its own.
var unchanged = func() *result { return nil }

func table(t *testing.T) (root string, process func(pid, name, stat string)) {
	root = t.TempDir()
	oldRoot, oldPid, oldLocks, oldFiles := procRoot, zyppPid, lockTable, packageLockFiles
	procRoot, zyppPid, packageLockFiles = filepath.Join(root, "proc"), filepath.Join(root, "zypp.pid"), []string{filepath.Join(root, "lock")}
	t.Cleanup(func() { procRoot, zyppPid, lockTable, packageLockFiles = oldRoot, oldPid, oldLocks, oldFiles })
	_ = os.Mkdir(procRoot, 0700)
	return root, func(pid, name, stat string) {
		_ = os.Mkdir(filepath.Join(procRoot, pid), 0700)
		_ = os.WriteFile(filepath.Join(procRoot, pid, "comm"), []byte(name+"\n"), 0600)
		_ = os.WriteFile(filepath.Join(procRoot, pid, "stat"), []byte(pid+" ("+name+") "+stat+" 1 1"), 0600)
	}
}

func expect(t *testing.T, want activity, what string) {
	t.Helper()
	if state, why := packageManagerState(); state != want {
		t.Fatalf("%s: got %d (%s), want %d", what, state, why, want)
	}
}

func TestOnlyRealActivityIsConfirmed(t *testing.T) {
	root, process := table(t)
	expect(t, pmIdle, "nothing runs")
	lock := filepath.Join(root, "lock")
	_ = os.WriteFile(lock, nil, 0600)
	expect(t, pmIdle, "L-07: a lock file without a lock")
	f, _ := os.Open(lock)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	expect(t, pmConfirmed, "a held lock")
	_ = f.Close()
	expect(t, pmIdle, "the lock was released")
	process("10", "bash", "S")
	process("11", "apt-get", "Z")
	expect(t, pmIdle, "an ended process that nobody collected")
	process("12", "odd) Z (name", "R")
	process("13", "unattended-upgr", "S")
	cmdline := func(args ...string) {
		_ = os.WriteFile(filepath.Join(procRoot, "13", "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0600)
	}
	expect(t, pmConfirmed, "unattended-upgrades with an unreadable command line")
	cmdline("/usr/bin/python3", "/usr/bin/unattended-upgrade", "-v")
	expect(t, pmConfirmed, "unattended-upgrades at work")
	cmdline("/usr/bin/python3", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown")
	expect(t, pmConfirmed, "unattended-upgrades at work during a shutdown")
	for _, args := range [][]string{
		{"/usr/bin/python3", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "--wait-for-signal", "--debug"},
		{"/usr/bin/python3", "-v", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "--wait-for-signal"},
		{"/usr/bin/python3", "/tmp/unattended-upgrade-shutdown", "--wait-for-signal"},
		{"/tmp/python3", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "--wait-for-signal"},
		{"/usr/bin/python3", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal"},
		{"/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "--wait-for-signal"},
	} {
		cmdline(args...)
		expect(t, pmConfirmed, "M05: not the exact command line of the service: "+strings.Join(args, " "))
	}
	cmdline("/usr/bin/python3.12", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "--wait-for-signal")
	expect(t, pmIdle, "the service, with the version of Python in its name")
	_ = os.Remove(filepath.Join(procRoot, "13", "cmdline"))
	expect(t, pmConfirmed, "M05: no command line to read")
	cmdline("/usr/bin/python3", "/usr/bin/unattended-upgrade", "--wait-for-signal")
	expect(t, pmConfirmed, "another program with the same option")
	cmdline("/usr/bin/python3", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "--wait-for-signal")
	expect(t, pmIdle, "its service, which waits for a shutdown all the time")
	_ = os.RemoveAll(filepath.Join(procRoot, "13"))
	_ = os.WriteFile(zyppPid, []byte("99\n"), 0600)
	expect(t, pmIdle, "L-07: the process in zypp.pid is gone")
	_ = os.WriteFile(zyppPid, []byte("10\n"), 0600)
	expect(t, pmConfirmed, "the process in zypp.pid runs")
}

func TestWhatCannotBeReadIsNotBusy(t *testing.T) {
	root, process := table(t)
	lockTable = filepath.Join(root, "missing")
	_ = os.WriteFile(filepath.Join(root, "lock"), nil, 0600)
	expect(t, pmUnreadable, "L-06: lock table")
	_ = os.Remove(filepath.Join(root, "lock"))
	expect(t, pmIdle, "no lock file, nothing to look up")
	_ = os.WriteFile(zyppPid, []byte("not a number"), 0600)
	expect(t, pmUnreadable, "zypp.pid with other content")
	_ = os.Remove(zyppPid)
	_ = os.MkdirAll(filepath.Join(procRoot, "20", "comm"), 0700) // reading a directory fails for root too
	expect(t, pmUnreadable, "L-06: one process that cannot be read")
	process("21", "dpkg", "D")
	expect(t, pmConfirmed, "a confirmed operation decides")
	procRoot = filepath.Join(root, "none")
	expect(t, pmUnreadable, "L-06: process table")
	if busy, _ := pmBusy(); !busy {
		t.Fatal("observing: any doubt is activity")
	}
	if r := refusal(); r == nil || r.Code != "PACKAGE_STATE_UNREADABLE" || r.RetryDisposition != "" || r.State != "action" {
		t.Fatalf("%+v", r)
	}
	if r := busyOr(job{}, &result{State: "failed", Message: "x"}); r.State != "failed" {
		t.Fatal("an unreadable host does not explain a failure")
	}
}

const reservation = "0123456789abcdef0123456789abcdef"

// cycle runs a claimed job with a simulated Guard and executor and returns the report of the agent.
type cycle struct {
	probe    []activity // answers of the process table, the last one is repeated
	refuse   string     // Guard status
	admit    string     // Guard admission
	launch   func(dir, id string)
	attempt  int
	report   map[string]any
	admitted int
	launched int
	dir      string
}

func (c *cycle) run(t *testing.T) *cycle {
	t.Helper()
	stubActivity(t, false, false, false)
	oldRefusal, oldAdmit, oldLaunch, oldInterval, oldWindow := guardRefusal, guardAdmit, launchExecutor, observeInterval, observeWindow
	t.Cleanup(func() {
		guardRefusal, guardAdmit, launchExecutor, observeInterval, observeWindow = oldRefusal, oldAdmit, oldLaunch, oldInterval, oldWindow
	})
	observeInterval, observeWindow = time.Millisecond, 20*time.Millisecond
	pmProbe = func() (activity, string) {
		s := c.probe[0]
		if len(c.probe) > 1 {
			c.probe = c.probe[1:]
		}
		return s, "stub"
	}
	guardRefusal = func(config, job) string { return c.refuse }
	guardAdmit = func(*job, string) string { c.admitted++; return c.admit }
	c.dir = t.TempDir()
	launchExecutor = func(id string) (string, error) {
		c.launched++
		if c.launch != nil {
			c.launch(c.dir, id)
		}
		return "", nil
	}
	f := &fakeServer{}
	a, yes := testAgent(t, f), true
	a.cfg.Profile, a.cfg.AllowPatch, a.cfg.AllowPatchAll = "managed", &yes, &yes
	o := &job{ID: testID, Action: "linux", Packages: []string{"curl"}, Deadline: time.Now().Add(time.Hour).UnixMilli(), Reservation: reservation, Attempt: c.attempt}
	if err := a.execute(filepath.Join(c.dir, "pending.json"), o); err != nil && !errors.Is(err, errUndelivered) {
		t.Fatal(err)
	}
	if len(f.reports) != 1 {
		t.Fatalf("reports %v", f.reports)
	}
	c.report = f.reports[0]
	return c
}

func writeResult(r result) func(dir, id string) {
	return func(dir, id string) {
		b, _ := json.Marshal(executorResult{ID: id, Result: r})
		_ = writeAtomic(filepath.Join(dir, "executor-result.json"), b)
	}
}

func (c *cycle) safe() bool {
	r := c.report
	return r["state"] == "action" && r["code"] == "PACKAGE_MANAGER_BUSY" && r["retryDisposition"] == safeBusy &&
		r["mutationStarted"] == false && r["reservation"] == reservation && r["installed"] == "" && r["reboot"] == false
}

func TestBusyBeforeAdmissionCostsNoAuthorization(t *testing.T) {
	c := (&cycle{probe: []activity{pmConfirmed}, attempt: 2}).run(t)
	if !c.safe() || c.admitted != 0 || c.launched != 0 {
		t.Fatalf("%+v", c)
	}
	if h, _ := readHold(c.dir); h != nil {
		t.Fatal("a busy host does not hold itself")
	}
	c = (&cycle{probe: []activity{pmConfirmed}, attempt: 0}).run(t)
	if c.report["code"] != "PACKAGE_MANAGER_BUSY" || c.report["retryDisposition"] != nil || c.report["reservation"] != nil || c.report["mutationStarted"] != nil {
		t.Fatalf("C-02: a server without attempts gets the report it knows: %v", c.report)
	}
}

func TestBusyBetweenTheChecks(t *testing.T) {
	c := (&cycle{probe: []activity{pmIdle, pmConfirmed}, attempt: 1}).run(t)
	if !c.safe() || c.admitted != 1 || c.launched != 0 {
		t.Fatalf("L-05 after the admission: %+v", c)
	}
	c = (&cycle{probe: []activity{pmIdle}, attempt: 1, launch: writeResult(result{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "busy", RetryDisposition: safeBusy})}).run(t)
	if !c.safe() || c.launched != 1 {
		t.Fatalf("L-05 in the executor: %+v", c)
	}
	if h, _ := readHold(c.dir); h != nil {
		t.Fatal("the durable result of this attempt proves that nothing was started")
	}
	for _, name := range []string{"pending.json", "active-job.json", "executor-result.json"} {
		if _, err := os.Stat(filepath.Join(c.dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s is left over: the next attempt must find a clean host", name)
		}
	}
}

func TestDenialsAndUnreadableHostsAreFinal(t *testing.T) {
	for _, code := range []string{"INTEGRITY_CHECK_FAILED", "GUARD_POLICY_INVALID", "PATCH_NOT_ALLOWED", "GUARD_NOT_INSTALLED"} {
		c := (&cycle{probe: []activity{pmConfirmed}, attempt: 1, refuse: code}).run(t)
		if c.report["code"] != code || c.report["retryDisposition"] != nil || c.admitted != 0 {
			t.Fatalf("S-04 S-05 policy before busy: %v", c.report)
		}
	}
	for _, code := range []string{"GUARD_REPLAY_OR_RATE_LIMIT", "APPROVAL_REQUIRED", "OUTSIDE_MAINTENANCE_WINDOW"} {
		c := (&cycle{probe: []activity{pmIdle}, attempt: 1, admit: code}).run(t)
		if c.report["code"] != code || c.report["retryDisposition"] != nil || c.launched != 0 {
			t.Fatalf("S-04 S-06: %v", c.report)
		}
	}
	c := (&cycle{probe: []activity{pmUnreadable}, attempt: 1}).run(t)
	if c.report["code"] != "PACKAGE_STATE_UNREADABLE" || c.report["retryDisposition"] != nil || c.admitted != 0 || c.launched != 0 {
		t.Fatalf("L-06: %+v", c)
	}
}

func TestLastLookIsRightBeforeThePackageManager(t *testing.T) {
	old := startDenial
	t.Cleanup(func() { startDenial = old })
	startDenial = func(job) string { return "" }
	named := job{ID: testID, Action: "linux", Packages: []string{"curl"}, Deadline: time.Now().Add(time.Hour).UnixMilli()}
	stubActivity(t, false, false, true)
	if _, _, started, _, r := startTransaction(named, []string{"apt-get", "--version"}, nil, unchanged); started || r == nil || r.RetryDisposition != safeBusy {
		t.Fatal("L-05: started beside another operation")
	}
	stubActivity(t, false, false, false)
	// Not on the allowlist, so nothing runs here. The point is that the package manager was asked for.
	if _, _, started, err, r := startTransaction(named, []string{"apt-get", "--version"}, nil, unchanged); started || err == nil || r != nil {
		t.Fatal("an idle host was refused")
	}
	// M03: the window closed, or a right went away, while the indexes were read.
	refused := func(j job, code string) {
		t.Helper()
		if _, _, started, err, r := startTransaction(j, []string{"apt-get", "--version"}, nil, unchanged); started || err != nil || r == nil || r.State != "action" || r.Code != code || r.RetryDisposition != "" {
			t.Fatalf("%s: %+v", code, r)
		}
	}
	late := named
	late.Deadline = time.Now().UnixMilli()
	refused(late, "START_WINDOW_EXPIRED")
	startDenial = func(job) string { return "PATCH_NOT_ALLOWED" }
	stubActivity(t, false, false, true)
	refused(named, "PATCH_NOT_ALLOWED") // policy before busy: a denial is never retried
}

func TestStartDenialAsksTheHostAgain(t *testing.T) {
	oldConfig, oldRefusal, oldPolicy := configPath, guardRefusal, guardPolicy
	t.Cleanup(func() { configPath, guardRefusal, guardPolicy = oldConfig, oldRefusal, oldPolicy })
	dir := t.TempDir()
	configPath, guardPolicy = filepath.Join(dir, "runner.json"), filepath.Join(dir, "linux.json")
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	settings := func(patch string) {
		write(configPath, `{"url":"https://example.test","token":"`+strings.Repeat("a", 64)+`","profile":"managed","allowPatch":`+patch+`,"allowPatchAll":true}`)
	}
	asked, code := 0, ""
	guardRefusal = func(config, job) string { asked++; return code }
	j := job{ID: testID, Action: "linux", Packages: []string{"curl"}, Deadline: time.Now().Add(time.Hour).UnixMilli()}
	want := func(what, denial string) {
		t.Helper()
		if got := startDenial(j); got != denial {
			t.Fatalf("%s: got %q, want %q", what, got, denial)
		}
	}
	settings("true")
	write(guardPolicy, `{"profile":"managed","startUTC":0,"endUTC":1440}`)
	want("nothing changed", "")
	code = "INTEGRITY_CHECK_FAILED"
	want("Guard", code)
	code = ""
	write(guardPolicy, `{"startUTC":0,"endUTC":0}`)
	want("the maintenance hours of Guard are over", "OUTSIDE_MAINTENANCE_WINDOW")
	write(guardPolicy, `{"startUTC":0}`)
	want("hours that cannot be read", "GUARD_POLICY_INVALID")
	_ = os.Remove(guardPolicy)
	want("no policy", "GUARD_POLICY_INVALID")
	asked = 0
	settings("false")
	want("the right was withdrawn on the host", "PATCH_NOT_ALLOWED")
	settings("true")
	j.Deadline = time.Now().UnixMilli()
	want("the start window closed", "START_WINDOW_EXPIRED")
	_ = os.Remove(configPath)
	want("no settings", "LOCAL_POLICY_DENIED")
	if asked != 0 {
		t.Fatal("Guard was asked for a job that the agent refuses itself")
	}
}

func TestHoursAreThoseOfGuard(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 12, 29, h, m, 59, 0, time.FixedZone("x", 3600)) } // 1 h ahead of UTC
	policy := []byte(`{"startUTC":60,"endUTC":120}`)
	for _, c := range []struct {
		now  time.Time
		want string
	}{{at(1, 59), "OUTSIDE_MAINTENANCE_WINDOW"}, {at(2, 0), ""}, {at(2, 59), ""}, {at(3, 0), "OUTSIDE_MAINTENANCE_WINDOW"}} {
		if got := hoursDenial(policy, c.now); got != c.want {
			t.Fatalf("%s: %q", c.now, got)
		}
	}
}

func TestOnlyAJobWithAnExactVersionIsRetried(t *testing.T) {
	old := managerName
	t.Cleanup(func() { managerName = old })
	stubActivity(t, false, false, true)
	named, all := job{Packages: []string{"curl"}}, job{Packages: []string{}}
	for manager, retried := range map[string]bool{"apt-get": true, "zypper": true, "apk": false, "dnf": false, "dnf5": false} {
		managerName = func() string { return manager }
		if r := refusalFor(named); r == nil || r.Code != "PACKAGE_MANAGER_BUSY" || (r.RetryDisposition == safeBusy) != retried {
			t.Fatalf("%s: %+v", manager, r)
		}
		if r := refusalFor(all); r == nil || r.RetryDisposition != safeBusy {
			t.Fatalf("%s, everything: %+v", manager, r)
		}
		if r := busyOr(named, &result{State: "failed", Message: "x"}); r.Code != "PACKAGE_MANAGER_BUSY" || (r.RetryDisposition == safeBusy) != retried {
			t.Fatalf("%s, preparation: %+v", manager, r)
		}
	}
}

func TestOffersExactly(t *testing.T) {
	offers := []update{{ID: "curl", Name: "curl (amd64)", Candidate: "2"}, {Name: "bash.x86_64", Candidate: "5"}, {ID: "libc6", Candidate: "3"}, {ID: "libc6", Candidate: "4"}}
	for _, c := range []struct {
		versions map[string]string
		want     bool
	}{{nil, true}, {map[string]string{"curl": "2"}, true}, {map[string]string{"curl": "2", "bash.x86_64": "5"}, true},
		{map[string]string{"curl": "3"}, false}, {map[string]string{"curl": "2", "vim": "1"}, false}, {map[string]string{"libc6": "3"}, false}, {map[string]string{"libc6": "4"}, false}} {
		if offersExactly(offers, c.versions) != c.want {
			t.Fatalf("%v", c.versions)
		}
	}
	j := job{Action: "linux", Packages: []string{"curl"}}
	for _, c := range []struct {
		versions map[string]string
		want     bool
	}{{nil, true}, {map[string]string{"curl": "2"}, true}, {map[string]string{"curl": ""}, false}, {map[string]string{"vim": "2"}, false}, {map[string]string{"curl": strings.Repeat("x", 361)}, false}} {
		j.Versions = c.versions
		if validOffer(j) != c.want {
			t.Fatalf("%v", c.versions)
		}
	}
}

func TestJournalWithAContradictionIsNotTrusted(t *testing.T) {
	e := journal{Schema: journalSchema, ID: testID, Phase: "result", Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}},
		Result: result{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "busy", RetryDisposition: safeBusy}}
	path := journalAt(t, t.TempDir(), e)
	if _, err := loadJournal(path); err != nil {
		t.Fatal(err)
	}
	e.Result.Installed = "curl 1 → 2"
	if _, err := loadJournal(journalAt(t, t.TempDir(), e)); err == nil {
		t.Fatal("F-06")
	}
}

func TestAfterTheStartNothingIsSafe(t *testing.T) {
	bad := []result{
		{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "x", RetryDisposition: safeBusy, Installed: "curl 1 → 2"},
		{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "x", RetryDisposition: safeBusy, PackageOutput: "Setting up curl"},
		{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "x", RetryDisposition: safeBusy, Reboot: true},
		{State: "failed", Code: "PACKAGE_MANAGER_FAILED", Message: "x", RetryDisposition: safeBusy},
		{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "x", RetryDisposition: "OTHER"},
	}
	for _, r := range bad {
		c := (&cycle{probe: []activity{pmIdle}, attempt: 1, launch: writeResult(r)}).run(t)
		if c.report["state"] != "unknown" || c.report["retryDisposition"] != nil {
			t.Fatalf("S-07 S-08 contradiction %+v gave %v", r, c.report)
		}
		if h, _ := readHold(c.dir); h == nil {
			t.Fatal("a contradictory result holds the host")
		}
	}
	// F-02 F-03: an executor that left nothing behind.
	c := (&cycle{probe: []activity{pmIdle}, attempt: 1}).run(t)
	if c.report["state"] != "unknown" || c.report["reservation"] != reservation {
		t.Fatalf("%v", c.report)
	}
	if h, _ := readHold(c.dir); h == nil || h.Code != holdOutcomeUnknown {
		t.Fatal("no hold")
	}
	if s := failureState(false, false, false, true, true); s != "unknown" {
		t.Fatal("L-08: busy after the start is no proof")
	}
}

func TestBusyResultSurvivesACrashBeforeTheReport(t *testing.T) {
	stubActivity(t, false, false, true) // the other operation still runs
	dir := t.TempDir()
	e := journal{Schema: journalSchema, ID: testID, Phase: "executing", MutationStarted: true, ExecutorLaunched: time.Now().UnixMilli(),
		Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}, Reservation: reservation, Attempt: 3}}
	path := journalAt(t, dir, e)
	writeResult(result{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "busy", RetryDisposition: safeBusy})(dir, testID)
	f := &fakeServer{statuses: []int{503, 503, 503}}
	a := testAgent(t, f)
	if err := a.resume(path, e); !errors.Is(err, errUndelivered) {
		t.Fatal(err)
	}
	saved, err := loadJournal(path)
	if err != nil || saved.Phase != "result" || saved.Result.RetryDisposition != safeBusy || saved.Job.Attempt != 3 {
		t.Fatalf("F-04: %+v %v", saved, err)
	}
	if err := a.resume(path, *saved); err != nil {
		t.Fatal(err)
	}
	first, _ := json.Marshal(f.reports[0])
	for _, r := range f.reports {
		if b, _ := json.Marshal(r); string(b) != string(first) {
			t.Fatal("F-05: a repeated report must be identical")
		}
	}
	if len(f.reports) != 4 || f.reports[3]["id"] != testID || f.reports[3]["retryDisposition"] != safeBusy {
		t.Fatalf("%v", f.reports)
	}
}

func TestCapabilityIsOfferedOnlyWithoutLocalSignatures(t *testing.T) {
	stubActivity(t, false, false, false)
	old := stateDir
	stateDir = t.TempDir()
	t.Cleanup(func() { stateDir = old })
	for profile, want := range map[string]any{"managed": true, "inventory": true, "restricted": nil} {
		f := &fakeServer{}
		a := testAgent(t, f)
		a.cfg.Profile = profile
		if err := a.work(); err != nil {
			t.Fatal(err)
		}
		if f.polls[0]["jobVersionsV1"] != true {
			t.Fatalf("%s: versions are compared with every profile", profile)
		}
		if f.polls[0]["jobAttemptsV1"] != want {
			t.Fatalf("%s: %v", profile, f.polls[0]["jobAttemptsV1"])
		}
	}
	for _, attempt := range []int{-1, 7} {
		f := &fakeServer{job: map[string]any{"id": testID, "action": "linux", "packages": []string{"curl"}, "deadline": time.Now().Add(time.Hour).UnixMilli(), "reservation": reservation, "attempt": attempt}}
		if err := testAgent(t, f).work(); err == nil || len(f.polls) != 1 {
			t.Fatal("an attempt outside 1-6 must not be claimed")
		}
	}
}

func TestReservationIsNotLogged(t *testing.T) {
	r, w, _ := os.Pipe()
	old := os.Stderr
	os.Stderr = w
	(&cycle{probe: []activity{pmIdle}, attempt: 1}).run(t)
	os.Stderr = old
	_ = w.Close()
	b := make([]byte, 1<<16)
	n, _ := r.Read(b)
	if n == 0 || strings.Contains(string(b[:n]), reservation) {
		t.Fatalf("S-11: %q", b[:n])
	}
}

func TestOnlyTheOrderedVersionConfirmsAJob(t *testing.T) {
	apt := map[string]string{"curl:amd64": "2", "bash": "5"}
	for _, c := range []struct {
		versions map[string]string
		want     bool
	}{{map[string]string{"curl": "2"}, true}, {map[string]string{"curl:amd64": "2", "bash": "5"}, true}, {map[string]string{"curl": "3"}, false}, {map[string]string{"curl": "2", "vim": "1"}, false}} {
		if hasVersions("apt-get", apt, c.versions) != c.want {
			t.Fatalf("%v", c.versions)
		}
	}
	if packageBase("dnf", "openssl-libs.x86_64") != "openssl-libs" || packageBase("apk", "libssl3.1") != "libssl3.1" {
		t.Fatal("name without the architecture")
	}
}

// The output of zypper 1.14.68. Until 3.4.0 the agent looked for the list in the wrong place and reported a
// complete inventory without updates.
func TestZypperOffers(t *testing.T) {
	const real = "<?xml version='1.0'?>\n<stream>\n<message type=\"info\">Loading repository data...</message>\n<update-status version=\"0.6\">\n<update-list>\n%s</update-list>\n</update-status>\n</stream>\n"
	const update = `<update kind="package" name="lab-b" edition="1:2.0-1" arch="noarch" edition-old="1:1.0-1"><summary>lab</summary><license/><source url="dir:/opt/r" alias="lab"/></update>`
	offers, ok := zypperOffers(strings.Replace(real, "%s", update, 1))
	if !ok || len(offers) != 1 || offers[0].Name != "lab-b" || offers[0].Edition != "1:2.0-1" || offers[0].Old != "1:1.0-1" || offers[0].Arch != "noarch" || offers[0].Source.Alias != "lab" {
		t.Fatalf("%v %+v", ok, offers)
	}
	if offers, ok := zypperOffers(strings.Replace(real, "%s", "", 1)); !ok || len(offers) != 0 {
		t.Fatal("a host without updates")
	}
	for _, bad := range []string{"", "<stream></stream>", "<stream><update-status/></stream>", "not xml"} {
		if _, ok := zypperOffers(bad); ok {
			t.Fatalf("%q is no list", bad)
		}
	}
}

// K01: the package manager itself gets the version, from the offers of this host.
func TestAJobForAVersionNamesItToThePackageManager(t *testing.T) {
	deb := func(id, arch, v string) update { return update{ID: id, Name: id + " (" + arch + ")", Candidate: v} }
	rpm := func(id, v string) update { return update{ID: id, Name: id, Candidate: v} }
	zyp := func(name, arch, v, repo string) update {
		return update{ID: name, Name: name + "." + arch, Candidate: v, Source: repo}
	}
	have := map[string]string{"openssl-libs.x86_64": "1", "tzdata.noarch": "1", "glibc.x86_64": "1", "glibc.i686": "1"}
	for _, c := range []struct {
		what, manager string
		offers        []update
		want          []string // nil: refused
	}{
		{"apt", "apt-get", []update{deb("curl", "amd64", "8.5.0-2ubuntu10.6")}, []string{"curl:amd64=8.5.0-2ubuntu10.6"}},
		{"apt, all architectures", "apt-get", []update{deb("tzdata", "all", "1:2026a~rc1-1+deb13")}, []string{"tzdata=1:2026a~rc1-1+deb13"}},
		{"apt, two architectures", "apt-get", []update{deb("libc6", "amd64", "2.39"), deb("libc6", "i386", "2.39")}, []string{"libc6:amd64=2.39", "libc6:i386=2.39"}},
		{"apt, two versions", "apt-get", []update{deb("libc6", "amd64", "2.39"), deb("libc6", "i386", "2.40")}, nil},
		{"apt, no architecture", "apt-get", []update{{ID: "curl", Name: "curl", Candidate: "2"}}, nil},
		{"apt, unknown architecture", "apt-get", []update{deb("curl", "x86", "2")}, nil},
		{"apt, a version that ends as a modifier", "apt-get", []update{deb("curl", "all", "2-")}, nil},
		{"apt, a pattern", "apt-get", []update{deb("curl", "all", "2*")}, nil},
		{"dnf", "dnf", []update{rpm("openssl-libs.x86_64", "3.2.2-6.el9_5")}, []string{"openssl-libs-0:3.2.2-6.el9_5.x86_64"}},
		{"dnf5, epoch", "dnf5", []update{rpm("tzdata.noarch", "1:2026a^git5~rc-1.fc43")}, []string{"tzdata-1:2026a^git5~rc-1.fc43.noarch"}},
		{"dnf, not installed", "dnf", []update{rpm("vim.x86_64", "2-1")}, nil},
		{"dnf, no release", "dnf", []update{rpm("tzdata.noarch", "2")}, nil},
		{"dnf, a pattern", "dnf", []update{rpm("tzdata.noarch", "[2]-1")}, nil},
		{"zypper", "zypper", []update{zyp("tzdata", "noarch", "2026a-1.1", "openSUSE:repo-oss")}, []string{"openSUSE:repo-oss:tzdata.noarch=0:2026a-1.1"}},
		{"zypper, two architectures", "zypper", []update{zyp("glibc", "x86_64", "2-1", "oss"), zyp("glibc", "i686", "2-1", "oss")}, []string{"oss:glibc.x86_64=0:2-1", "oss:glibc.i686=0:2-1"}},
		{"zypper, no repository", "zypper", []update{zyp("tzdata", "noarch", "2-1", "")}, nil},
		{"zypper, an unusual repository", "zypper", []update{zyp("tzdata", "noarch", "2-1", "my repo")}, nil},
		{"zypper, an option as repository", "zypper", []update{zyp("tzdata", "noarch", "2-1", "--from")}, nil},
		{"zypper, not installed", "zypper", []update{zyp("vim", "noarch", "2-1", "oss")}, nil},
		{"apk", "apk", []update{{ID: "curl", Name: "curl", Candidate: "8.9.1-r1"}}, nil},
	} {
		name := c.offers[0].ID
		got := exactArgs(c.manager, c.offers, have, []string{name}, map[string]string{name: c.offers[0].Candidate})
		if strings.Join(got, " ") != strings.Join(c.want, " ") || (got == nil) != (c.want == nil) {
			t.Errorf("%s: %q", c.what, got)
		}
	}
	if bindsVersions("apk") || bindsVersions("") || !bindsVersions("apt-get") || !bindsVersions("dnf") || !bindsVersions("dnf5") || !bindsVersions("zypper") {
		t.Error("which package managers take an exact version")
	}
	// The order says another version than the host offers, or a package that it does not offer.
	if exactArgs("apt-get", []update{deb("curl", "all", "3")}, have, []string{"curl"}, map[string]string{"curl": "2"}) != nil ||
		exactArgs("apt-get", []update{deb("curl", "all", "2")}, have, []string{"curl", "bash"}, map[string]string{"curl": "2", "bash": "5"}) != nil {
		t.Error("only what this host offers itself")
	}
}

func TestOnlyExactVersionsPassTheCommandBoundary(t *testing.T) {
	apt := []string{"apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "--no-remove", "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "--only-upgrade", "install", "--"}
	dnf, zypper := []string{"dnf", "-y", "--refresh", "upgrade"}, []string{"zypper", "--non-interactive", "--no-refresh", "install", "--name", "--"}
	for _, c := range []struct {
		command []string
		arg     string
		want    bool
	}{
		{apt, "curl=2", true}, {apt, "curl:amd64=1:2-3", true}, {apt, "curl=", false}, {apt, "curl=2-", false}, {apt, "curl=2+", false}, {apt, "curl=*", false}, {apt, "curl/stable", false},
		{apt, "./curl=2", false}, {apt, "--curl=2", false}, {apt, "curl=2 vim", false}, {apt, "curl=2\n", false}, {apt, "curl:x86=2", false}, {apt, "curl==2", false},
		{dnf, "curl-0:2-1.x86_64", true}, {dnf, "curl-0:2-1", false}, {dnf, "curl-0:*-1.x86_64", false}, {dnf, "--curl-0:2-1.x86_64", false}, {dnf, "curl-0:2-1.x86_64,vim", false},
		{zypper, "oss:curl.x86_64=0:2-1", true}, {zypper, "curl", false}, {zypper, "curl.x86_64=0:2-1", false}, {zypper, "oss:curl.x86_64=2-1", false}, {zypper, "oss:curl.x86_64>0:2-1", false},
		{zypper, "/tmp/curl.rpm", false}, {zypper, "-f:curl.x86_64=0:2-1", false}, {zypper, "https://x.invalid/curl.rpm", false},
	} {
		if authorizedCommand(append(append([]string{}, c.command...), c.arg)) != c.want {
			t.Errorf("%v %q", c.command, c.arg)
		}
	}
	for _, command := range [][]string{apt, zypper, append(append([]string{}, apt...), "curl=2", "vim"), append(append([]string{}, apt[:5]...), "--only-upgrade", "install", "--", "curl=2"),
		append(append([]string{}, apt...), "curl"), append(append([]string{}, dnf...), "curl-0:2-1.x86_64", "vim"),
		{"zypper", "--non-interactive", "--no-refresh", "install", "oss:curl.x86_64=0:2-1"}, {"zypper", "--non-interactive", "--no-refresh", "install", "--name", "--oldpackage", "--", "oss:curl.x86_64=0:2-1"},
		{"apk", "add", "curl=2"}, {"apk", "upgrade", "--", "curl=2"}, {"dnf", "-y", "--refresh", "install", "curl-0:2-1.x86_64"}} {
		if authorizedCommand(command) {
			t.Errorf("%q", command)
		}
	}
}

func TestWhatCannotBeBoundIsRefusedBeforeAnything(t *testing.T) {
	old := managerName
	t.Cleanup(func() { managerName = old })
	for _, c := range []struct {
		what, manager string
		j             job
	}{
		{"APK", "apk", job{Packages: []string{"curl"}, Versions: map[string]string{"curl": "2"}}},
		{"no known package manager", "", job{Packages: []string{"curl"}, Versions: map[string]string{"curl": "2"}}},
		{"a version for one of two", "apt-get", job{Packages: []string{"curl", "bash"}, Versions: map[string]string{"curl": "2"}}},
		{"an excluded package", "apt-get", job{Packages: []string{"curl"}, Excluded: []string{"curl"}, Versions: map[string]string{"curl": "2"}}},
	} {
		managerName = func() string { return c.manager }
		// Without a scan: this machine is not asked for anything.
		if r := applyUpdates(c.j); r.State != "action" || r.Code != "CANDIDATE_UNCLEAR" || r.RetryDisposition != "" || r.PackageOutput != "" {
			t.Errorf("%s: %+v", c.what, r)
		}
	}
}
