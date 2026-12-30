package job

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fake struct {
	claims, installs, reboots int
	claimError                error
	reportErrors              []error // consumed per report; nil entries mean success
	reports                   []Result
	boot                      string
	active                    bool
	ready                     Activity
	executeResult             *Result
	executeError              error
	restartRefused            *Result
	restartError              error
	during                    func(context.Context) // K-04: runs inside Execute (long installation)
}

func (f *fake) Claim(context.Context, Offer) (bool, error) {
	f.claims++
	return true, f.claimError
}

func (f *fake) Report(_ context.Context, result Result) error {
	f.reports = append(f.reports, result)
	if len(f.reportErrors) == 0 {
		return nil
	}
	err := f.reportErrors[0]
	f.reportErrors = f.reportErrors[1:]
	return err
}

func (f *fake) Execute(ctx context.Context, _ Offer) (Result, error) {
	f.installs++
	if f.during != nil {
		f.during(ctx)
	}
	if f.executeResult != nil || f.executeError != nil {
		var r Result
		if f.executeResult != nil {
			r = *f.executeResult
		}
		return r, f.executeError
	}
	return Result{State: "installed", Message: "Installed"}, nil
}

func (f *fake) BootID(context.Context) (string, error) { return f.boot, nil }
func (f *fake) RequestRestart(_ context.Context, o Offer) (*Result, error) {
	f.reboots++
	if o.Action != "reboot" {
		return nil, errors.New("restart requested for another job")
	}
	return f.restartRefused, f.restartError
}
func (f *fake) ExecutorActive() (bool, string) { return f.active, "stub" }
func (f *fake) Ready() (Activity, string) {
	if f.active {
		return Busy, "stub"
	}
	return f.ready, "stub"
}

const testID = "12345678-1234-1234-1234-123456789012"

func fixture(t *testing.T, action string) (Engine, *fake, *Offer) {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	f := &fake{boot: "bootid=7;tick=1000"}
	e := Engine{Server: f, Host: f, Journal: filepath.Join(t.TempDir(), "pending-go.json"),
		Channel: "windows-update", Now: func() time.Time { return now }, Backoff: []time.Duration{0, 0}}
	return e, f, &Offer{ID: testID, Reservation: "0123456789abcdef0123456789abcdef",
		Action: action, Packages: []string{}, Deadline: now.Add(time.Minute).UnixMilli()}
}

func holdCode(t *testing.T, e Engine) string {
	h, _ := ReadHold(filepath.Dir(e.Journal))
	if h == nil {
		return ""
	}
	return h.Code
}

func TestClaimAndResultCanBeRetriedWithoutInstallingTwice(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	lost := errors.New("connection lost")
	f.claimError = lost
	if err := e.Run(context.Background(), offer); !errors.Is(err, lost) || f.installs != 0 {
		t.Fatalf("claim failure: %v, installs %d", err, f.installs)
	}
	// The interrupted claim is abandoned locally, without a new claim and without installing.
	f.claimError = nil
	if err := e.Run(context.Background(), nil); err != nil || f.installs != 0 || f.claims != 1 ||
		len(f.reports) != 1 || f.reports[0].Code != "CLAIM_ABANDONED" || f.reports[0].State != "action" {
		t.Fatalf("abandon: %v installs %d claims %d %+v", err, f.installs, f.claims, f.reports)
	}
	// A fresh offer installs once; transient report failures keep the journal and replay the same result.
	e2, f2, offer2 := fixture(t, "windows-update")
	f2.reportErrors = []error{lost, lost, lost}
	if err := e2.Run(context.Background(), offer2); !errors.Is(err, ErrUndelivered) || f2.installs != 1 {
		t.Fatalf("report failure: %v, installs %d", err, f2.installs)
	}
	if err := e2.Run(context.Background(), nil); err != nil || f2.installs != 1 || len(f2.reports) != 4 || !reflect.DeepEqual(f2.reports[0], f2.reports[3]) {
		t.Fatalf("report replay: %v, installs %d, reports %+v", err, f2.installs, f2.reports)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(e2.Journal), "last-result-go.json")); err != nil {
		t.Fatal("acknowledged result not archived")
	}
}

func TestInterruptedInstallIsUnknownWithHoldAndNeverRepeated(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	if err := save(e.Journal, &entry{Schema: journalSchema, Offer: *offer, Phase: "executing", MutationStarted: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.Run(context.Background(), nil); err != nil || f.installs != 0 ||
		len(f.reports) != 1 || f.reports[0].State != "unknown" || holdCode(t, e) != HoldOutcomeUnknown {
		t.Fatalf("install recovery: %v, installs %d, reports %+v hold %q", err, f.installs, f.reports, holdCode(t, e))
	}
	// Held: a new offer is not claimed.
	if err := e.Run(context.Background(), offer); !errors.Is(err, ErrHeld) || f.claims != 0 {
		t.Fatalf("held agent claimed: %v %d", err, f.claims)
	}
}

// Only the current journal format exists. Another one is preserved with a hold, never interpreted.
func TestOtherJournalFormatIsQuarantined(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	raw, _ := json.Marshal(map[string]any{"offer": offer, "phase": "executing", "result": map[string]any{"id": "", "state": "", "message": ""}})
	if err := os.WriteFile(e.Journal, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.Run(context.Background(), nil); !errors.Is(err, ErrHeld) || len(f.reports) != 0 || holdCode(t, e) != HoldJournalQuarantined {
		t.Fatalf("other format: %v %+v", err, f.reports)
	}
}

// One engine for restarts: whatever happens around the request, Windows is asked at most once.
func TestRestartIsRequestedAtMostOnce(t *testing.T) {
	denied := &Result{State: "action", Code: "REBOOT_NOT_ALLOWED", Message: "Local maintenance denied: REBOOT_NOT_ALLOWED"}
	refused := &Result{State: "failed", Code: "RESTART_FAILED", Message: "shutdown.exe returned code 5"}
	for _, c := range []struct {
		name    string
		refused *Result
		err     error
		newBoot bool
		wait    time.Duration
		state   string
		code    string
		hold    string
	}{
		{name: "allowed", newBoot: true, state: "verified"},
		{name: "denied by local policy or Guard", refused: denied, state: "action", code: "REBOOT_NOT_ALLOWED"},
		{name: "refused by Windows", refused: refused, state: "failed", code: "RESTART_FAILED"},
		{name: "invalid adapter answer", refused: &Result{State: "installed", Message: "x"}, state: "failed", code: "RESTART_FAILED"},
		{name: "answer lost, host restarted", err: errors.New("worker ended"), newBoot: true, state: "verified"},
		{name: "answer lost, no restart", hold: HoldRestart, err: errors.New("worker ended"), wait: 11 * time.Minute, state: "unknown", code: "RESTART_NOT_OBSERVED"},
		{name: "accepted but not performed", hold: HoldRestart, wait: 11 * time.Minute, state: "unknown", code: "RESTART_NOT_OBSERVED"},
	} {
		e, f, offer := fixture(t, "reboot")
		clock := e.Now()
		e.Now = func() time.Time { return clock }
		f.restartRefused, f.restartError = c.refused, c.err
		f.reportErrors = []error{errors.New("lost"), errors.New("lost"), errors.New("lost")} // first delivery fails
		if err := e.Run(context.Background(), offer); err != nil && !errors.Is(err, ErrUndelivered) {
			t.Fatalf("%s: %v", c.name, err)
		}
		// Repeated contacts before the outcome is known: observed, neither repeated nor replaced.
		for i := 0; i < 3 && c.refused == nil; i++ {
			clock = clock.Add(time.Minute)
			if err := e.Run(context.Background(), offer); err != nil || len(f.reports) != 0 {
				t.Fatalf("%s: early result %v %+v", c.name, err, f.reports)
			}
		}
		if c.newBoot {
			f.boot = "bootid=8;tick=500"
		}
		clock = clock.Add(c.wait)
		for i := 0; i < 3; i++ {
			if err := e.Run(context.Background(), nil); err != nil && !errors.Is(err, ErrUndelivered) {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
		last := f.reports[len(f.reports)-1]
		if f.reboots != 1 || f.claims != 1 || last.State != c.state || last.Code != c.code || holdCode(t, e) != c.hold {
			t.Fatalf("%s: restarts %d, claims %d, result %+v, hold %q", c.name, f.reboots, f.claims, last, holdCode(t, e))
		}
		if _, err := os.Stat(e.Journal); !os.IsNotExist(err) {
			t.Fatalf("%s: journal left open", c.name)
		}
	}

	// Power loss after the journal was written, before or after the request: never requested again.
	e, f, offer := fixture(t, "reboot")
	if err := save(e.Journal, &entry{Schema: journalSchema, Offer: *offer, Phase: "reboot", Boot: f.boot, Started: e.Now().UnixMilli(), MutationStarted: true}); err != nil {
		t.Fatal(err)
	}
	if code, out := MaintenanceCheck(e.Journal, func() (bool, string) { return false, "" }, f.boot, e.Now()); code != 3 || out["reason"] != "restart requested" {
		t.Fatalf("maintenance during a restart: %d %v", code, out)
	}
	// Time alone never frees the host: also hours later, or after the clock was set back.
	for _, wait := range []time.Duration{3 * time.Minute, 5 * time.Hour, -time.Hour} {
		if code, _ := MaintenanceCheck(e.Journal, func() (bool, string) { return false, "" }, "bootid=7;tick=99999", e.Now().Add(wait)); code != 3 {
			t.Fatalf("maintenance while the restart may still happen (%v): %d", wait, code)
		}
	}
	if code, _ := MaintenanceCheck(e.Journal, func() (bool, string) { return false, "" }, "bootid=8;tick=5", e.Now()); code != 0 {
		t.Fatalf("maintenance after the restart: %d", code)
	}
	f.boot = "bootid=8;tick=5"
	if err := e.Run(context.Background(), offer); err != nil || f.reboots != 0 || f.claims != 0 || f.reports[0].State != "verified" {
		t.Fatalf("restart after power loss: %v, restarts %d, %+v", err, f.reboots, f.reports)
	}

	// An installation is running: no restart is requested.
	e, f, offer = fixture(t, "reboot")
	f.active = true
	if err := e.Run(context.Background(), offer); err != nil || f.reboots != 0 || f.reports[0].Code != "PACKAGE_MANAGER_BUSY" {
		t.Fatalf("restart during an installation: %v %d %+v", err, f.reboots, f.reports)
	}
}

// G5: a restart that was not observed in time may still come. Until then the host takes no job and
// no local maintenance; a new boot lifts that by itself, and so can the local administrator.
func TestUnobservedRestartBlocksUntilBootOrRelease(t *testing.T) {
	idle := func() (bool, string) { return false, "" }
	unobserved := func() (Engine, *fake, *Offer) {
		e, f, offer := fixture(t, "reboot")
		clock := e.Now()
		e.Now = func() time.Time { return clock }
		if err := e.Run(context.Background(), offer); err != nil {
			t.Fatal(err)
		}
		clock = clock.Add(11 * time.Minute)
		if err := e.Run(context.Background(), nil); err != nil || holdCode(t, e) != HoldRestart {
			t.Fatal(err, holdCode(t, e))
		}
		f.reports = nil
		return e, f, offer
	}
	e, f, offer := unobserved()
	if err := e.Run(context.Background(), offer); !errors.Is(err, ErrHeld) || f.reboots != 1 || f.claims != 1 {
		t.Fatalf("new job while a restart may still happen: %v, restarts %d, claims %d", err, f.reboots, f.claims)
	}
	if code, out := MaintenanceCheck(e.Journal, idle, f.boot, e.Now().Add(24*time.Hour)); code != 3 || out["hold"] != HoldRestart {
		t.Fatalf("maintenance: %d %v", code, out)
	}
	if code, _ := MaintenanceCheck(e.Journal, idle, "", e.Now()); code != 3 {
		t.Fatal("an unknown boot identity was taken for a new boot")
	}
	if pending, _ := RestartPending(filepath.Dir(e.Journal), f.boot); !pending {
		t.Fatal("the other channel does not see the restart")
	}
	f.boot = "bootid=8;tick=5"
	if code, _ := MaintenanceCheck(e.Journal, idle, f.boot, e.Now()); code != 0 {
		t.Fatal("maintenance after the late restart is refused")
	}
	if err := e.Run(context.Background(), nil); err != nil || holdCode(t, e) != "" || f.reboots != 1 {
		t.Fatalf("late restart: %v, hold %q, restarts %d", err, holdCode(t, e), f.reboots)
	}
	// Released by the administrator (Maint-Windows.ps1 removes hold.json).
	e, f, _ = unobserved()
	if err := os.Remove(filepath.Join(filepath.Dir(e.Journal), "hold.json")); err != nil {
		t.Fatal(err)
	}
	if code, _ := MaintenanceCheck(e.Journal, idle, f.boot, e.Now()); code != 0 {
		t.Fatal("maintenance after a local release is refused")
	}
}

// A stop between the hold and the result of an unknown outcome never leaves an open host.
func TestHoldIsWrittenBeforeUnknownResult(t *testing.T) {
	idle := func() (bool, string) { return false, "" }
	for _, c := range []struct{ code, action, phase string }{{HoldRestart, "reboot", "reboot"}, {HoldOutcomeUnknown, "windows-update", "executing"}} {
		e, f, offer := fixture(t, c.action)
		if err := save(e.Journal, &entry{Schema: journalSchema, Offer: *offer, Phase: c.phase, Boot: f.boot, Started: e.Now().Add(-time.Hour).UnixMilli(), MutationStarted: true}); err != nil {
			t.Fatal(err)
		}
		current, err := load(e.Journal)
		if err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(e.Journal)
		_ = os.Remove(e.Journal)
		if err := os.MkdirAll(filepath.Join(e.Journal, "x"), 0o700); err != nil { // the next replacement fails
			t.Fatal(err)
		}
		if err := e.finish(context.Background(), current, Result{State: "unknown", Code: c.code, Message: "x"}); err == nil || len(f.reports) != 0 {
			t.Fatalf("%s: the result was not written, but the job ended: %v", c.code, f.reports)
		}
		_ = os.RemoveAll(e.Journal)
		if err := os.WriteFile(e.Journal, before, 0o600); err != nil {
			t.Fatal(err)
		}
		if holdCode(t, e) != c.code {
			t.Fatalf("%s: hold after the stop: %q", c.code, holdCode(t, e))
		}
		if code, _ := MaintenanceCheck(e.Journal, idle, f.boot, e.Now()); (code == 3) != (c.code == HoldRestart) {
			t.Fatalf("%s: maintenance after the stop: %d", c.code, code)
		}
		if err := e.Run(context.Background(), nil); err != nil || holdCode(t, e) != c.code || len(f.reports) != 1 {
			t.Fatalf("%s: next run: %v, hold %q", c.code, err, holdCode(t, e))
		}
		if c.code != HoldRestart {
			continue
		}
		// The same stop, but the restart comes before the next run: verified, nothing left to decide.
		if err := os.WriteFile(e.Journal, before, 0o600); err != nil {
			t.Fatal(err)
		}
		f.boot = "bootid=8;tick=5"
		if err := e.Run(context.Background(), nil); err != nil || holdCode(t, e) != "" || f.reports[len(f.reports)-1].State != "verified" {
			t.Fatalf("restart after the stop: %v, hold %q, %+v", err, holdCode(t, e), f.reports)
		}
	}
}

// Delivery never sets a hold: one that the administrator released stays released.
func TestReleasedHoldStaysReleasedWhileResultWaits(t *testing.T) {
	e, f, offer := fixture(t, "reboot")
	if err := save(e.Journal, &entry{Schema: journalSchema, Offer: *offer, Phase: "reboot", Boot: f.boot, Started: e.Now().Add(-time.Hour).UnixMilli(), MutationStarted: true}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		f.reportErrors = append(f.reportErrors, errors.New("offline"))
	}
	if err := e.Run(context.Background(), nil); !errors.Is(err, ErrUndelivered) || holdCode(t, e) != HoldRestart {
		t.Fatalf("%v, hold %q", err, holdCode(t, e))
	}
	idle := func() (bool, string) { return false, "" }
	if code, out := MaintenanceCheck(e.Journal, idle, f.boot, e.Now()); code != 3 || out["journal"] != "result" || out["restartPending"] != true {
		t.Fatalf("before the release: %d %v", code, out)
	}
	_ = os.Remove(filepath.Join(filepath.Dir(e.Journal), "hold.json")) // Maint-Windows.ps1 -Operation ReleaseHold
	if err := e.Run(context.Background(), nil); !errors.Is(err, ErrUndelivered) || holdCode(t, e) != "" {
		t.Fatalf("the hold came back: %v, hold %q", err, holdCode(t, e))
	}
	if code, _ := MaintenanceCheck(e.Journal, idle, f.boot, e.Now()); code != 0 {
		t.Fatalf("after the release: %d", code)
	}
}

func TestInterruptedBeforeMutationIsAction(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	if err := save(e.Journal, &entry{Schema: journalSchema, Offer: *offer, Phase: "executing"}); err != nil {
		t.Fatal(err)
	}
	if err := e.Run(context.Background(), nil); err != nil || f.reports[0].Code != "INTERRUPTED_BEFORE_MUTATION" || holdCode(t, e) != "" {
		t.Fatalf("%v %+v", err, f.reports)
	}
}

func TestActiveExecutorIsObservedNotFinalised(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	if err := save(e.Journal, &entry{Schema: journalSchema, Offer: *offer, Phase: "executing", MutationStarted: true}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(e.Journal)
	f.active = true
	if err := e.Run(context.Background(), nil); !errors.Is(err, ErrStillActive) || len(f.reports) != 0 {
		t.Fatalf("%v %+v", err, f.reports)
	}
	// Launch grace: the worker may not hold executor.lock yet.
	f.active = false
	if err := save(e.Journal, &entry{Schema: journalSchema, Offer: *offer, Phase: "executing", MutationStarted: true, ExecutorLaunched: e.Now().Add(-10 * time.Second).UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	if err := e.Run(context.Background(), nil); !errors.Is(err, ErrStillActive) {
		t.Fatalf("grace: %v", err)
	}
	after, _ := os.ReadFile(e.Journal)
	if len(before) == 0 || len(after) == 0 || len(f.reports) != 0 {
		t.Fatal("journal lost or result reported while active")
	}
	// An installation running elsewhere blocks a new job before anything starts.
	e2, f2, offer2 := fixture(t, "windows-update")
	f2.active = true
	if err := e2.Run(context.Background(), offer2); err != nil || f2.installs != 0 || f2.reports[0].Code != "PACKAGE_MANAGER_BUSY" {
		t.Fatalf("busy: %v %+v", err, f2.reports)
	}
}

func TestExecuteFailureIsUnknownWithHold(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	f.executeError = errors.New("worker crashed")
	if err := e.Run(context.Background(), offer); err != nil || f.reports[0].State != "unknown" || holdCode(t, e) != HoldOutcomeUnknown {
		t.Fatalf("%v %+v", err, f.reports)
	}
	e2, f2, offer2 := fixture(t, "windows-update")
	f2.executeResult = &Result{State: "bogus", Message: "x"}
	if err := e2.Run(context.Background(), offer2); err != nil || f2.reports[0].State != "unknown" {
		t.Fatalf("invalid state accepted: %+v", f2.reports)
	}
	// A worker that denies before mutation returns an explicit action result: no hold.
	e3, f3, offer3 := fixture(t, "windows-update")
	f3.executeResult = &Result{State: "action", Code: "OUTSIDE_MAINTENANCE_WINDOW", Message: "Local maintenance denied"}
	if err := e3.Run(context.Background(), offer3); err != nil || f3.reports[0].State != "action" || holdCode(t, e3) != "" {
		t.Fatalf("denial: %+v", f3.reports)
	}
}

func TestDeliveryClassification(t *testing.T) {
	for _, c := range []struct {
		status   int
		wantErr  bool
		archived string
	}{{400, false, "rejected-"}, {404, false, "rejected-"}, {409, false, "rejected-"}, {401, true, ""}, {403, true, ""}, {429, true, ""}, {503, true, ""}} {
		e, f, offer := fixture(t, "windows-update")
		f.reportErrors = []error{&DeliveryError{c.status}, &DeliveryError{c.status}, &DeliveryError{c.status}}
		err := e.Run(context.Background(), offer)
		if (err != nil) != c.wantErr {
			t.Fatalf("%d: %v", c.status, err)
		}
		entries, _ := os.ReadDir(filepath.Dir(e.Journal))
		var names []string
		for _, n := range entries {
			names = append(names, n.Name())
		}
		joined := strings.Join(names, " ")
		if c.archived != "" {
			if !strings.Contains(joined, c.archived) || strings.Contains(joined, "pending-go.json") || ReadDiagnostic(filepath.Dir(e.Journal)) == nil {
				t.Fatalf("%d: %s", c.status, joined)
			}
		} else if !strings.Contains(joined, "pending-go.json") {
			t.Fatalf("%d: journal not kept: %s", c.status, joined)
		}
		if c.status == 401 && len(f.reports) != 1 {
			t.Fatal("auth problems must not be retried in a loop")
		}
	}
}

func TestRestartUsesBootCounterAndMonotonicUptime(t *testing.T) {
	e, f, offer := fixture(t, "reboot")
	if err := e.Run(context.Background(), offer); err != nil || f.reboots != 1 {
		t.Fatal(err)
	}
	f.boot = "bootid=7;tick=5000" // same boot, uptime grew
	if err := e.Run(context.Background(), nil); err != nil || len(f.reports) != 0 {
		t.Fatalf("premature restart result: %v, reports %+v", err, f.reports)
	}
	f.boot = "bootid=8;tick=40"
	if err := e.Run(context.Background(), nil); err != nil || len(f.reports) != 1 || f.reports[0].State != "verified" {
		t.Fatalf("restart verification: %v, reports %+v", err, f.reports)
	}
	if holdCode(t, e) != "" {
		t.Fatal("restart must not set a hold")
	}
	for _, c := range []struct {
		old, cur string
		want     bool
	}{
		{"bootid=1;tick=900", "bootid=1;tick=901", false},
		{"bootid=1;tick=900", "bootid=1;tick=100", true}, // uptime went back
		{"bootid=1;tick=900", "bootid=2;tick=99999", true},
		{"bootid=;tick=900", "bootid=;tick=950", false},
		{"2026-12-01T10:00:00.0000000Z", "bootid=1;tick=5", false}, // legacy identity is never "new"
		{"bootid=1;tick=9", "garbage", false},
	} {
		if got := NewBootObserved(c.old, c.cur); got != c.want {
			t.Errorf("%q -> %q: %v", c.old, c.cur, got)
		}
	}
}

func TestExpiredStartWindowNeverInstalls(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	offer.Deadline = e.Now().UnixMilli()
	if err := e.Run(context.Background(), offer); err != nil || f.installs != 0 ||
		len(f.reports) != 1 || f.reports[0].State != "action" {
		t.Fatalf("expired offer: %v, installs %d, reports %+v", err, f.installs, f.reports)
	}
}

func TestLocalOfferBoundaryUsesSharedGrammar(t *testing.T) {
	e, _, offer := fixture(t, "windows-update")
	if !e.validOffer(*offer) {
		t.Fatal("valid update-all rejected")
	}
	base := *offer
	for _, mutate := range []func(*Offer){
		func(o *Offer) { o.Packages = nil },
		func(o *Offer) { o.Packages = []string{"--force"} },
		func(o *Offer) { o.Packages = []string{"kb1234567"} }, // shared grammar is case-sensitive
		func(o *Offer) { o.Action = "execute" },
		func(o *Offer) { o.Action = "winget"; o.Packages = []string{"Vendor.App"} },
		func(o *Offer) { o.Packages = []string{"KB1234567"}; o.Excluded = []string{"https://example.test"} },
		func(o *Offer) { o.Reservation = "short" },
	} {
		o := base
		mutate(&o)
		if e.validOffer(o) {
			t.Errorf("unsafe offer accepted: %+v", o)
		}
	}
	w := e
	w.Channel = "winget"
	for _, name := range []string{"Vendor.App.", "Vendor..App", "-x"} {
		if w.validOffer(Offer{ID: testID, Reservation: base.Reservation, Action: "winget", Packages: []string{name}, Deadline: 1}) {
			t.Errorf("winget name accepted: %s", name)
		}
	}
}

func TestInvalidJournalIsQuarantinedWithHold(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	for _, raw := range []string{`{`, `{"offer":{},"phase":"result"}`, `{"Phase":"claiming"}`, `{"offer":{"id":"` + testID + `"},"phase":"claiming","phase":"result"}`} {
		os.Remove(filepath.Join(filepath.Dir(e.Journal), "hold.json"))
		if err := os.WriteFile(e.Journal, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := e.Run(context.Background(), offer); !errors.Is(err, ErrHeld) || f.claims != 0 || holdCode(t, e) != HoldJournalQuarantined {
			t.Fatalf("%s: %v", raw, err)
		}
		if _, err := os.Stat(e.Journal); !os.IsNotExist(err) {
			t.Fatal("unreadable journal left in place")
		}
	}
}

func TestSavedResultReplayWithoutSideEffects(t *testing.T) {
	e, f, o := fixture(t, "windows-update")
	r := Result{ID: o.ID, State: "action", Code: "GUARD_JSON_INVALID", Message: "Local maintenance denied: GUARD_JSON_INVALID"}
	if err := save(e.Journal, &entry{Schema: journalSchema, Phase: "result", Offer: *o, Result: r}); err != nil {
		t.Fatal(err)
	}
	f.reportErrors = []error{errors.New("no acknowledgement"), errors.New("x"), errors.New("y")}
	if e.Run(context.Background(), nil) == nil {
		t.Fatal("missing failure")
	}
	if err := e.Run(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if len(f.reports) != 4 || !reflect.DeepEqual(f.reports[0], r) || !reflect.DeepEqual(f.reports[3], r) || f.installs+f.reboots+f.claims != 0 {
		t.Fatal("unexpected replay or lost result")
	}
}

func TestMaintenanceCheck(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	idle := func() (bool, string) { return false, "" }
	busy := func() (bool, string) { return true, "msi" }
	if code, _ := MaintenanceCheck(e.Journal, idle, f.boot, e.Now()); code != 0 {
		t.Fatal(code)
	}
	if code, _ := MaintenanceCheck(e.Journal, busy, f.boot, e.Now()); code != 3 {
		t.Fatal(code)
	}
	save(e.Journal, &entry{Schema: journalSchema, Offer: *offer, Phase: "claiming"})
	if code, out := MaintenanceCheck(e.Journal, idle, f.boot, e.Now()); code != 0 || out["journal"] != "claiming" {
		t.Fatal(code, out)
	}
	os.WriteFile(e.Journal, []byte("{"), 0o600)
	if code, _ := MaintenanceCheck(e.Journal, idle, f.boot, e.Now()); code != 5 {
		t.Fatal(code)
	}
}

// K-04: an installation that outlasts its start deadline (and the former 12-hour task limit) is
// neither cancelled nor treated as expired; it is reported once with its real outcome.
func TestLongRunningInstallIsNeverCancelledByDeadline(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	clock := e.Now()
	e.Now = func() time.Time { return clock }
	f.during = func(ctx context.Context) {
		clock = clock.Add(13 * time.Hour) // longer than the start window and the old task limit
		if ctx.Err() != nil {
			t.Fatalf("execution context cancelled during a long installation: %v", ctx.Err())
		}
	}
	if err := e.Run(context.Background(), offer); err != nil {
		t.Fatal(err)
	}
	if f.installs != 1 || len(f.reports) != 1 || f.reports[0].State != "installed" || holdCode(t, e) != "" {
		t.Fatalf("long installation: installs %d, reports %+v, hold %q", f.installs, f.reports, holdCode(t, e))
	}
}

func rejectedFixture(t *testing.T, dir, name, id, state string, size int, age time.Duration) string {
	t.Helper()
	b, err := json.Marshal(entry{Schema: journalSchema, Phase: "result", Offer: Offer{ID: id}, Result: Result{ID: id, State: state, Message: "m", PackageOutput: strings.Repeat("x", size)}})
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
	_ = EnsureHold(dir, HoldOutcomeUnknown, testID, "", time.Now())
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
		_ = EnsureHold(dir, HoldOutcomeUnknown, id, "", time.Now())
		rejectedFixture(t, dir, fmt.Sprintf("rejected-%s-1.json", id), id, "unknown", 10, time.Duration(1000-i)*time.Hour)
		archiveFixture(t, dir, fmt.Sprintf("quarantine-%d.json", i), "{", time.Duration(1000-i)*time.Hour)
		pruneArchives(dir, 50, 1<<30)
		if !exists(filepath.Join(dir, fmt.Sprintf("rejected-%s-1.json", id))) || !exists(filepath.Join(dir, fmt.Sprintf("quarantine-%d.json", i))) {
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
