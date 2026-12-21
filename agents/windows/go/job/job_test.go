package job

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	executeResult             *Result
	executeError              error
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
func (f *fake) RequestRestart(context.Context) error   { f.reboots++; return nil }
func (f *fake) ExecutorActive() (bool, string)         { return f.active, "stub" }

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
	if err := e2.Run(context.Background(), nil); err != nil || f2.installs != 1 || len(f2.reports) != 4 || f2.reports[0] != f2.reports[3] {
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

func TestLegacyExecutingJournalCountsAsPossibleMutation(t *testing.T) {
	e, f, offer := fixture(t, "windows-update")
	raw, _ := json.Marshal(map[string]any{"offer": offer, "phase": "executing", "result": map[string]any{"id": "", "state": "", "message": ""}})
	if err := os.WriteFile(e.Journal, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.Run(context.Background(), nil); err != nil || f.reports[0].State != "unknown" || holdCode(t, e) != HoldOutcomeUnknown {
		t.Fatalf("legacy: %v %+v", err, f.reports)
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
	if len(f.reports) != 4 || f.reports[0] != r || f.reports[3] != r || f.installs+f.reboots+f.claims != 0 {
		t.Fatal("unexpected replay or lost result")
	}
}

func TestMaintenanceCheck(t *testing.T) {
	e, _, offer := fixture(t, "windows-update")
	idle := func() (bool, string) { return false, "" }
	busy := func() (bool, string) { return true, "msi" }
	if code, _ := MaintenanceCheck(e.Journal, idle, e.Now()); code != 0 {
		t.Fatal(code)
	}
	if code, _ := MaintenanceCheck(e.Journal, busy, e.Now()); code != 3 {
		t.Fatal(code)
	}
	save(e.Journal, &entry{Schema: journalSchema, Offer: *offer, Phase: "claiming"})
	if code, out := MaintenanceCheck(e.Journal, idle, e.Now()); code != 0 || out["journal"] != "claiming" {
		t.Fatal(code, out)
	}
	os.WriteFile(e.Journal, []byte("{"), 0o600)
	if code, _ := MaintenanceCheck(e.Journal, idle, e.Now()); code != 5 {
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

func TestRejectedArchiveIsBounded(t *testing.T) {
	dir := t.TempDir()
	put := func(name, state string, age time.Duration) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(`{"result":{"state":"`+state+`"}}`), 0600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	put("rejected-unknown.json", "unknown", 1000*time.Hour)
	for i := 0; i < 60; i++ {
		put(fmt.Sprintf("rejected-%02d.json", i), "action", time.Duration(i)*time.Hour)
	}
	pruneRejected(dir, 50)
	left, _ := filepath.Glob(filepath.Join(dir, "rejected-*.json"))
	if len(left) != 51 {
		t.Fatalf("kept %d files", len(left))
	}
	for _, name := range []string{"rejected-unknown.json", "rejected-00.json", "rejected-49.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("removed %s", name)
		}
	}
}
