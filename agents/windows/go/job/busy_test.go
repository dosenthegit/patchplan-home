package job

// 3.4.1: when a busy computer may be waited for, and when never. The Windows calls behind Ready are in
// runner_windows.go; scripts/windows-busy.test.ps1 tests the worker.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func attempt(t *testing.T, action string) (Engine, *fake, *Offer) {
	e, f, o := fixture(t, action)
	o.Attempt = 2
	return e, f, o
}

func safe(r Result, o *Offer) bool {
	return r.State == "action" && r.Code == "PACKAGE_MANAGER_BUSY" && r.RetryDisposition == SafeBusy && r.MutationStarted != nil && !*r.MutationStarted &&
		r.Reservation == o.Reservation && r.ID == o.ID && r.Installed == "" && !r.Reboot
}

func TestBusyBeforeTheWorkerIsSafe(t *testing.T) {
	e, f, o := attempt(t, "windows-update")
	f.ready = Busy
	if err := e.Run(context.Background(), o); err != nil || f.installs != 0 || !safe(f.reports[0], o) || holdCode(t, e) != "" {
		t.Fatalf("%v %+v", err, f.reports)
	}
	// C-02: a server without attempts gets the report it knows.
	e, f, o = attempt(t, "windows-update")
	f.ready, o.Attempt = Busy, 0
	if err := e.Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(f.reports[0]); f.reports[0].Code != "PACKAGE_MANAGER_BUSY" || strings.Contains(string(b), "reservation") ||
		strings.Contains(string(b), "retry") || strings.Contains(string(b), "mutation") {
		t.Fatalf("%s", b)
	}
	// W-08: a restart is never retried.
	e, f, o = attempt(t, "reboot")
	f.ready = Busy
	if err := e.Run(context.Background(), o); err != nil || f.reboots != 0 || f.reports[0].Code != "PACKAGE_MANAGER_BUSY" || f.reports[0].RetryDisposition != "" {
		t.Fatalf("%v %+v", err, f.reports)
	}
}

func TestOpenRestartAndUnreadableHostAreNotBusy(t *testing.T) {
	for ready, code := range map[Activity]string{RestartOpen: "RESTART_PENDING", Unreadable: "PACKAGE_STATE_UNREADABLE", Activity(9): "PACKAGE_STATE_UNREADABLE"} {
		for _, action := range []string{"windows-update", "reboot"} {
			e, f, o := attempt(t, action)
			f.ready = ready
			if err := e.Run(context.Background(), o); err != nil || f.installs+f.reboots != 0 || f.reports[0].Code != code || f.reports[0].RetryDisposition != "" {
				t.Fatalf("%s: %v %+v", code, err, f.reports)
			}
		}
	}
}

func TestWorkerResultIsSafeOnlyWithoutAnyChange(t *testing.T) {
	busy := Result{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "busy", RetryDisposition: SafeBusy}
	e, f, o := attempt(t, "windows-update")
	f.executeResult = &busy
	if err := e.Run(context.Background(), o); err != nil || !safe(f.reports[0], o) || holdCode(t, e) != "" {
		t.Fatalf("%v %+v", err, f.reports)
	}
	for name, change := range map[string]func(*Result){
		"W-05 W-06 partial": func(r *Result) { r.Installed = "KB5000001" }, "restart": func(r *Result) { r.Reboot = true }, "output": func(r *Result) { r.PackageOutput = "x" },
		"state": func(r *Result) { r.State = "failed" }, "code": func(r *Result) { r.Code = "" }, "value": func(r *Result) { r.RetryDisposition = "RETRY" },
	} {
		e, f, o := attempt(t, "windows-update")
		r := busy
		change(&r)
		f.executeResult = &r
		if err := e.Run(context.Background(), o); err != nil || f.reports[0].State != "unknown" || f.reports[0].RetryDisposition != "" || holdCode(t, e) != HoldOutcomeUnknown {
			t.Fatalf("%s: %v %+v", name, err, f.reports)
		}
	}
	// The same text without the statement of the worker is an ordinary result.
	e, f, o = attempt(t, "windows-update")
	f.executeResult = &Result{State: "failed", Code: "PACKAGE_MANAGER_BUSY", Message: "Installation failed, HRESULT 0x80240016"}
	if err := e.Run(context.Background(), o); err != nil || f.reports[0].RetryDisposition != "" || f.reports[0].State != "failed" {
		t.Fatalf("%+v", f.reports)
	}
}

func TestBusyResultIsDeliveredAgainUnchanged(t *testing.T) {
	e, f, o := attempt(t, "windows-update")
	lost := errors.New("connection lost")
	f.ready, f.reportErrors = Busy, []error{lost, lost, lost}
	if err := e.Run(context.Background(), o); !errors.Is(err, ErrUndelivered) {
		t.Fatal(err)
	}
	f.ready = Idle // F-04: free by now, but this attempt is over
	if err := e.Run(context.Background(), nil); err != nil || f.installs != 0 || len(f.reports) != 4 {
		t.Fatalf("%v %+v", err, f.reports)
	}
	for _, r := range f.reports {
		if !safe(r, o) || r != f.reports[0] {
			t.Fatalf("%+v", f.reports)
		}
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(e.Journal), "last-result-go.json"))
	if err != nil || strings.Contains(string(b), "mutationStarted\":false") {
		t.Fatalf("the journal keeps the job, not the report: %s %v", b, err)
	}
}

func TestInterruptedAttemptIsNeverSafe(t *testing.T) {
	e, f, o := attempt(t, "windows-update")
	f.ready = Busy
	if err := save(e.Journal, &entry{Schema: journalSchema, Offer: *o, Phase: "executing", MutationStarted: true, ExecutorLaunched: e.Now().Add(-time.Hour).UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	if err := e.Run(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if len(f.reports) != 1 || (f.reports[0].State != "unknown" || f.reports[0].RetryDisposition != "" || f.reports[0].Reservation != o.Reservation) {
		t.Fatalf("%+v", f.reports)
	}
	for _, n := range []int{-1, 7} {
		e, f, o := attempt(t, "windows-update")
		o.Attempt = n
		if err := e.Run(context.Background(), o); !errors.Is(err, ErrInvalidOffer) || f.claims != 0 {
			t.Fatalf("attempt %d: %v", n, err)
		}
	}
}
