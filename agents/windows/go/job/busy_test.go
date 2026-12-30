package job

// 3.4.1: when a busy computer may be waited for, and when never. The Windows calls behind Ready are in
// runner_windows.go; scripts/windows-busy.test.ps1 tests the worker.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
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
	for ready, code := range map[Activity]string{RestartOpen: "RESTART_PENDING", Unsettled: "HOST_HELD", Unreadable: "PACKAGE_STATE_UNREADABLE", Activity(9): "PACKAGE_STATE_UNREADABLE"} {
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
		"changes": func(r *Result) { r.Changes = &ChangeList{} }, "outcomes": func(r *Result) { r.Outcomes = []Outcome{{}} },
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
		if !safe(r, o) || !reflect.DeepEqual(r, f.reports[0]) {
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

func TestNotSettled(t *testing.T) {
	const old, now = "bootid=1;tick=1000", "bootid=2;tick=10"
	offer := `"offer":{"id":"12345678-1234-1234-1234-123456789012","reservation":"0123456789abcdef0123456789abcdef","action":"winget","packages":[],"excluded":null,"deadline":1}`
	journal := func(rest string) string { return `{"schema":2,` + offer + `,` + rest + `}` }
	none := `"result":{"id":"","state":"","message":""}`
	for name, c := range map[string]struct {
		file, text string
		held       bool
	}{
		"nothing":                        {"", "", false},
		"M04: hold after an outcome":     {"hold.json", `{"schema":1,"code":"OUTCOME_UNKNOWN","since":1}`, true},
		"M04: hold that nobody can read": {"hold.json", `{`, true},
		"restart that came":              {"hold.json", `{"schema":1,"code":"RESTART_NOT_OBSERVED","since":1,"boot":"` + old + `"}`, false},
		"restart that did not come":      {"hold.json", `{"schema":1,"code":"RESTART_NOT_OBSERVED","since":1,"boot":"` + now + `"}`, true},
		"M04: interrupted installation":  {"pending-go.json", journal(`"phase":"executing","mutationStarted":true,` + none), true},
		"M04: damaged journal":           {"pending-go.json", `{"schema":2`, true},
		"claimed, nothing started":       {"pending-go.json", journal(`"phase":"claiming",` + none), false},
		"finished, not yet delivered":    {"pending-go.json", journal(`"phase":"result","mutationStarted":true,"result":{"id":"12345678-1234-1234-1234-123456789012","state":"installed","message":"x"}`), false},
		"F-03: unknown, not delivered":   {"pending-go.json", journal(`"phase":"result","mutationStarted":true,"result":{"id":"12345678-1234-1234-1234-123456789012","state":"unknown","message":"x"}`), true},
	} {
		dir := t.TempDir()
		if c.file != "" {
			if err := os.WriteFile(filepath.Join(dir, c.file), []byte(c.text), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if held, why := NotSettled(dir, now); held != c.held {
			t.Fatalf("%s: %v %s", name, held, why)
		}
	}
}

func TestVersionsBelongToPackagesOfTheJob(t *testing.T) {
	for want, versions := range map[bool]map[string]string{true: {"KB5000001": "A\nB"}, false: {"KB5000002": "A"}} {
		e, f, o := attempt(t, "windows-update")
		o.Packages, o.Versions = []string{"KB5000001"}, versions
		if err := e.Run(context.Background(), o); (err == nil) != want || (f.installs == 1) != want {
			t.Fatalf("%v: %v", versions, err)
		}
	}
}

// X-03: until native evidence exists, a named WinGet package is tried once.
func TestANamedWinGetPackageIsNotRetried(t *testing.T) {
	for _, c := range []struct {
		packages []string
		want     bool
	}{{[]string{"App.One"}, false}, {[]string{}, true}} {
		for _, inWorker := range []bool{false, true} {
			e, f, o := attempt(t, "winget")
			e.Channel, o.Packages = "winget", c.packages
			if inWorker {
				f.executeResult = &Result{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "busy", RetryDisposition: SafeBusy}
			} else {
				f.ready = Busy
			}
			if err := e.Run(context.Background(), o); err != nil || f.reports[0].Code != "PACKAGE_MANAGER_BUSY" || (f.reports[0].RetryDisposition == SafeBusy) != c.want || holdCode(t, e) != "" {
				t.Fatalf("%v %v: %v %+v", c.packages, inWorker, err, f.reports)
			}
		}
	}
}
