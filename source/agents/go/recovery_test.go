package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestHomeJournalRecovery(t *testing.T) {
	for _, phase := range []string{"result", "executing", "reboot"} {
		t.Run(phase, func(t *testing.T) {
			id := "12345678-1234-1234-1234-123456789012"
			dir := t.TempDir()
			path := filepath.Join(dir, "pending.json")
			e := journal{Schema: journalSchema, MutationStarted: phase != "result", ID: id, Phase: phase, Job: &job{ID: id, Action: "linux"}, Started: time.Now().Unix() - 700}
			expected := "unknown"
			if phase == "result" {
				expected = "action"
				e.Result = result{State: expected, Message: "private", Code: "GUARD_JSON_INVALID", PackageOutput: "private"}
			}
			if phase == "reboot" {
				e.Job.Action = "reboot"
				e.Boot = bootID()
			}
			if err := saveJournal(path, e); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var p map[string]any
				if r.URL.Path != "/api/runner/report" || r.Method != "POST" || json.NewDecoder(r.Body).Decode(&p) != nil || p["id"] != id || p["state"] != expected || p["packageOutput"] != "" || p["message"] == "private" {
					t.Errorf("unexpected request %s %v", r.URL.Path, p)
				}
				if phase == "result" && p["code"] != "GUARD_JSON_INVALID" {
					t.Error("lost code")
				}
				if _, err := os.Stat(path); err != nil {
					t.Error("journal removed before ACK")
				}
				if calls.Add(1) == 1 {
					w.Write([]byte(`{"ok":false}`))
					return
				}
				w.Write([]byte(`{"ok":true}`))
			}))
			defer srv.Close()
			a := agent{cfg: config{URL: srv.URL}, client: srv.Client()}
			if err := a.resume(path, e); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 2 {
				t.Fatal("expected only two reports")
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("pending after ACK")
			}
			b, err := os.ReadFile(filepath.Join(dir, "last-result.json"))
			var saved journal
			if err != nil || json.Unmarshal(b, &saved) != nil || saved.ID != id || saved.Phase != "result" || saved.Result.State != expected {
				t.Fatal("invalid protected archive")
			}
		})
	}
}

// G5: a restart that was not observed in time may still come. Until a new boot or a local release
// the host takes no job and no local maintenance starts, however long ago it was requested.
func TestUnobservedRestartHoldsHost(t *testing.T) {
	stubActivity(t, false, false, false)
	dir := t.TempDir()
	reboot := journal{Schema: journalSchema, MutationStarted: true, ID: testID, Phase: "reboot", Boot: bootID(), Job: &job{ID: testID, Action: "reboot"}}
	for _, age := range []int64{0, 400, 100000, -3600} {
		reboot.Started = time.Now().Unix() - age
		journalAt(t, dir, reboot)
		if code := maintenanceCheck(dir, true); code != maintActive {
			t.Fatalf("maintenance %d s after the restart request: %d", age, code)
		}
	}
	reboot.Boot = "another-boot"
	journalAt(t, dir, reboot)
	if code := maintenanceCheck(dir, true); code != maintSafe {
		t.Fatalf("maintenance after the restart: %d", code)
	}
	os.Remove(filepath.Join(dir, "pending.json"))

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"ok":true}`)) }))
	defer srv.Close()
	a := agent{cfg: config{URL: srv.URL}, client: srv.Client()}
	reboot.Boot, reboot.Started = bootID(), time.Now().Unix()-700
	path := journalAt(t, dir, reboot)
	if err := a.resume(path, reboot); err != nil {
		t.Fatal(err)
	}
	if h, _ := readHold(dir); h == nil || h.Code != holdRestart || h.Boot != bootID() {
		t.Fatalf("hold after an unobserved restart: %+v", h)
	}
	if code := maintenanceCheck(dir, true); code != maintActive {
		t.Fatalf("maintenance while the restart may still happen: %d", code)
	}
	if s, err := a.recoverState(path); err != nil || s.persistent == nil {
		t.Fatalf("the hold was lifted without a new boot: %+v %v", s, err)
	}
	os.Remove(filepath.Join(dir, "hold.json"))
	if err := saveHold(dir, hold{Schema: 1, Code: holdRestart, Since: 1, Job: testID, Boot: "another-boot"}); err != nil {
		t.Fatal(err)
	}
	if code := maintenanceCheck(dir, true); code != maintSafe {
		t.Fatalf("maintenance after the late restart: %d", code)
	}
	if s, err := a.recoverState(path); err != nil || s.persistent != nil {
		t.Fatalf("the hold remains after the late restart: %+v %v", s, err)
	}
}

// blocked makes the next replacement of a state file fail, as a stop just before it would leave it.
func blocked(t *testing.T, path string, work func()) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(path)
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	work()
	_ = os.RemoveAll(path)
	if err := os.WriteFile(path, before, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A stop between the hold and the result of an unknown outcome never leaves an open host.
func TestHoldIsWrittenBeforeUnknownResult(t *testing.T) {
	stubActivity(t, false, false, false)
	delivered := func() *agent { return testAgent(t, &fakeServer{}) }
	restart := journal{Schema: journalSchema, MutationStarted: true, ID: testID, Phase: "reboot", Boot: bootID(), Started: time.Now().Unix() - 700, Job: &job{ID: testID, Action: "reboot"}}
	install := journal{Schema: journalSchema, MutationStarted: true, ID: testID, Phase: "executing", Started: time.Now().Unix() - 700, Job: &job{ID: testID, Action: "linux", Packages: []string{"curl"}}}
	for code, e := range map[string]journal{holdRestart: restart, holdOutcomeUnknown: install} {
		dir := t.TempDir()
		path := journalAt(t, dir, e)
		blocked(t, path, func() {
			if err := delivered().resume(path, e); err == nil {
				t.Fatal("the result was not written, but the job ended")
			}
		})
		if h, _ := readHold(dir); h == nil || h.Code != code || h.Boot != e.Boot {
			t.Fatalf("%s: hold after the stop: %+v", code, h)
		}
		if got := maintenanceCheck(dir, true); (got == maintActive) != (code == holdRestart) {
			t.Fatalf("%s: maintenance after the stop: %d", code, got)
		}
		// The next cycle ends the job; the host stays closed.
		if s, err := delivered().recoverState(path); err != nil || s.persistent == nil || s.persistent.Code != code {
			t.Fatalf("%s: next cycle: %+v %v", code, s, err)
		}
	}
	// The restart came during the stop: verified, and nothing is left to decide.
	dir := t.TempDir()
	path := journalAt(t, dir, restart)
	blocked(t, path, func() { _ = delivered().resume(path, restart) })
	restart.Boot = "another-boot"
	journalAt(t, dir, restart)
	h, _ := readHold(dir)
	h.Boot = "another-boot"
	_ = os.Remove(filepath.Join(dir, "hold.json"))
	_ = saveHold(dir, *h)
	if s, err := delivered().recoverState(path); err != nil || s.persistent != nil {
		t.Fatalf("restart after the stop: %+v %v", s, err)
	}
}

// Delivery never sets a hold: one that the administrator released stays released.
func TestReleasedHoldStaysReleasedWhileResultWaits(t *testing.T) {
	stubActivity(t, false, false, false)
	dir := t.TempDir()
	path := filepath.Join(dir, "pending.json")
	e := journal{Schema: journalSchema, MutationStarted: true, ID: testID, Boot: bootID(), Job: &job{ID: testID, Action: "reboot"}, Result: result{State: "unknown", Code: holdRestart, Message: "x"}}
	if err := saveResult(path, &e); err != nil {
		t.Fatal(err)
	}
	if code := maintenanceCheck(dir, true); code != maintActive {
		t.Fatalf("before the release: %d", code)
	}
	if code := releaseHold(dir, []string{holdRestart, "--package-state-repaired"}); code != 0 {
		t.Fatalf("release while the result waits: %d", code)
	}
	if s, err := testAgent(t, &fakeServer{statuses: []int{401}}).recoverState(path); err != nil || s.persistent != nil || !s.undelivered {
		t.Fatalf("the hold came back: %+v %v", s, err)
	}
	if code := maintenanceCheck(dir, true); code != maintSafe {
		t.Fatalf("after the release: %d", code)
	}
}
