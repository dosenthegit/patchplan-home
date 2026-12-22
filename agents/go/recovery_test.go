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
