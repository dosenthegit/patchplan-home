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
