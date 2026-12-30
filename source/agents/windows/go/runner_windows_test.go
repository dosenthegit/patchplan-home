package main

// 3.4.1: the real locks and the real Windows Installer mutex behind "is another installation running".

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/dosenthegit/patchplan-home/agents/windows/job"
)

func hold(t *testing.T, path string) syscall.Handle {
	t.Helper()
	p, _ := syscall.UTF16PtrFromString(path)
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestReadyAsksBothChannelsAndTheInstaller(t *testing.T) {
	root := t.TempDir()
	wu, winget := filepath.Join(root, "PatchplanHomeAgent - Windows Update"), filepath.Join(root, "PatchplanHomeAgent - WinGet System")
	for _, dir := range []string{wu, winget} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	first, second := worker{config: filepath.Join(wu, "runner.json")}, worker{config: filepath.Join(winget, "runner.json")}
	expect := func(what string, w worker, want job.Activity) {
		t.Helper()
		if got, why := w.Ready(); got != want {
			t.Fatalf("%s: %d (%s), want %d", what, got, why, want)
		}
	}
	// The computer itself may be installing something when the test starts.
	for end := time.Now().Add(2 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		if state, _ := first.Ready(); state == job.Idle {
			break
		}
	}
	expect("nothing runs", first, job.Idle)
	for _, path := range []string{filepath.Join(wu, "executor.lock"), filepath.Join(winget, "executor.lock"), filepath.Join(winget, "go-job.lock")} {
		h := hold(t, path)
		expect(path+" held", first, job.Busy)
		if filepath.Base(path) == "executor.lock" {
			expect(path+" held, seen by the other channel", second, job.Busy)
		}
		syscall.CloseHandle(h)
		expect(path+" exists but is free", first, job.Idle)
	}
	// What a 3.3.0 engine and the local maintenance ask: only the lock of their own channel.
	h := hold(t, filepath.Join(winget, "executor.lock"))
	if active, _ := executorActive(winget); !active {
		t.Fatal("a held lock is not seen by its own channel")
	}
	if active, _ := executorActive(wu); active {
		t.Fatal("maintenance of one channel must not wait for its own locks on the other")
	}
	syscall.CloseHandle(h)

	if err := os.Mkdir(filepath.Join(wu, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if held, err := exclusiveHeld(filepath.Join(wu, "sub")); held || err == nil {
		t.Fatal("W-07: what cannot be opened as a lock is not known, and not busy")
	}
	if held, err := exclusiveHeld(filepath.Join(wu, "missing", "executor.lock")); held || err != nil {
		t.Fatal("a missing lock is free", err)
	}

	name, _ := syscall.UTF16PtrFromString(`Global\_MSIExecute`)
	mutex, _, err := syscall.NewLazyDLL("kernel32.dll").NewProc("CreateMutexW").Call(0, 0, uintptr(unsafe.Pointer(name)))
	if mutex == 0 {
		t.Fatal(err)
	}
	expect("W-02: Windows Installer transaction", first, job.Busy)
	expect("W-02: Windows Installer transaction", second, job.Busy)
	syscall.CloseHandle(syscall.Handle(mutex))
	expect("after the transaction", second, job.Idle)

	// W-08: the other channel has asked for a restart that has not happened.
	journal := `{"schema":2,"offer":{"id":"12345678-1234-1234-1234-123456789012","reservation":"0123456789abcdef0123456789abcdef","action":"reboot","packages":[],"excluded":null,"deadline":1},` +
		`"phase":"reboot","boot":"` + bootIdentity() + `","started":1,"result":{"id":"","state":"","message":""},"mutationStarted":true}`
	if err := os.WriteFile(filepath.Join(wu, "pending-go.json"), []byte(journal), 0600); err != nil {
		t.Fatal(err)
	}
	expect("W-08: restart of the other channel", second, job.RestartOpen)
	if err := os.Remove(filepath.Join(wu, "pending-go.json")); err != nil {
		t.Fatal(err)
	}
	expect("after the restart was settled", second, job.Idle)
	if err := os.WriteFile(filepath.Join(wu, "hold.json"), []byte(`{"schema":1,"code":"OUTCOME_UNKNOWN","since":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	expect("M04: hold of the other channel", second, job.Unsettled)
	if err := os.Rename(filepath.Join(wu, "hold.json"), filepath.Join(winget, "hold.json")); err != nil {
		t.Fatal(err)
	}
	expect("X-07: and in the other direction", first, job.Unsettled)
	if err := os.WriteFile(filepath.Join(winget, "hold.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	expect("X-07: hold that cannot be read", first, job.Unsettled)
	if err := os.Rename(filepath.Join(winget, "hold.json"), filepath.Join(wu, "hold.json")); err != nil {
		t.Fatal(err)
	}
	if active, why := executorActive(winget); active {
		t.Fatal("M04: a hold of the other channel is no running installation", why)
	}
}
