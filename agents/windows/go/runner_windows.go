package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/dosenthegit/patchplan-home/agents/windows/job"
)

type worker struct {
	powerShell string
	config     string
	runner     string
}

func (w worker) call(ctx context.Context, operation string, input, output any) error {
	payload, err := json.Marshal(input)
	if err != nil {
		return err
	}
	// 3.3.0 (H-10): the execute worker is never killed on a deadline. Once it may have started an
	// installation it runs to completion; the engine observes it through executor.lock.
	if operation != "execute" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
	}
	command := exec.CommandContext(ctx, w.powerShell, "-NoLogo", "-NoProfile", "-NonInteractive",
		"-File", w.runner, "-Config", w.config, "-GoWorker", operation)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	command.WaitDelay = 5 * time.Second
	command.Stdin = bytes.NewReader(payload)
	data, err := command.Output()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("Windows adapter operation %s timed out", operation)
	}
	if err != nil {
		return fmt.Errorf("Windows adapter operation %s failed: %w", operation, err)
	}
	if err := json.Unmarshal(data, output); err != nil {
		return fmt.Errorf("Windows adapter operation %s returned invalid JSON: %w", operation, err)
	}
	return nil
}

func (w worker) Claim(ctx context.Context, offer job.Offer) (bool, error) {
	var reply struct {
		Accepted *bool
	}
	err := w.call(ctx, "claim", offer, &reply)
	if err != nil {
		return false, err
	}
	if reply.Accepted == nil {
		return false, errors.New("missing reservation confirmation")
	}
	return *reply.Accepted, nil
}

func (w worker) Report(ctx context.Context, result job.Result) error {
	var reply struct {
		OK         bool
		HTTPStatus int
	}
	if err := w.call(ctx, "report", result, &reply); err != nil {
		return err
	}
	if reply.HTTPStatus >= 400 && reply.HTTPStatus <= 599 {
		return &job.DeliveryError{Status: reply.HTTPStatus}
	}
	if !reply.OK {
		return errors.New("missing result confirmation")
	}
	return nil
}

// ExecutorActive reports a running execute worker (it holds executor.lock exclusively for its
// whole life) or a Windows Installer transaction (the documented Global\_MSIExecute mutex).
func (w worker) ExecutorActive() (bool, string) {
	return executorActive(filepath.Dir(w.config))
}

var openMutex = syscall.NewLazyDLL("kernel32.dll").NewProc("OpenMutexW")

func executorActive(dir string) (bool, string) {
	if held, _ := exclusiveHeld(filepath.Join(dir, "executor.lock")); held {
		return true, "execute worker running"
	}
	name, _ := syscall.UTF16PtrFromString(`Global\_MSIExecute`)
	const synchronize = 0x00100000
	if h, _, _ := openMutex.Call(synchronize, 0, uintptr(unsafe.Pointer(name))); h != 0 {
		syscall.CloseHandle(syscall.Handle(h))
		return true, "Windows Installer transaction running"
	}
	// The other channel shares the host: its requested restart would also interrupt this one.
	if other := otherChannel(dir); other != "" {
		if pending, _ := job.RestartPending(other, bootIdentity()); pending {
			return true, "restart requested by the other channel"
		}
	}
	return false, ""
}

// otherChannel is the installed agent directory of the other Windows channel, or "".
func otherChannel(dir string) string {
	for _, name := range []string{"PatchplanHomeAgent - Windows Update", "PatchplanHomeAgent - WinGet System"} {
		other := filepath.Join(filepath.Dir(dir), name)
		if info, err := os.Lstat(other); err == nil && info.IsDir() && !strings.EqualFold(other, filepath.Clean(dir)) {
			return other
		}
	}
	return ""
}

var getTickCount64 = syscall.NewLazyDLL("kernel32.dll").NewProc("GetTickCount64")

// bootIdentity is the Windows boot counter and the monotonic uptime. If the counter cannot be
// read it is left empty; then only an uptime that went back proves a new boot.
func bootIdentity() string {
	id := ""
	if key, err := open(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`, readOnly|syscall.KEY_WOW64_64KEY); err == nil {
		id, _ = value(key, "BootId")
		syscall.RegCloseKey(key)
	}
	if _, err := strconv.ParseUint(id, 10, 32); err != nil {
		id = ""
	}
	tick, _, _ := getTickCount64.Call()
	return fmt.Sprintf("bootid=%s;tick=%d", id, uint64(tick))
}

// exclusiveHeld probes a lock file without disturbing its holder: a sharing violation means
// another process holds it. A free lock is opened and closed again at once.
func exclusiveHeld(path string) (bool, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err == syscall.Errno(32) { // ERROR_SHARING_VIOLATION
		return true, nil
	}
	if err != nil {
		return false, nil // missing lock file: no worker
	}
	syscall.CloseHandle(h)
	return false, nil
}

func (w worker) Execute(ctx context.Context, offer job.Offer) (job.Result, error) {
	var result job.Result
	err := w.call(ctx, "execute", offer, &result)
	return result, err
}

func (w worker) BootID(context.Context) (string, error) {
	return bootIdentity(), nil
}

func (w worker) RequestRestart(ctx context.Context, offer job.Offer) (*job.Result, error) {
	// The restart would interrupt an installation of the other channel. Its journal lock is held
	// until this process ends, so that no installation starts there while the request is made;
	// afterwards the open restart in this journal refuses it (executorActive).
	if other := otherChannel(filepath.Dir(w.config)); other != "" {
		held, _ := exclusiveHeld(filepath.Join(other, "executor.lock"))
		if _, err := lockJournal(other); err != nil || held {
			return &job.Result{State: "action", Code: "PACKAGE_MANAGER_BUSY", Message: "The other Windows channel is working. No restart was requested."}, nil
		}
	}
	var refused *job.Result // null: Windows accepted the request
	err := w.call(ctx, "reboot", offer, &refused)
	return refused, err
}

// Exit codes of --run-job, so Runner.ps1 can continue with inventory instead of failing.
const (
	exitHeld        = 10
	exitStillActive = 11
	exitUndelivered = 12
)

func runJobCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, job.ErrHeld):
		return exitHeld
	case errors.Is(err, job.ErrStillActive):
		return exitStillActive
	case errors.Is(err, job.ErrUndelivered):
		return exitUndelivered
	}
	return 1
}

// lockJournal takes go-job.lock exclusively; the handle is held until the process exits.
func lockJournal(dir string) (syscall.Handle, error) {
	lockPath, err := syscall.UTF16PtrFromString(filepath.Join(dir, "go-job.lock"))
	if err != nil {
		return 0, err
	}
	return syscall.CreateFile(lockPath, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
}

// maintenanceCheck implements --maintenance-check <agent-dir> [--lock-held] for the local
// maintenance tool (exit 0 safe, 3 mutation may be running, 4 agent cycle running, 5 unreadable).
func maintenanceCheck(args []string) int {
	if len(args) < 1 || len(args) > 2 || len(args) == 2 && args[1] != "--lock-held" || !filepath.IsAbs(args[0]) {
		fmt.Fprintln(os.Stderr, "Usage: --maintenance-check <agent-directory> [--lock-held]")
		return 2
	}
	dir := filepath.Clean(args[0])
	if len(args) == 1 {
		lock, err := lockJournal(dir)
		if err != nil {
			fmt.Println(`{"error":"agent cycle running"}`)
			return 4
		}
		defer syscall.CloseHandle(lock)
	}
	code, out := job.MaintenanceCheck(filepath.Join(dir, "pending-go.json"), func() (bool, string) { return executorActive(dir) }, bootIdentity(), time.Now())
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return code
}

func runJob(args []string) error {
	if len(args) != 4 {
		return errors.New("expected PowerShell, runner, configuration and channel")
	}
	adapter := worker{powerShell: args[0], runner: args[1], config: args[2]}
	dir := filepath.Dir(adapter.config)
	lock, err := lockJournal(dir)
	if err != nil {
		return fmt.Errorf("could not lock the Windows job journal: %w", err)
	}
	defer syscall.CloseHandle(lock)
	engine := job.Engine{Server: adapter, Host: adapter, Channel: args[3],
		Journal: filepath.Join(dir, "pending-go.json"), Now: time.Now}
	var offer *job.Offer
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 64*1024)).Decode(&offer); err != nil {
		return err
	}
	return engine.Run(context.Background(), offer)
}
