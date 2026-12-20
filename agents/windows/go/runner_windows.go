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
	return false, ""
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

func (w worker) BootID(ctx context.Context) (string, error) {
	var boot string
	err := w.call(ctx, "boot", nil, &boot)
	return boot, err
}

func (w worker) RequestRestart(ctx context.Context) error {
	var requested bool
	if err := w.call(ctx, "reboot", nil, &requested); err != nil {
		return err
	}
	if !requested {
		return errors.New("Windows rejected the restart request")
	}
	return nil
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
	code, out := job.MaintenanceCheck(filepath.Join(dir, "pending-go.json"), func() (bool, string) { return executorActive(dir) }, time.Now())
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
