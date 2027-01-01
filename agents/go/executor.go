package main

// Privileged package executor (Home 3.3.0, P0-B: N-01, H-10, N-03).
//
// The polling agent keeps its systemd hardening (ProtectKernelModules, ProtectKernelTunables,
// ProtectControlGroups, NoNewPrivileges, PrivateTmp). Those restrictions are inherited by
// apt/dpkg/rpm maintainer scripts and make /usr/lib/modules inaccessible and /proc/sys and
// /sys read-only, which breaks kernel and initramfs updates. Package transactions therefore run
// in a separate executor:
//
//   * systemd: a transient service "patchplan-home-exec-<job-id>.service" started with
//     systemd-run, without those Protect* settings, with KillMode=process and infinite start and
//     stop timeouts, so neither a deadline nor "systemctl stop" kills a running transaction.
//   * OpenRC and others: a detached process in its own session.
//
// The executor takes no command line from the server. It receives only a job ID, reads the
// local root-owned journal, re-validates the job against local configuration and Guard
// (non-consuming checks), runs the fixed argv built by applyUpdates and writes its result to
// executor-result.json. It holds executor.lock (close-on-exec, so package-manager children do
// not inherit it) for its whole life. The agent never reads executor pipes.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const agentExecutable = "/usr/local/lib/patchplan-home-agent-go/patchplan-agent"

var unitPattern = `^patchplan-home-exec-[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}\.service$`

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func executorUnit(id string) string { return "patchplan-home-exec-" + id + ".service" }

func systemdAvailable() bool {
	st, err := os.Stat("/run/systemd/system")
	return err == nil && st.IsDir()
}

func systemdUnitActive(unit string) bool {
	if !strings.HasPrefix(unit, "patchplan-home-exec-") {
		return false
	}
	out, err := runCommand([]string{"systemctl", "show", "-p", "ActiveState", "--value", unit}, 15*time.Second)
	if err != nil {
		return true // cannot prove it is inactive
	}
	switch strings.TrimSpace(out) {
	case "inactive", "failed", "":
		return false
	}
	return true
}

// launchExecutor starts the executor for job id. It returns the systemd unit name ("" for a
// detached process). An error means the executor was not started.
var launchExecutor = func(id string) (string, error) {
	if !uuidPattern.MatchString(id) {
		return "", errors.New("invalid job ID")
	}
	if systemdAvailable() {
		unit := executorUnit(id)
		_, err := runCommand(executorRunArgs(unit, id), 60*time.Second)
		return unit, err
	}
	logFile, err := os.OpenFile(statePath(stateDir, "executor.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return "", err
	}
	defer logFile.Close()
	exe, err := trustedCommand(agentExecutable)
	if err != nil {
		return "", err
	}
	cmd := exec.Command(exe, "--execute", id)
	cmd.Dir = "/"
	cmd.Env = agentChildEnvironment()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	return "", cmd.Process.Release()
}

func executorRunArgs(unit, id string) []string {
	return []string{"systemd-run", "--unit=" + unit, "--description=Patchplan Home package executor",
		"--service-type=exec", "--collect", "--quiet",
		"--property=KillMode=process", "--property=TimeoutStartSec=infinity", "--property=TimeoutStopSec=infinity",
		"--property=UMask=0077", "--setenv=LC_ALL=C",
		agentExecutable, "--execute", id}
}

// runExecutor implements "patchplan-agent --execute <job-id>".
func runExecutor(id string) int {
	signal.Ignore(syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT) // never abandon a transaction on stop
	syscall.Umask(0077)
	if os.Geteuid() != 0 || !uuidPattern.MatchString(id) {
		return 1
	}
	lock, err := os.OpenFile(statePath(stateDir, "executor.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		fmt.Fprintln(os.Stderr, "Patchplan executor: another executor is running")
		return 1
	}
	defer lock.Close()
	r := executeJob(stateDir, id)
	b, err := jsonMarshal(executorResult{ID: id, Result: r})
	if err == nil {
		err = writeAtomic(statePath(stateDir, "executor-result.json"), b)
	}
	if err != nil {
		// The agent will see no result and an inactive executor: unknown plus a persistent hold.
		fmt.Fprintln(os.Stderr, "Patchplan executor: could not record result:", safeError(err))
		return 1
	}
	return 0
}

// executeJob re-validates the journaled job locally and runs it.
func executeJob(dir, id string) result {
	entry, err := loadJournal(statePath(dir, "pending.json"))
	if err != nil || entry == nil || entry.ID != id || entry.Phase != "executing" || !entry.MutationStarted || entry.Job == nil || entry.Job.Action != "linux" {
		return result{State: "action", Code: "LOCAL_POLICY_DENIED", Message: "The executor found no matching admitted job."}
	}
	// The journal says "mutation started" since before this process existed. That is true only for the
	// package manager, which applyUpdates starts after its own last look.
	if r := startRefusal(*entry.Job); r != nil {
		return *r
	}
	return applyUpdates(*entry.Job)
}

// startDenial asks again for everything on this host that allowed the job: the start window of the job, the
// settings of the agent, Guard's policy, rights and integrity check, and Guard's maintenance hours. It asks for
// no admission: that was consumed before the journal said executing. Any doubt is a denial.
var startDenial = func(j job) string {
	cfg, err := readConfig(configPath)
	if err != nil {
		return "LOCAL_POLICY_DENIED"
	}
	if code := cfg.localDenial(j, time.Now().UnixMilli()); code != "" {
		return code
	}
	if code := guardRefusal(cfg, j); code != "" {
		return code
	}
	// Guard has just accepted this file and its protection. Its status does not say whether the hours are open.
	b, err := os.ReadFile(guardPolicy)
	if err != nil {
		return "GUARD_POLICY_INVALID"
	}
	return hoursDenial(b, time.Now())
}

var guardPolicy = "/etc/patchplan-home-guard/linux.json"

// hoursDenial applies startUTC and endUTC (minutes of the UTC day) as Guard does.
func hoursDenial(policy []byte, now time.Time) string {
	var hours struct {
		Start *int `json:"startUTC"`
		End   *int `json:"endUTC"`
	}
	if tolerantDecode(policy, &hours, 524288) != nil || hours.Start == nil || hours.End == nil {
		return "GUARD_POLICY_INVALID"
	}
	if m := now.UTC().Hour()*60 + now.UTC().Minute(); m < *hours.Start || m >= *hours.End {
		return "OUTSIDE_MAINTENANCE_WINDOW"
	}
	return ""
}

// startRefusal is nil when the job may change this host now.
func startRefusal(j job) *result {
	if code := startDenial(j); code != "" {
		return &result{State: "action", Code: code, Message: "Refused right before the start: " + code + ". Nothing was started."}
	}
	if r := refusalFor(j); r != nil {
		return r
	}
	if time.Now().UnixMilli() >= j.Deadline { // the questions above take time too
		return &result{State: "action", Code: "START_WINDOW_EXPIRED", Message: "The start window expired before the package operation could start. Nothing was started."}
	}
	return nil
}

// startTransaction takes the last look and starts the package manager. Until here only indexes were read, which
// can take minutes. "changed" is asked last: what the command was checked against may be another by now. Once runPackageManager has been called nothing is ever "safely busy", whatever it returns,
// and nothing here ends it: a deadline that passes then has no effect.
func startTransaction(j job, args []string, extra map[string]string, changed func() *result) (string, *exec.ExitError, bool, error, *result) {
	if r := startRefusal(j); r != nil {
		return "", nil, false, nil, r
	}
	if r := changed(); r != nil {
		return "", nil, false, nil, r
	}
	text, exit, started, err := runPackageManager(args, extra)
	return text, exit, started, err, nil
}

// runPackageManager runs a package transaction without any kill deadline. Output is bounded;
// once the direct child exits, descendants that still hold the pipes get WaitDelay, after which
// the pipes are closed. started reports whether the process was started at all.
func runPackageManager(args []string, extra map[string]string) (text string, exit *exec.ExitError, started bool, err error) {
	if !authorizedCommand(args) {
		return "", nil, false, errors.New("command rejected by the local agent allowlist")
	}
	executable, err := trustedCommand(args[0])
	if err != nil {
		return "", nil, false, err
	}
	for key, value := range extra {
		if key != "ZYPP_CONF" || args[0] != "zypper" || !strings.HasPrefix(value, "/tmp/patchplan-zypper-locks-") {
			return "", nil, false, errors.New("command environment rejected")
		}
	}
	cmd := exec.Command(executable, args[1:]...)
	cmd.Args[0] = args[0]
	cmd.Dir = "/"
	cmd.Env = packageEnvironment(extra)
	output := boundedCommandOutput{limit: commandOutputLimit}
	cmd.Stdout, cmd.Stderr = &output, &output
	runErr, started := runBounded(cmd)
	if !started {
		return "", nil, false, runErr
	}
	text = strings.TrimRight(output.String(), "\r\n")
	if output.overflow {
		text = "[output truncated at 32 MiB]\n" + text
	}
	if errors.As(runErr, &exit) {
		return text, exit, true, nil
	}
	if errors.Is(runErr, exec.ErrWaitDelay) {
		// The package manager exited with status 0; a detached descendant kept the pipe open.
		return text + "\n[detached processes kept the output open]", nil, true, nil
	}
	return text, nil, true, runErr
}

var waitDelay = 30 * time.Second

// runBounded starts cmd and waits for it without a deadline. After the direct child exits,
// descendants holding the output pipes get waitDelay before the pipes are closed, so a detached
// process can never block the executor forever.
func runBounded(cmd *exec.Cmd) (error, bool) {
	cmd.WaitDelay = waitDelay
	if err := cmd.Start(); err != nil {
		return err, false
	}
	return cmd.Wait(), true
}

// failureState decides the result state after the package manager exited abnormally.
func failureState(runErr bool, changed, signalled, busy, consistent bool) string {
	if !runErr && !changed && !signalled && !busy && consistent {
		return "failed"
	}
	return "unknown"
}

func packageEnvironment(extra map[string]string) []string {
	environment := map[string]string{}
	for _, entry := range agentChildEnvironment() {
		if key, value, ok := strings.Cut(entry, "="); ok {
			environment[key] = value
		}
	}
	environment["HOME"] = "/root"
	environment["LC_ALL"] = "C"
	environment["DEBIAN_FRONTEND"] = "noninteractive"
	for key, value := range extra {
		environment[key] = value
	}
	out := make([]string, 0, len(environment))
	for key, value := range environment {
		out = append(out, key+"="+value)
	}
	return out
}

// packageStateConsistent runs a read-only package database check after a failed transaction.
// Only an explicitly clean check lets a failure be reported as "failed" instead of "unknown".
var packageStateConsistent = func(manager string) bool {
	switch manager {
	case "apt-get":
		out, err := runCommand([]string{"dpkg", "--audit"}, 5*time.Minute)
		return err == nil && strings.TrimSpace(out) == ""
	case "dnf", "dnf5", "zypper":
		_, err := runCommand([]string{"rpm", "-qa", "--quiet"}, 5*time.Minute)
		return err == nil
	case "apk":
		_, err := runCommand([]string{"apk", "info", "-e", "apk-tools"}, 2*time.Minute)
		return err == nil
	}
	return false
}

// releaseHold implements "patchplan-agent --release-hold <code> [--package-state-repaired]".
// It is a local root action. The server cannot invoke it.
func releaseHold(dir string, args []string) int {
	h, _ := readHold(dir)
	if h == nil {
		fmt.Println("No local mutation hold is present.")
		return 0
	}
	if len(args) < 1 || args[0] != h.Code {
		fmt.Fprintf(os.Stderr, "Refused: confirm the current hold code. Current hold: %s (job %s, since %s)\n", h.Code, h.Job, time.UnixMilli(h.Since).UTC().Format(time.RFC3339))
		return 3
	}
	repaired := len(args) == 2 && args[1] == "--package-state-repaired"
	if len(args) > 2 || len(args) == 2 && !repaired {
		return 3
	}
	if locked, _ := lockedPaths([]string{statePath(dir, "executor.lock")}); locked[statePath(dir, "executor.lock")] {
		fmt.Fprintln(os.Stderr, "Refused: the Patchplan executor is still running.")
		return 4
	}
	if entry, err := loadJournal(statePath(dir, "pending.json")); err == nil && entry != nil && entry.Executor != "" && unitActive(entry.Executor) {
		fmt.Fprintln(os.Stderr, "Refused: the executor unit is still active.")
		return 4
	}
	if busy, why := pmBusy(); busy {
		fmt.Fprintln(os.Stderr, "Refused: a package operation is active ("+why+"). Wait for it to finish; do not kill it.")
		return 4
	}
	manager := detectManager()
	if !packageStateConsistent(manager) && !repaired {
		fmt.Fprintln(os.Stderr, "Refused: the package database check did not pass. Repair it manually (for example dpkg --configure -a), verify, then run again with --package-state-repaired.")
		return 5
	}
	if h.Code == holdRestart && systemdAvailable() {
		if _, err := runCommand([]string{"shutdown", "-c"}, 30*time.Second); err != nil {
			fmt.Fprintln(os.Stderr, "Refused: the waiting restart could not be cancelled; restart the host instead:", safeError(err))
			return 4
		}
	}
	archive := statePath(dir, fmt.Sprintf("hold-released-%d.json", time.Now().UnixNano()))
	if err := os.Rename(statePath(dir, "hold.json"), archive); err != nil {
		fmt.Fprintln(os.Stderr, "Could not release hold:", safeError(err))
		return 1
	}
	_ = syncDir(dir)
	fmt.Printf("Local mutation hold %s released by local administrator. Record kept in %s.\n", h.Code, filepath.Base(archive))
	return 0
}

// Exit codes of --maintenance-check, used by the local maintenance tools (repair, upgrade,
// uninstall) so that they apply the agent's own journal and activity rules instead of a copy.
const (
	maintSafe        = 0 // no package or restart operation of this agent is running
	maintActive      = 3 // a mutation may be running: wait, never kill
	maintLockBusy    = 4 // the agent is running a cycle right now
	maintInvalidJob  = 5 // the journal is unreadable: local review required, nothing is removed
	maintUsageFailed = 2
)

// maintenanceCheck reports whether local maintenance may proceed. With lockHeld the caller
// (a root-only local tool) already holds the agent state lock, so new jobs cannot be claimed
// while it works; otherwise the check takes the lock itself and releases it on return.
// It never changes the journal, the hold or any result file.
func maintenanceCheck(dir string, lockHeld bool) int {
	out := map[string]any{"journal": "none", "mutationActive": false}
	defer func() { b, _ := json.Marshal(out); fmt.Println(string(b)) }()
	if !lockHeld {
		lock, err := os.OpenFile(statePath(dir, "lock"), os.O_RDWR|syscall.O_NOFOLLOW, 0)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return maintSafe
			}
			out["error"] = "state lock unavailable"
			return maintUsageFailed
		}
		defer lock.Close()
		if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			out["error"] = "agent cycle running"
			return maintLockBusy
		}
	}
	if h, err := readHold(dir); err != nil {
		out["error"] = "hold unreadable"
		return maintInvalidJob
	} else if h != nil {
		out["hold"] = h.Code
	}
	entry, err := loadJournal(statePath(dir, "pending.json"))
	if err != nil {
		out["error"] = "invalid job journal"
		return maintInvalidJob
	}
	if entry != nil {
		out["journal"] = entry.Phase
		out["job"] = entry.ID
		if entry.Phase == "executing" {
			if active, why := executorActive(dir, *entry); active {
				out["mutationActive"] = true
				out["reason"] = why
				return maintActive
			}
		}
	}
	// The host may go down at any moment: no upgrade, repair or removal starts now. Time does not
	// end that; a new boot or the local administrator who releases the hold does.
	requested := entry != nil && entry.Phase == "reboot" && !bootChanged(entry.Boot, bootID())
	if h, _ := readHold(dir); requested || h != nil && h.Code == holdRestart && !bootChanged(h.Boot, bootID()) {
		out["mutationActive"] = true
		out["reason"] = "a requested restart may still happen; restart the host, or release the hold if it was not carried out"
		return maintActive
	}
	if executorLockHeld(dir) {
		out["mutationActive"] = true
		out["reason"] = "executor running"
		return maintActive
	}
	return maintSafe
}
