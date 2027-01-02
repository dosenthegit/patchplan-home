package main

// One package job on this host, from the order to the result (3.5.0). Every job goes the same way:
//
//	choosePackages  what the order means here and now, from a fresh inventory of this host
//	transaction     the one command for the package manager of this host, with the exceptions of the order
//	apkPlan         only APK: what that very command would do (latest.go)
//	startTransaction the last look, and the start (executor.go)
//	describe        what the installed packages say afterwards
//
// Nothing before the start changes a package, and nothing after it starts a second command.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
)

func stop(code, message string) *result {
	return &result{State: "action", Code: code, Message: message}
}
func broken(message string) *result { return &result{State: "failed", Message: message} }

// selection is an order as this host understands it. "names" are the packages still to be updated, "versions" the
// version that each of them should have afterwards. Without versions nothing is known about them beforehand.
type selection struct {
	names    []string
	versions map[string]string
	offers   []update
	outcomes []outcome
}

// choosePackages decides what a job of named packages is for. All of them have to be possible, or none is started.
func choosePackages(manager string, o job) (selection, *result) {
	s := selection{names: o.Packages, versions: o.Versions}
	if len(o.Versions) > 0 {
		if !bindsVersions(manager) {
			return s, stop("CANDIDATE_UNCLEAR", "The package manager of this host cannot be told to install only one version of a package. Nothing was started.")
		}
		for _, n := range o.Packages {
			if o.Versions[n] == "" || slices.Contains(o.Excluded, n) {
				return s, stop("CANDIDATE_UNCLEAR", "The job does not say which version of every package it is for, or it excludes one of them. Nothing was started.")
			}
		}
	}
	if len(o.Packages) == 0 {
		return s, nil
	}
	snap, err := collectInventoryAsScanUser()
	s.offers = snap.Updates
	if o.Intent == "latest" {
		if err != nil || snap.UpdateState != "ok" || snap.Truncated {
			return s, busyOr(o, stop("PACKAGE_STATUS_UNKNOWN", "This host could not complete an inventory, so nothing was started."))
		}
		// From here on it is the job for the versions that this host has just found itself.
		var refused *result
		s.versions, s.outcomes, refused = chooseLatest(manager, snap, o)
		s.names = slices.DeleteFunc(slices.Clone(o.Packages), func(n string) bool { return s.versions[n] == "" })
		return s, refused
	}
	if err != nil || snap.UpdateState != "ok" {
		return s, busyOr(o, stop("", "Local update inventory unavailable."))
	}
	for _, n := range o.Packages {
		if !slices.ContainsFunc(snap.Updates, func(u update) bool {
			return (u.ID == n || u.Name == n) && u.Candidate != "" && u.Candidate != u.Current
		}) {
			return s, stop("", "No matching local update offer.")
		}
	}
	if !sameSources(snap.Updates, o.Sources) {
		return s, stop("SOURCE_CHANGED", "The offered version no longer comes from the approved source. Nothing was started.")
	}
	if !offersExactly(snap.Updates, o.Versions) {
		return s, stop("CANDIDATE_CHANGED", "This host no longer offers the versions that the job is for. Nothing was started.")
	}
	return s, nil
}

func applyUpdates(offered job) result {
	excluded := offered.Excluded
	if offered.Packages == nil || len(offered.Packages) > 50 || len(excluded) > 2500 {
		return *broken("The server sent too many package names.")
	}
	for _, n := range slices.Concat(offered.Packages, excluded) {
		if !safePatchPackage(n) {
			return *broken("The server sent an invalid or ambiguous package name.")
		}
	}
	manager := managerName()
	s, refused := choosePackages(manager, offered)
	if refused != nil {
		return *refused
	}
	if manager == "" {
		return *broken("This Linux distribution or package manager is unsupported.")
	}
	if len(offered.Packages) > 0 && len(s.names) == 0 {
		return *stop("CANDIDATE_UNCLEAR", "Nothing is left of the selected packages. Nothing was started.") // never a job for everything
	}
	before, err := installedVersions(manager)
	if err != nil || len(before) == 0 {
		return *broken("Could not read the installed package database.")
	}
	var missing []string
	for _, n := range s.names {
		if before[n] == "" && !slices.ContainsFunc(sortedKeys(before), func(have string) bool { return packageBase(manager, have) == n }) {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		return *stop("", "Packages are not installed or could not be identified: "+strings.Join(missing, ", "))
	}
	// A job of named packages installs from the indexes that the inventory above has just refreshed and compared with
	// the job: another refresh could bring other versions. DNF refreshes them in the transaction itself.
	names, bound := s.names, len(s.versions) > 0 && bindsVersions(manager)
	if bound {
		if names = exactArgs(manager, s.offers, before, names, s.versions); names == nil {
			return *stop("CANDIDATE_UNCLEAR", "A package of the job cannot be named with its exact version. Nothing was started.")
		}
	} else if len(offered.Packages) == 0 && manager != "dnf" && manager != "dnf5" {
		if out, err := refreshIndexes(manager); err != nil {
			failed := broken("The package indexes could not be refreshed: " + safeError(err))
			failed.PackageOutput = packageLog(out)
			return *busyOr(offered, failed)
		}
	}
	args, env, temporary, refused := transaction(manager, names, bound, excluded, before)
	if temporary != "" {
		defer os.RemoveAll(temporary)
	}
	if refused != nil {
		return *refused
	}
	world, changed := "", func() *result { return nil }
	if manager == "apk" {
		world = worldFile()
		if len(s.versions) > 0 || len(excluded) > 0 {
			inputs := apkInputs()
			if refused := apkPlan(offered, args, s.versions, before, s.outcomes); refused != nil {
				return *refused
			}
			if world == unreadableWorld {
				return *stop("PLAN_NOT_USABLE", "/etc/apk/world cannot be read. Nothing was started.")
			}
			// APK takes no version and no exception that it always keeps, so the plan is the only thing that binds the job.
			changed = func() *result {
				if inputs == apkInputs() {
					return nil
				}
				return stop("CANDIDATE_CHANGED", "The package index, the installed packages or the settings of APK have changed since it was asked for its plan. Nothing was started.")
			}
		}
	}
	// No deadline kill once the transaction starts (H-10, N-03). Status rules: a failure before the package manager
	// started is "failed"; a non-zero exit is "failed" only when installed versions are unchanged, the exit was not a
	// signal, no package operation is still active and the read-only database check passes; anything else after start
	// is "unknown".
	commandOutput, exit, started, runErr, refused := startTransaction(offered, args, env, changed)
	if refused != nil {
		return *refused
	}
	output := packageLog(commandOutput)
	fmt.Fprintln(os.Stderr, "Patchplan package manager output:\n"+output)
	if !started {
		return result{State: "failed", Code: "PACKAGE_MANAGER_FAILED", Message: "The package manager could not be started: " + safeError(runErr)}
	}
	restart := exit != nil && manager == "zypper" && exit.ExitCode() == 102 // done, and a restart is needed
	after, readErr := installedVersions(manager)
	unknown := func(message string) result {
		return result{State: "unknown", Code: "OUTCOME_UNKNOWN", Message: message, PackageOutput: output, Reboot: rebootRequired(manager)}
	}
	if (exit != nil || runErr != nil) && !restart {
		changed := readErr != nil || !sameVersions(before, after) || manager == "apk" && world != worldFile()
		signalled := exit != nil && exit.ProcessState != nil && exit.ProcessState.Sys().(syscall.WaitStatus).Signaled()
		busy, _ := pmBusy()
		if failureState(runErr != nil, changed, signalled, busy, packageStateConsistent(manager)) == "failed" {
			return result{State: "failed", Code: "PACKAGE_MANAGER_FAILED", Message: fmt.Sprintf("The package manager exited with status %d without changing installed packages.", exit.ExitCode()), PackageOutput: output}
		}
		return unknown("The package operation ended abnormally after it may have changed the system. Verify package status on the host.")
	}
	if readErr != nil {
		return unknown("Updates ran, but installed package versions could not be re-read.")
	}
	r := describe(manager, offered, s, before, after)
	r.PackageOutput, r.Reboot = output, r.Reboot || restart || rebootRequired(manager)
	if manager == "apk" && world != worldFile() {
		r.State, r.Code, r.Message = "action", "LOCAL_POLICY_CHANGED", "The package manager has run, but /etc/apk/world is not what it was."
	}
	return r
}

// transaction is the one command that changes packages, with what it needs to leave the exceptions alone. Each
// package manager gets them in its own way. "temporary" is a file or folder that is removed after the job.
func transaction(manager string, names []string, bound bool, excluded []string, installed map[string]string) (args []string, env map[string]string, temporary string, refused *result) {
	env = map[string]string{}
	switch manager {
	case "apt-get":
		args = []string{"apt-get"}
		if len(excluded) > 0 {
			if temporary, refused = aptPins(excluded); refused != nil {
				return
			}
			args = append(args, "-o", "Dir::Etc::preferences="+temporary)
		}
		args = append(args, "-y", "-o", "Dpkg::Options::=--force-confold", "--no-remove")
		if bound {
			args = append(args, aptFresh...)
		}
		if len(names) == 0 {
			args = append(args, "upgrade")
		} else {
			args = append(append(args, "--only-upgrade", "install", "--"), names...)
		}
	case "apk":
		args = []string{"apk", "upgrade"}
		if len(names) > 0 {
			args = append(append(args, "--"), names...)
		} else if len(excluded) > 0 {
			// Without names APK would update itself first, outside of its own simulation. It refuses the whole command
			// for an exception that it does not know; the plan covers those.
			args = append(args, "--no-self-upgrade")
			if ignored := slices.DeleteFunc(slices.Clone(excluded), func(n string) bool { return installed[n] == "" }); len(ignored) > 0 {
				sort.Strings(ignored)
				args = append(append(args, "--ignore", "--"), slices.Compact(ignored)...)
			}
		}
	case "dnf", "dnf5":
		args = []string{manager}
		for _, n := range excluded {
			args = append(args, "--exclude="+n)
		}
		args = append(append(args, "-y", "--refresh", "upgrade"), names...)
	case "zypper":
		if len(excluded) > 0 {
			if env["ZYPP_CONF"], temporary, refused = zypperLocks(excluded, installed); refused != nil {
				return
			}
		}
		args = []string{"zypper", "--non-interactive", "--no-refresh"}
		if bound {
			args = append(args, "install", "--name", "--")
		} else {
			args = append(args, "update")
		}
		args = append(args, names...)
	}
	return
}

// aptPins writes the preferences of the host and one pin for every exception.
func aptPins(excluded []string) (string, *result) {
	f, err := os.CreateTemp("/tmp", "patchplan-apt-pins-")
	if err != nil {
		return "", broken("Could not create temporary APT preferences.")
	}
	_ = f.Chmod(0600)
	var text strings.Builder
	for _, n := range excluded {
		fmt.Fprintf(&text, "\nPackage: %s\nPin: version *\nPin-Priority: -1\n", n)
	}
	original, err := os.ReadFile("/etc/apt/preferences")
	_, writeErr := f.WriteString(text.String() + "\n" + string(original))
	closeErr := f.Close()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return f.Name(), broken("Could not read existing APT preferences.")
	}
	if writeErr != nil || closeErr != nil {
		return f.Name(), broken("Could not write temporary APT preferences.")
	}
	return f.Name(), nil
}

// zypperLocks writes the locks of the host and one for every exception, and a configuration that names them.
func zypperLocks(excluded []string, installed map[string]string) (string, string, *result) {
	folder, err := os.MkdirTemp("/tmp", "patchplan-zypper-locks-")
	if err != nil {
		return "", "", broken("Could not create isolated Zypper lock state.")
	}
	configured, err := os.ReadFile("/etc/zypp/zypp.conf")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", folder, stop("", "Could not read the system Zypper configuration.")
	}
	original := zypperSetting(string(configured), "locksfile.path")
	if original == "" {
		original = "/etc/zypp/locks"
	}
	if !filepath.IsAbs(original) || strings.Contains(original, "{") {
		return "", folder, stop("", "The Zypper locks path cannot be resolved safely; exceptions were not applied.")
	}
	existing, err := os.ReadFile(original)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", folder, stop("", "Could not read the configured Zypper locks file.")
	}
	var text strings.Builder
	text.Write(existing)
	for _, n := range excluded {
		if installed[n] != "" {
			n = packageBase("zypper", n)
		}
		fmt.Fprintf(&text, "\n\ntype: package\nsolvable_name: %s\nmatch_type: exact\ncase_sensitive: on\n", n)
	}
	locks, config := filepath.Join(folder, "locks"), filepath.Join(folder, "zypp.conf")
	settings := replaceZypperSetting(replaceZypperSetting(string(configured), "locksfile.path", locks), "locksfile.apply", "true")
	if os.WriteFile(locks, []byte(text.String()), 0600) != nil || os.WriteFile(config, []byte(settings), 0600) != nil {
		return "", folder, broken("Could not write isolated Zypper locks.")
	}
	return config, folder, nil
}

// describe says what a package manager that has ended without an error really did. The installed packages before and
// after decide, never its text or its exit code.
func describe(manager string, o job, s selection, before, after map[string]string) result {
	r := result{State: "noop", Message: "No package versions changed.", Changes: listChanges(before, after), Outcomes: s.outcomes}
	var mine []string
	others, exception := 0, ""
	for _, name := range changedNames(before, after) {
		base, old, now := packageBase(manager, name), before[name], after[name]
		if slices.Contains(o.Excluded, name) || slices.Contains(o.Excluded, base) {
			exception = name
		}
		if now != "" && (len(o.Packages) == 0 || old != "" && (slices.Contains(o.Packages, name) || slices.Contains(o.Packages, base))) {
			mine = append(mine, fmt.Sprintf("%s %s → %s", name, old, now))
		} else if now != "" {
			others++
		}
		if manager == "apk" && strings.HasPrefix(name, "linux-") && now != "" {
			r.Reboot = true
		}
	}
	r.Installed = limitReportText(strings.Join(mine, "\n"), 15000)
	all, some := true, false
	if len(s.versions) > 0 {
		r.Outcomes, all, some = afterwards(manager, before, after, s.versions, s.outcomes)
	}
	switch {
	case exception != "":
		r.State, r.Code, r.Message = "action", "LOCAL_POLICY_CHANGED", "The package manager has run, and a package with an exception has changed: "+exception+"."
	case !all && some:
		r.State, r.Code, r.Message = "action", "PARTIAL_RESULT", "The package manager updated only a part of the selected packages."
	case !all:
		r.State, r.Code, r.Message = "action", "VERSION_NOT_CONFIRMED", "The package manager ended without an error, but the ordered versions are not installed."
	case len(s.versions) > 0 && !fromSources(manager, s.offers, o, s.versions):
		r.State, r.Code, r.Message = "action", "SOURCE_NOT_CONFIRMED", "The ordered version is installed, but not confirmed from the approved repository."
	case len(mine) > 0 && others > 0:
		r.State, r.Message = "installed", fmt.Sprintf("Selected package versions changed. %d other packages also changed.", others)
	case len(mine) > 0:
		r.State, r.Message = "installed", "Package versions changed after the update."
	case others > 0:
		r.State, r.Message = "action", fmt.Sprintf("No selected package changed version. %d other packages changed.", others)
	}
	return r
}
