package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// N05, N06: the fields of a job have to fit what was approved. A missing one never means "everything".
func TestJobIntent(t *testing.T) {
	one, version, source := []string{"curl"}, map[string]string{"curl": "2"}, map[string]string{"curl": "curl (amd64)\tmain\t"}
	base := job{ID: testID, Action: "linux", Excluded: []string{}}
	for _, c := range []struct {
		intent            string
		packages          []string
		versions, sources map[string]string
		want              bool
	}{
		{"latest", one, nil, source, true}, {"latest", one, nil, map[string]string{"curl": ""}, true}, {"exact", one, version, source, true}, {"all", []string{}, nil, nil, true},
		{"", one, nil, nil, true}, {"", one, version, nil, true}, {"", []string{}, nil, nil, true}, // a server before 3.4.1
		{"latest", []string{}, nil, nil, false}, {"latest", one, nil, nil, false}, {"latest", one, version, source, false}, {"latest", []string{"curl", "bash"}, nil, source, false}, {"latest", one, nil, map[string]string{"bash": ""}, false},
		{"exact", []string{}, nil, nil, false}, {"exact", one, nil, source, false}, {"exact", one, version, nil, false}, {"exact", one, map[string]string{"curl": ""}, source, false},
		{"all", one, nil, nil, false}, {"all", []string{}, version, nil, false}, {"all", []string{}, nil, source, false}, {"all", nil, nil, nil, false},
		{"", one, nil, source, false}, {"everything", []string{}, nil, nil, false}, {"Latest", one, nil, source, false}, {"latest", one, nil, map[string]string{"curl": strings.Repeat("x", 4001)}, false},
	} {
		j := base
		j.Intent, j.Packages, j.Versions, j.Sources = c.intent, c.packages, c.versions, c.sources
		if validOffer(j) != c.want {
			t.Errorf("%+v", c)
		}
	}
	restart := job{ID: testID, Action: "reboot", Packages: []string{}, Intent: "all"}
	if validOffer(restart) {
		t.Error("a restart installs nothing")
	}
}

func TestApprovedSource(t *testing.T) {
	x, y := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for _, c := range []struct {
		what, approved string
		now            []string
		apt, dnf       bool
	}{
		{"the same", "curl\tmain\t" + x, []string{"curl\tmain\t" + x}, true, true},
		{"another name for the same address", "curl\tmain\t" + x, []string{"curl\tother\t" + x}, true, true},
		{"the same name for another address", "curl\tmain\t" + x, []string{"curl\tmain\t" + y}, false, false},
		{"one of the approved ones", "curl\tupdates,security\t" + x + "," + y, []string{"curl\tsecurity\t" + y}, true, true},
		{"one more that was not approved", "curl\tupdates\t" + x, []string{"curl\tupdates, extra\t" + x + "," + y}, true, false},
		{"an address that is not known any more", "curl\tmain\t" + x, []string{"curl\tmain\t"}, false, false},
		{"an address that was not known then", "curl\tmain\t", []string{"curl\tmain\t" + x}, false, false},
		{"names only", "curl\tmain\t", []string{"curl\tmain\t"}, true, true},
		{"another name only", "curl\tmain\t", []string{"curl\tother\t"}, false, false},
		{"one more name only", "curl\tmain\t", []string{"curl\tmain, other\t"}, true, false},
		{"another architecture", "curl (amd64)\tmain\t" + x, []string{"curl (i386)\tmain\t" + x}, false, false},
		{"one architecture more", "curl (amd64)\tmain\t" + x, []string{"curl (amd64)\tmain\t" + x, "curl (i386)\tmain\t" + x}, false, false},
		{"one architecture less", "curl (amd64)\tmain\t" + x + "\ncurl (i386)\tmain\t" + x, []string{"curl (amd64)\tmain\t" + x}, true, true},
		{"it was current when it was ordered", "", []string{"curl\tmain\t" + x}, false, false},
		{"no source", "curl\tmain\t" + x, []string{"curl\t\t"}, false, false},
		{"nothing", "curl\tmain\t" + x, nil, false, false},
	} {
		for manager, want := range map[string]bool{"apt-get": c.apt, "apk": c.apt, "dnf": c.dnf, "dnf5": c.dnf, "zypper": c.dnf} {
			if approvedSource(manager, c.approved, c.now) != want {
				t.Errorf("%s: %s", manager, c.what)
			}
		}
	}
}

func row(name, version string, current, held bool) installedPackage {
	return installedPackage{Name: name, Installed: version, Current: current, Held: held}
}

// N06, N11: every named package is looked at before anything starts, and one that is unclear stops all of them.
func TestChooseLatest(t *testing.T) {
	offer := func(id, name, to string) update { return update{ID: id, Name: name, Candidate: to, Source: "main"} }
	for _, c := range []struct {
		what, manager string
		rows          []installedPackage
		offers        []update
		job           job
		code, states  string
		versions      map[string]string
	}{
		{"offered and current", "apt-get", []installedPackage{row("curl", "1", false, false), row("bash", "5", true, false)}, []update{offer("curl", "curl (amd64)", "2")}, job{Packages: []string{"curl", "bash"}, Sources: map[string]string{"curl": "curl (amd64)\tmain\t", "bash": ""}}, "", "offered current", map[string]string{"curl": "2"}},
		{"all current", "dnf", []installedPackage{row("bash.x86_64", "5-1", true, false)}, nil, job{Packages: []string{"bash.x86_64"}}, "noop", "current", nil},
		{"no offer, no proof", "apt-get", []installedPackage{row("bash", "5", false, false)}, nil, job{Packages: []string{"bash"}}, "PACKAGE_STATUS_UNKNOWN", "unknown", nil},
		{"one of two architectures is not proven", "apt-get", []installedPackage{row("libc6:amd64", "5", true, false), row("libc6:i386", "5", false, false)}, nil, job{Packages: []string{"libc6"}}, "PACKAGE_STATUS_UNKNOWN", "unknown", nil},
		{"not installed", "zypper", []installedPackage{row("curl.x86_64", "1", false, false)}, []update{offer("curl", "curl.x86_64", "2")}, job{Packages: []string{"curl", "vim"}, Sources: map[string]string{"curl": "curl.x86_64\tmain\t"}}, "PACKAGE_NOT_INSTALLED", "offered missing", nil},
		{"locked", "apt-get", []installedPackage{row("curl", "1", false, true)}, []update{offer("curl", "curl (amd64)", "2")}, job{Packages: []string{"curl"}, Sources: map[string]string{"curl": "curl (amd64)\tmain\t"}}, "PACKAGE_HELD", "held", nil},
		{"excepted", "apt-get", []installedPackage{row("curl", "1", false, false)}, []update{offer("curl", "curl (amd64)", "2")}, job{Packages: []string{"curl"}, Excluded: []string{"curl"}, Sources: map[string]string{"curl": "curl (amd64)\tmain\t"}}, "PACKAGE_HELD", "held", nil},
		{"another source", "apt-get", []installedPackage{row("curl", "1", false, false)}, []update{offer("curl", "curl (amd64)", "2")}, job{Packages: []string{"curl"}, Sources: map[string]string{"curl": "curl (amd64)\tother\t"}}, "SOURCE_CHANGED", "source", nil},
		{"two versions", "apt-get", []installedPackage{row("curl:amd64", "1", false, false)}, []update{offer("curl", "curl (amd64)", "2"), offer("curl", "curl (i386)", "3")}, job{Packages: []string{"curl"}, Sources: map[string]string{"curl": "curl (amd64)\tmain\t"}}, "CANDIDATE_UNCLEAR", "unknown", nil},
	} {
		c.job.Intent = "latest"
		// As it comes from the scan of the unprivileged account.
		raw, _ := json.Marshal(map[string]any{"rows": c.rows})
		snap := inventory{Updates: c.offers}
		_ = json.Unmarshal(raw, &snap.InstalledPackages)
		versions, outcomes, refused := chooseLatest(c.manager, snap, c.job)
		states := []string{}
		for _, o := range outcomes {
			states = append(states, o.State)
		}
		code := ""
		if refused != nil {
			if code = refused.Code; refused.State == "noop" {
				code = "noop"
			}
			if len(refused.Outcomes) != len(c.job.Packages) || refused.RetryDisposition != "" || code != "noop" && refused.Changes != nil {
				t.Errorf("%s: %+v", c.what, refused)
			}
		}
		if code != c.code || strings.Join(states, " ") != c.states || refused == nil && !reflect.DeepEqual(versions, c.versions) {
			t.Errorf("%s: %q %v %v", c.what, code, states, versions)
		}
	}
}

// N08: what "apk upgrade --simulate -- curl" of 2.14 and 3.0 says, and what of it is allowed.
func TestPlanOfAPK(t *testing.T) {
	installed, versions := map[string]string{"curl": "1-r0", "held": "1-r0", "libcurl": "1-r0", "vim": "1-r0"}, map[string]string{"curl": "2-r0"}
	for plan, code := range map[string]string{
		"(1/2) Upgrading libcurl (1-r0 -> 2-r0)\n(2/2) Upgrading curl (1-r0 -> 2-r0)\nOK: 8 MiB in 20 packages\n": "",
		"(1/2) Installing newlib (1-r0)\n(2/2) Upgrading curl (1-r0 -> 2-r0)\nOK: 8 MiB in 21 packages":           "",
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n(2/2) Purging vim (1-r0)":                                           "PLAN_NOT_ALLOWED",
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n(2/2) Downgrading libcurl (1-r0 -> 0-r0)":                           "PLAN_NOT_ALLOWED",
		"(1/1) Replacing curl (1-r0 -> 2-r0)":                                                                     "PLAN_NOT_ALLOWED",
		"(1/2) Upgrading held (1-r0 -> 2-r0)\n(2/2) Upgrading curl (1-r0 -> 2-r0)":                                "PLAN_NOT_ALLOWED",
		"(1/1) Upgrading curl (9-r0 -> 2-r0)":                                                                     "PLAN_NOT_ALLOWED",
		"(1/1) something new":                                                                                     "PLAN_NOT_ALLOWED",
		"OK: 8 MiB in 20 packages":                                                                                "PACKAGE_HELD",
		"(1/1) Upgrading curl (1-r0 -> 3-r0)":                                                                     "CANDIDATE_CHANGED",
	} {
		r := checkPlan(plan, versions, installed, []string{"held"}, []outcome{{ID: "curl", State: "offered"}, {ID: "vim", State: "current"}})
		if (r == nil) != (code == "") || r != nil && (r.Code != code || r.State != "action" || r.RetryDisposition != "") {
			t.Errorf("%q: %+v", plan, r)
		}
	}
	old := managerName
	defer func() { managerName = old }()
	managerName = func() string { return "pacman" }
	if r := planLatest(job{}, []string{"curl"}, versions, installed, nil, nil); r == nil || r.Code != "CANDIDATE_UNCLEAR" {
		t.Errorf("another package manager: %+v", r)
	}
}

func TestChangesAndOutcomes(t *testing.T) {
	before, after := map[string]string{"curl:amd64": "1", "vim": "1", "old": "1"}, map[string]string{"curl:amd64": "2", "vim": "1", "new": "1"}
	list := listChanges(before, after)
	if raw, _ := json.Marshal(list); string(raw) != `{"complete":true,"rows":[{"id":"curl:amd64","to":"2"},{"id":"new","to":"1"},{"id":"old","to":""}]}` {
		t.Error(string(raw))
	}
	if raw, _ := json.Marshal(listChanges(before, before)); string(raw) != `{"complete":true,"rows":[]}` {
		t.Error(string(raw))
	}
	for _, n := range []int{maxChanges, maxChanges + 1} { // K15: a list that is cut off is none
		many := map[string]string{}
		for i := range n {
			many[fmt.Sprint("p", i)] = "2"
		}
		if l := listChanges(nil, many); l.Complete != (n == maxChanges) || len(l.Rows) != map[bool]int{true: n}[l.Complete] {
			t.Error(n, l.Complete, len(l.Rows))
		}
	}
	if l := listChanges(nil, map[string]string{"p": strings.Repeat("1", maxChangeBytes)}); l.Complete || l.Rows == nil {
		t.Error("too many bytes")
	}
	// N10: a part of an order.
	outcomes, all, some := afterwards("apt-get", before, after, map[string]string{"curl": "2", "vim": "2"}, []outcome{{ID: "bash", State: "current"}, {ID: "curl", State: "offered"}, {ID: "vim", State: "offered"}})
	if all || !some || !reflect.DeepEqual(outcomes, []outcome{{"bash", "current", "", ""}, {"curl", "updated", "1", "2"}, {"vim", "unchanged", "1", "1"}}) {
		t.Error(outcomes, all, some)
	}
	if outcomes, all, some = afterwards("apt-get", before, after, map[string]string{"curl": "3"}, nil); all || some || outcomes[0].State != "other" || outcomes[0].To != "2" {
		t.Error(outcomes, all, some)
	}
	if outcomes, all, some = afterwards("apt-get", before, after, map[string]string{"curl": "2"}, nil); !all || !some || outcomes[0].State != "updated" {
		t.Error(outcomes, all, some)
	}
	busy := result{State: "action", Code: "PACKAGE_MANAGER_BUSY", RetryDisposition: safeBusy}
	if !busy.consistent() {
		t.Error("busy")
	}
	for _, r := range []result{{Changes: list}, {Outcomes: outcomes}} {
		r.State, r.Code, r.RetryDisposition = busy.State, busy.Code, busy.RetryDisposition
		if r.consistent() {
			t.Error("nothing was started, and yet something changed")
		}
	}
}

// K13: the fingerprint is of the address, without what must not leave the host.
func TestWhereOffersComeFrom(t *testing.T) {
	if fingerprint("https://user:secret@repo.example/x/#y main") != fingerprint("https://repo.example/x main") || fingerprint("https://m.example/metalink?repo=fedora-43") == fingerprint("https://m.example/metalink?repo=updates-released-f43") || fingerprint("https://repo.example/x main") == fingerprint("https://repo.example/y main") || fingerprint(" ") != "" {
		t.Error("fingerprint")
	}
	origins := map[string]map[string][]string{}
	noteOrigins("curl:\n  Installed: 1\n  Candidate: 2\n  Version table:\n     2 500\n        500 http://u:p@archive.example/ubuntu noble-updates/main amd64 Packages\n        500 http://security.example/ubuntu noble-security/main amd64 Packages\n *** 1 100\n        100 /var/lib/dpkg/status\nlocal:\n  Installed: 1\n  Candidate: 1\n  Version table:\n *** 1 500\n        500 file:/opt/r ./ Packages\n        100 /var/lib/dpkg/status\n", origins)
	want := []string{fingerprint("http://archive.example/ubuntu noble-updates/main amd64"), fingerprint("http://security.example/ubuntu noble-security/main amd64")}
	slices.Sort(want)
	if !slices.Equal(origins["curl"]["2"], want) || len(origins["curl"]["1"]) != 0 || len(origins["local"]["1"]) != 1 {
		t.Error(origins)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.repo"), []byte("# note\n[base]\nname=x\nbaseurl = https://u:p@a.example/x\n  https://b.example/x\npassword=secret\n[meta]\nmetalink=https://m.example/?repo=f43&arch=$basearch\n[empty]\nname=y\n"), 0600); err != nil {
		t.Fatal(err)
	}
	addresses := dnfAddresses([]string{dir, "/does/not/exist"})
	if !reflect.DeepEqual(addresses, map[string][]string{"base": {"baseurl:https://u:p@a.example/x", "baseurl:https://b.example/x"}, "meta": {"metalink:https://m.example/?repo=f43&arch=$basearch"}}) {
		t.Error(addresses)
	}
	if a, b := originOf([]string{"base", "meta"}, addresses), originOf([]string{"base", "empty"}, addresses); len(strings.Split(a, ",")) != 3 || b != "" {
		t.Error(a, b)
	}
	if strings.Contains(originOf([]string{"base"}, addresses), "u:p") {
		t.Error("credentials")
	}
	offers := []update{{ID: "libc6", Name: "libc6 (i386)", Source: "main", Origin: "x"}, {ID: "libc6", Name: "libc6 (amd64)", Source: "main"}, {ID: "libc6", Name: "libc6 (amd64)", Source: "main"}, {ID: "other", Name: "libc6"}}
	lines := sourceLines(offers, "libc6")
	if !slices.Equal(lines, []string{"libc6 (amd64)\tmain\t", "libc6 (i386)\tmain\tx"}) {
		t.Error(lines)
	}
	if !sameSources(offers, map[string]string{"libc6": strings.Join(lines, "\n")}) || sameSources(offers, map[string]string{"libc6": lines[0]}) || !sameSources(offers, nil) {
		t.Error("sameSources")
	}
}

func TestPolicyOfAPK(t *testing.T) {
	installed, current := map[string]string{"curl": "1-r0", "bash": "5-r0", "own": "1-r0", "edge": "1-r0"}, map[string]bool{}
	updates := map[string]update{"curl": {ID: "curl", Name: "curl", Candidate: "2-r0"}, "edge": {ID: "edge", Name: "edge", Candidate: "2-r0"}}
	readPolicy("curl policy:\n  1-r0:\n    lib/apk/db/installed\n    https://cdn.example/alpine/v3.23/main\n  2-r0:\n    https://cdn.example/alpine/v3.23/main\n    @edge https://cdn.example/alpine/edge/main\nbash policy:\n  5-r0:\n    usr/lib/apk/db/installed\n    https://cdn.example/alpine/v3.23/main\nown policy:\n  1-r0:\n    lib/apk/db/installed\nedge policy:\n  1-r0:\n    lib/apk/db/installed\n  2-r0:\n    @edge https://cdn.example/alpine/edge/main\n", installed, updates, current)
	if u := updates["curl"]; u.Source != "v3.23/main" || u.Origin != fingerprint("https://cdn.example/alpine/v3.23/main") {
		t.Errorf("%+v", u)
	}
	if updates["edge"].Source != "" || !reflect.DeepEqual(current, map[string]bool{"bash": true}) {
		t.Error(updates["edge"], current)
	}
}

func TestCommandsOfLatest(t *testing.T) {
	for command, want := range map[string]bool{
		"apk upgrade --simulate -- curl": true, "apk upgrade --simulate --": false, "apk upgrade --simulate curl": false, "apk upgrade --simulate -- --purge": false,
		"apk --no-network policy curl": true, "apk --no-network policy": false, "apk --no-network policy --root": false,
		"zypper --non-interactive --no-refresh --xmlout locks": true, "zypper --non-interactive removelock 1": false,
		"zypper --non-interactive --no-refresh --xmlout search --installed-only --details --type package": true,
		"dnf -q --setopt=timeout=15 --setopt=retries=1 --refresh check-update":                            true, "dnf5 -q --setopt=timeout=15 --setopt=retries=1 --refresh check-upgrade": true,
	} {
		if authorizedCommand(strings.Fields(command)) != want {
			t.Error(command)
		}
	}
	query := []string{"dnf", "-q", "repoquery", "--installed", "--queryformat", fromRepoFormat}
	if !authorizedCommand(append(slices.Clone(query), "curl.x86_64")) || authorizedCommand(query) || authorizedCommand(append(slices.Clone(query), "--forcearch=x")) || authorizedCommand([]string{"dnf", "-q", "repoquery", "--installed", "--queryformat", "%{x}", "curl"}) {
		t.Error("the question about the repository")
	}
}
