package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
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

// fakeAPK answers questions of APK. Every one has to pass the list of allowed commands and may only be a question.
func fakeAPK(t *testing.T, world, answer string) *[]string {
	t.Helper()
	oldManager, oldAsk, oldWorld, oldProbe := managerName, askAPK, worldPath, pmProbe
	t.Cleanup(func() { managerName, askAPK, worldPath, pmProbe = oldManager, oldAsk, oldWorld, oldProbe })
	managerName = func() string { return "apk" }
	pmProbe = func() (activity, string) { return pmIdle, "" }
	worldPath = filepath.Join(t.TempDir(), "world")
	if err := os.WriteFile(worldPath, []byte(world), 0o600); err != nil {
		t.Fatal(err)
	}
	asked := &[]string{}
	askAPK = func(args []string, _ time.Duration) (string, error) {
		if !authorizedCommand(args) || args[2] != "--simulate" {
			t.Errorf("not allowed, or no question: %q", args)
		}
		*asked = append(*asked, strings.Join(args, " "))
		if strings.Contains(answer, "ERROR") {
			return answer, errors.New("apk failed")
		}
		return answer, nil
	}
	return asked
}

// What real hosts answer about the BusyBox packages, from apk-tools 2.14.9, 2.14.13 and 3.0.9.
const busyboxPlan = `(1/4) Upgrading busybox (1.37.0-r18 -> 1.37.0-r24)
(2/4) Upgrading busybox-binsh (1.37.0-r18 -> 1.37.0-r24)
(3/4) Upgrading ssl_client (1.37.0-r18 -> 1.37.0-r24)
(4/4) Upgrading busybox-suid (1.37.0-r18 -> 1.37.0-r24)
OK: 61 MiB in 99 packages`

// L09 L10 (N08): what "apk upgrade --simulate" of 2.14 and 3.0 says, and what of it is allowed for named packages.
func TestPlanOfAPK(t *testing.T) {
	const one, end = "(1/1) Upgrading curl (1-r0 -> 2-r0)\n", "OK: 8 MiB in 20 packages"
	tenSteps := "(10/10) Upgrading curl (1-r0 -> 2-r0)\n"
	for i := 9; i > 0; i-- {
		tenSteps = fmt.Sprintf("( %d/10) Installing new%d (1-r0)\n", i, i) + tenSteps
	}
	installed, versions := map[string]string{"curl": "1-r0", "held": "1-r0", "libcurl": "1-r0", "vim": "1-r0"}, map[string]string{"curl": "2-r0"}
	for plan, code := range map[string]string{
		"(1/2) Upgrading libcurl (1-r0 -> 2-r0)\n(2/2) Upgrading curl (1-r0 -> 2-r0)\nOK: 8 MiB in 20 packages\n":                               "",
		"(1/2) Installing newlib (1-r0)\n(2/2) Upgrading curl (1-r0 -> 2-r0)\nOK: 8 MiB in 21 packages":                                         "",
		"WARNING: opening from cache https://x.test/main: No such file or directory\nfetch https://x.test/APKINDEX.tar.gz\n" + one + "\n" + end: "",
		tenSteps + end: "", // 3.0 writes "( 1/10)"
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n(2/2) Purging vim (1-r0)\n" + end:                 "PLAN_NOT_ALLOWED",
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n(2/2) Downgrading libcurl (1-r0 -> 0-r0)\n" + end: "PLAN_NOT_ALLOWED",
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n(2/2) Reinstalling vim (1-r0)\n" + end:            "PLAN_NOT_ALLOWED",
		"(1/1) Replacing curl (1-r0 -> 2-r0)\n" + end:                                           "PLAN_NOT_ALLOWED",
		"(1/2) Upgrading held (1-r0 -> 2-r0)\n(2/2) Upgrading curl (1-r0 -> 2-r0)\n" + end:      "PLAN_NOT_ALLOWED",
		"(1/2) Installing away (1-r0)\n(2/2) Upgrading curl (1-r0 -> 2-r0)\n" + end:             "PLAN_NOT_ALLOWED", // an exception that is not installed
		"(1/1) Upgrading curl (9-r0 -> 2-r0)\n" + end:                                           "PLAN_NOT_ALLOWED",
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n(2/2) Upgrading curl (1-r0 -> 2-r0)\n" + end:      "PLAN_NOT_ALLOWED",
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n(2/2) Upgrading unknown (1-r0 -> 2-r0)\n" + end:   "PLAN_NOT_ALLOWED",
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n(2/2) Installing vim (1-r0)\n" + end:              "PLAN_NOT_ALLOWED",
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n(2/2) Installing newlib\n" + end:                  "PLAN_NOT_ALLOWED",
		"(1/1) something new\n" + end:                                                           "PLAN_NOT_USABLE",
		one:                                                                                     "PLAN_NOT_USABLE", // no end
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n" + end:                                           "PLAN_NOT_USABLE", // a step is missing
		"(2/2) Upgrading curl (1-r0 -> 2-r0)\n" + end:                                           "PLAN_NOT_USABLE",
		"(1/2) Upgrading curl (1-r0 -> 2-r0)\n(2/3) Upgrading vim (1-r0 -> 2-r0)\n" + end:       "PLAN_NOT_USABLE",
		end + "\n" + one: "PLAN_NOT_USABLE",
		one + "Something that nobody knows\n" + end: "PLAN_NOT_USABLE",
		"ERROR: unable to select packages:\n  curl": "PLAN_NOT_USABLE",
		"": "PLAN_NOT_USABLE",
		"WARNING: This simulation is not reliable as apk-tools upgrade is available.\n" + one + end: "PLAN_NOT_USABLE", // 2.14.13
		"WARNING: This simulation might not reliable as a preupgrade is available.\n" + one + end:   "PLAN_NOT_USABLE", // 3.0.9
		"Upgrading critical system libraries and apk-tools:\n" + one + end:                          "PLAN_NOT_USABLE",
		end: "PLAN_NOT_USABLE",
		"(1/1) Upgrading vim (1-r0 -> 2-r0)\n" + end:  "PLAN_NOT_USABLE",
		"(1/1) Upgrading curl (1-r0 -> 3-r0)\n" + end: "CANDIDATE_CHANGED",
	} {
		asked := fakeAPK(t, "curl\n", plan)
		o := job{Packages: []string{"curl"}, Excluded: []string{"held", "away"}}
		r := apkPlan(o, []string{"apk", "upgrade", "--", "curl"}, versions, installed, []outcome{{ID: "curl", State: "offered"}, {ID: "vim", State: "current"}})
		if (r == nil) != (code == "") || r != nil && (r.Code != code || r.State != "action" || r.RetryDisposition != "" || r.Changes != nil || r.Installed != "") {
			t.Errorf("%q: %+v", plan, r)
		}
		if r != nil && (r.Outcomes[0].State == "held" || r.Outcomes[0].State == "current" || r.Outcomes[1].State != "current") {
			t.Errorf("%q: %+v", plan, r.Outcomes)
		}
		if !slices.Equal(*asked, []string{"apk upgrade --simulate -- curl"}) {
			t.Error(*asked)
		}
	}
}

// A4 L09 C10 C14: an offered update that APK leaves out. That proves neither a lock nor that the package is current.
// Only an entry of the host for another version is a lock.
func TestUpdateThatAPKLeavesOut(t *testing.T) {
	const empty = "OK: 61 MiB in 99 packages"
	for _, c := range []struct{ what, world, plan, code, state string }{
		{"the host of the report", "alpine-base\nbusybox\nbusybox-suid\n", empty, "PLAN_NOT_USABLE", "unknown"},
		{"only another package moves", "busybox\n", "(1/1) Upgrading busybox (1.37.0-r18 -> 1.37.0-r24)\n" + empty, "PLAN_NOT_USABLE", "unknown"},
		{"kept at the installed version", "busybox\nssl_client=1.37.0-r18\n", empty, "PACKAGE_HELD", "held"},
		{"an entry for the offered version", "ssl_client=1.37.0-r24", empty, "PLAN_NOT_USABLE", "unknown"},
		{"a tag is no lock", "ssl_client@edge", empty, "PLAN_NOT_USABLE", "unknown"},
		{"a range may be one, and nobody asks", "ssl_client<1.37.0-r20", empty, "PLAN_NOT_USABLE", "unknown"},
		{"a lock on another package is none on this one", "busybox=1.37.0-r18 ssl_client-extra=1", empty, "PLAN_NOT_USABLE", "unknown"},
	} {
		fakeAPK(t, c.world, c.plan)
		r := apkPlan(job{Packages: []string{"ssl_client"}}, []string{"apk", "upgrade", "--", "ssl_client"}, map[string]string{"ssl_client": "1.37.0-r24"},
			map[string]string{"ssl_client": "1.37.0-r18", "busybox": "1.37.0-r18"}, []outcome{{ID: "ssl_client", State: "offered", From: "1.37.0-r18", To: "1.37.0-r24"}})
		if r == nil || r.State != "action" || r.Code != c.code || r.RetryDisposition != "" || len(r.Outcomes) != 1 || r.Outcomes[0] != (outcome{"ssl_client", c.state, "1.37.0-r18", "1.37.0-r24"}) {
			t.Errorf("%s: %+v", c.what, r)
		}
	}
	// Two in one order: one is planned, the other is not. Nothing is started, and each has its own state.
	fakeAPK(t, "busybox zlib", "(1/1) Upgrading zlib (1-r0 -> 2-r0)\n"+empty)
	r := apkPlan(job{Packages: []string{"ssl_client", "zlib"}}, []string{"apk", "upgrade", "--", "ssl_client", "zlib"}, map[string]string{"ssl_client": "2", "zlib": "2-r0"},
		map[string]string{"ssl_client": "1", "zlib": "1-r0"}, []outcome{{ID: "ssl_client", State: "offered"}, {ID: "zlib", State: "offered"}})
	if r == nil || r.Code != "PLAN_NOT_USABLE" || r.Outcomes[0].State != "unknown" || r.Outcomes[1].State != "offered" {
		t.Errorf("%+v", r)
	}
	// Another package manager is at work while APK is asked: that is the reason, and it is not tried again by itself.
	fakeAPK(t, "", "ERROR: Unable to lock database")
	pmProbe = func() (activity, string) { return pmConfirmed, "apk" }
	if r = apkPlan(job{Packages: []string{"curl"}}, []string{"apk", "upgrade", "--", "curl"}, nil, nil, nil); r.Code != "PACKAGE_MANAGER_BUSY" || r.RetryDisposition != "" {
		t.Errorf("%+v", r)
	}
}

// A4 C19 D12: "--ignore" does not keep APK from updating a package that belongs to another one.
func TestExceptionsOfAPK(t *testing.T) {
	installed := map[string]string{"ssl_client": "1.37.0-r18"}
	args, _, _, _ := transaction("apk", nil, false, []string{"ssl_client", "away"}, installed)
	for plan, code := range map[string]string{
		busyboxPlan: "PLAN_NOT_ALLOWED",
		strings.Replace(busyboxPlan, "ssl_client (", "ssl_client@edge (", 1):                                  "PLAN_NOT_ALLOWED",
		"(1/2) Purging ssl_client (1.37.0-r18)\n(2/2) Upgrading zlib (1-r0 -> 2-r0)\nOK: 1 MiB in 2 packages": "PLAN_NOT_ALLOWED",
		"(1/1) Installing away (1)\nOK: 1 MiB in 2 packages":                                                  "PLAN_NOT_ALLOWED",
		"(1/2) Purging old (1.37.0-r18)\n(2/2) Upgrading zlib (1-r0 -> 2-r0)\nOK: 1 MiB in 2 packages":        "", // all updates: what APK decides, as before
		"OK: 1 MiB in 2 packages":                                      "",
		"(1/2) Upgrading zlib (1-r0 -> 2-r0)\nOK: 1 MiB in 2 packages": "PLAN_NOT_USABLE",
		"ERROR: Package 'x' not found":                                 "PLAN_NOT_USABLE",
	} {
		asked := fakeAPK(t, "", plan)
		r := apkPlan(job{Packages: []string{}, Excluded: []string{"ssl_client", "away"}}, args, nil, installed, nil)
		if (r == nil) != (code == "") || r != nil && (r.Code != code || r.State != "action" || r.RetryDisposition != "") {
			t.Errorf("%q: %+v", plan, r)
		}
		if (*asked)[0] != "apk upgrade --simulate --no-self-upgrade --ignore -- ssl_client" {
			t.Error(*asked)
		}
	}
}

// A4 L11: the order of /etc/apk/world means nothing, and everything that is written there does.
func TestWantedPackagesOfAPK(t *testing.T) {
	read := func(world string) string { fakeAPK(t, world, ""); return worldFile() }
	same := read("zlib\nbusybox  curl@edge !vim bash>=5 a=1\n")
	if same != read("a=1\n!vim\nbash>=5\nbusybox\ncurl@edge\nzlib\nzlib\n") {
		t.Error(same)
	}
	for _, other := range []string{"zlib busybox curl !vim bash>=5 a=1", "zlib busybox curl@edge vim bash>=5 a=1", "zlib busybox curl@edge !vim bash>=5 a=1 a=2", "zlib busybox curl@edge !vim bash a=1", "zlib busybox curl@edge !vim bash>=5", "zlib busybox curl@edge !vim bash>=5 a=1 <odd"} {
		if same == read(other) {
			t.Error(other)
		}
	}
	_ = os.Remove(worldPath)
	if worldFile() != unreadableWorld {
		t.Error("unreadable")
	}
}

// D10 C06 S03: the one command of every package manager. A job that names packages never becomes one for everything,
// and a question to APK is its command with one word more.
func TestTransactionOfEveryPackageManager(t *testing.T) {
	installed := map[string]string{"curl": "1", "curl.x86_64": "1", "held": "1", "held.x86_64": "1"}
	for _, c := range []struct {
		manager  string
		names    []string
		bound    bool
		excluded []string
		want     string
	}{
		{"apt-get", nil, false, nil, "apt-get -y -o Dpkg::Options::=--force-confold --no-remove upgrade"},
		{"apt-get", []string{"curl"}, false, nil, "apt-get -y -o Dpkg::Options::=--force-confold --no-remove --only-upgrade install -- curl"},
		{"apt-get", []string{"curl:amd64=2"}, true, nil, "apt-get -y -o Dpkg::Options::=--force-confold --no-remove -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= --only-upgrade install -- curl:amd64=2"},
		{"apk", nil, false, nil, "apk upgrade"},
		{"apk", []string{"curl"}, false, nil, "apk upgrade -- curl"},
		{"apk", []string{"curl"}, false, []string{"held"}, "apk upgrade -- curl"},
		{"apk", nil, false, []string{"held", "away", "curl", "held"}, "apk upgrade --no-self-upgrade --ignore -- curl held"},
		{"apk", nil, false, []string{"away"}, "apk upgrade --no-self-upgrade"},
		{"dnf", nil, false, []string{"held", "away"}, "dnf --exclude=held --exclude=away -y --refresh upgrade"},
		{"dnf5", []string{"curl-0:2-1.x86_64"}, true, nil, "dnf5 -y --refresh upgrade curl-0:2-1.x86_64"},
		{"zypper", nil, false, nil, "zypper --non-interactive --no-refresh update"},
		{"zypper", []string{"curl"}, false, nil, "zypper --non-interactive --no-refresh update curl"},
		{"zypper", []string{"repo:curl.x86_64=0:2-1"}, true, nil, "zypper --non-interactive --no-refresh install --name -- repo:curl.x86_64=0:2-1"},
	} {
		args, env, temporary, refused := transaction(c.manager, c.names, c.bound, c.excluded, installed)
		if refused != nil || strings.Join(args, " ") != c.want || temporary != "" || len(env) != 0 || !authorizedCommand(args) {
			t.Errorf("%s %v: %q %+v", c.manager, c.names, args, refused)
		}
		if c.manager == "apk" && len(args) > 2 && !authorizedCommand(slices.Insert(slices.Clone(args), 2, "--simulate")) {
			t.Errorf("the question: %q", args)
		}
	}
	args, _, file, refused := transaction("apt-get", nil, false, []string{"held"}, installed)
	text, _ := os.ReadFile(file)
	if refused != nil || args[2] != "Dir::Etc::preferences="+file || !authorizedCommand(args) || !strings.Contains(string(text), "\nPackage: held\nPin: version *\nPin-Priority: -1\n") {
		t.Errorf("%q %+v %s", args, refused, text)
	}
	_ = os.Remove(file)
	args, env, folder, refused := transaction("zypper", []string{"curl"}, false, []string{"held.x86_64"}, installed)
	locks, _ := os.ReadFile(filepath.Join(folder, "locks"))
	config, _ := os.ReadFile(env["ZYPP_CONF"])
	if refused != nil || !strings.Contains(string(locks), "solvable_name: held\n") || !strings.Contains(string(config), "locksfile.path = "+folder+"/locks") || !strings.Contains(string(config), "locksfile.apply = true") || !authorizedCommand(args) {
		t.Errorf("%q %v %+v\n%s%s", args, env, refused, locks, config)
	}
	_ = os.RemoveAll(folder)
}

// C11 C12 C13 C19 S16: the installed packages before and after decide what a job has done, not the package manager.
func TestWhatAJobHasDone(t *testing.T) {
	before := map[string]string{"curl": "1", "vim": "1", "libc": "1", "held": "1"}
	with := func(changes ...string) map[string]string {
		after := maps.Clone(before)
		for i := 0; i < len(changes); i += 2 {
			if after[changes[i]] = changes[i+1]; changes[i+1] == "" {
				delete(after, changes[i])
			}
		}
		return after
	}
	named := func(versions map[string]string, names ...string) (job, selection) {
		return job{Packages: names, Excluded: []string{"held"}}, selection{names: names, versions: versions}
	}
	for _, c := range []struct {
		what        string
		versions    map[string]string
		names       []string
		after       map[string]string
		state, code string
		installed   string
	}{
		{"all, nothing changed", nil, nil, with(), "noop", "", ""},
		{"all, two changed and one came along", nil, nil, with("curl", "2", "libc", "2", "new", "1"), "installed", "", "curl 1 → 2\nlibc 1 → 2\nnew  → 1"},
		{"all, and an exception as well", nil, nil, with("curl", "2", "held", "2"), "action", "LOCAL_POLICY_CHANGED", "curl 1 → 2\nheld 1 → 2"},
		{"all, and an exception is gone", nil, nil, with("held", ""), "action", "LOCAL_POLICY_CHANGED", ""},
		{"as ordered", map[string]string{"curl": "2"}, []string{"curl"}, with("curl", "2", "libc", "2"), "installed", "", "curl 1 → 2"},
		{"one of two", map[string]string{"curl": "2", "vim": "2"}, []string{"curl", "vim"}, with("curl", "2"), "action", "PARTIAL_RESULT", "curl 1 → 2"},
		{"none of them", map[string]string{"curl": "2"}, []string{"curl"}, with("libc", "2"), "action", "VERSION_NOT_CONFIRMED", ""},
		{"another version", map[string]string{"curl": "2"}, []string{"curl"}, with("curl", "3"), "action", "VERSION_NOT_CONFIRMED", "curl 1 → 3"},
		{"an exception outweighs success", map[string]string{"curl": "2"}, []string{"curl"}, with("curl", "2", "held", "2"), "action", "LOCAL_POLICY_CHANGED", "curl 1 → 2"},
		{"without versions, only others", nil, []string{"curl"}, with("libc", "2"), "action", "", ""},
		{"without versions, as ordered", nil, []string{"curl"}, with("curl", "2"), "installed", "", "curl 1 → 2"},
	} {
		o, s := named(c.versions, c.names...)
		r := describe("apt-get", o, s, before, c.after)
		if r.State != c.state || r.Code != c.code || r.Installed != c.installed || !r.Changes.Complete || len(r.Changes.Rows) != len(changedNames(before, c.after)) || r.RetryDisposition != "" {
			t.Errorf("%s: %+v %+v", c.what, r, r.Changes)
		}
		if len(c.versions) != len(r.Outcomes) {
			t.Errorf("%s: %+v", c.what, r.Outcomes)
		}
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
	apt := map[string]aptPackage{}
	readAptPolicy("curl:\n  Installed: 1\n  Candidate: 2\n  Version table:\n     2 500\n        500 http://u:p@archive.example/ubuntu noble-updates/main amd64 Packages\n        500 http://security.example/ubuntu noble-security/main amd64 Packages\n *** 1 100\n        100 /var/lib/dpkg/status\nlocal:\n  Installed: 1\n  Candidate: 1\n  Version table:\n *** 1 500\n        500 file:/opt/r ./ Packages\n        100 /var/lib/dpkg/status\nmine:\n  Installed: 3\n  Candidate: (none)\n  Version table:\n *** 3 100\n        100 /var/lib/dpkg/status\n     2~rc1 -1\n        -1 http://blocked.example/ubuntu noble/main amd64 Packages\n     1.10 500\n        500 https://archive.example/ubuntu noble/main amd64 Packages\n     1.9 500\n        500 https://archive.example/ubuntu noble/main amd64 Packages\n", apt)
	want := []string{fingerprint("http://archive.example/ubuntu noble-updates/main amd64"), fingerprint("http://security.example/ubuntu noble-security/main amd64")}
	slices.Sort(want)
	if apt["curl"].origin("2") != strings.Join(want, ",") || apt["curl"].origin("1") != "" || len(apt["local"].origin("1")) != 32 || apt["mine"].origin("2~rc1") == "" {
		t.Error(apt)
	}
	// APT lists the versions in its own order, the newest first. Patchplan compares none of them itself.
	for name, want := range map[string][4]string{"curl": {"1", "2", "2", "http://archive.example · noble-updates/main"}, "local": {"1", "1", "", ""}, "mine": {"3", "", "1.10", "https://archive.example · noble/main"}} {
		version, source := apt[name].latest()
		if got := [4]string{apt[name].installed, apt[name].candidate, version, source}; got != want {
			t.Errorf("%s: %q", name, got)
		}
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

// D12: what APK was asked about has to be the same right before the start. Otherwise nothing starts.
func TestPlanOfAPKIsOnlyForWhatItWasAskedAbout(t *testing.T) {
	fakeAPK(t, "curl\n", "")
	oldRoot, oldDenial := apkRoot, startDenial
	t.Cleanup(func() { apkRoot, startDenial = oldRoot, oldDenial })
	startDenial = func(job) string { return "" }
	apkRoot = t.TempDir()
	local := filepath.Join(apkRoot, "repo")
	write := func(name, text string) {
		t.Helper()
		file := filepath.Join(apkRoot, name)
		if os.MkdirAll(filepath.Dir(file), 0o755) != nil || os.WriteFile(file, []byte(text), 0o600) != nil {
			t.Fatal(file)
		}
	}
	all := []string{"etc/apk/repositories", "etc/apk/keys/a.pub", "var/cache/apk/APKINDEX.0.tar.gz", "lib/apk/db/installed", "repo/x86_64/APKINDEX.tar.gz"}
	for _, name := range all {
		write(name, "1")
	}
	write(all[0], "https://cdn.example/main\n"+local+"\n@edge "+local+"\n")
	for _, name := range append(all, "world", "etc/apk/cache/APKINDEX.1.tar.gz", "") {
		before := apkInputs()
		if before != apkInputs() || strings.Count(before, "\n") < 5 {
			t.Fatal(before)
		}
		ran := false
		if name == "world" {
			_ = os.WriteFile(worldPath, []byte("curl=1\n"), 0o600)
		} else if name != "" {
			write(name, local+" changed "+name)
		}
		_, _, started, _, r := startTransaction(job{Deadline: time.Now().Add(time.Minute).UnixMilli()}, []string{"no", "such", "command"}, nil, func() *result {
			ran = true
			if before == apkInputs() {
				return nil
			}
			return stop("CANDIDATE_CHANGED", "x")
		})
		if !ran || started || (r == nil) != (name == "") || r != nil && (r.Code != "CANDIDATE_CHANGED" || r.RetryDisposition != "") {
			t.Errorf("%q: %+v", name, r)
		}
	}
}

// C12 H05: DNF does not say that the version comes from the approved repository.
func TestSourceThatIsNotConfirmed(t *testing.T) {
	old := hasVersions
	t.Cleanup(func() { hasVersions = old })
	hasVersions = func(string, map[string]string, map[string]string) bool { return true }
	versions := map[string]string{"no-such-package": "2"}
	o := job{Packages: []string{"no-such-package"}, Versions: versions, Sources: map[string]string{"no-such-package": "x"}}
	s := selection{names: o.Packages, versions: versions, offers: []update{{ID: "no-such-package", Name: "no-such-package.x86_64", Source: "base"}}}
	r := describe("dnf", o, s, map[string]string{"no-such-package.x86_64": "1"}, map[string]string{"no-such-package.x86_64": "2"})
	if r.State != "action" || r.Code != "SOURCE_NOT_CONFIRMED" || r.Installed == "" {
		t.Errorf("%+v", r)
	}
}
