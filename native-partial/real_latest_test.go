package main

// "Latest allowed version" with the real package managers: APT, DNF 4, DNF 5, Zypper, APK 2.14 and 3.0. Every
// installation goes through applyUpdates, with the real scan as the unprivileged account.
import ("encoding/json";"fmt";"os";"os/exec";"strings";"testing";"time")

func TestRealLatest(t *testing.T) {
	m := detectManager(); t.Log("manager", m); apt, apk := m == "apt-get", m == "apk"
	arch := map[bool]string{true: "", false: ".noarch"}[apt || apk]
	out := func(s string) string { t.Helper(); shell := "bash"; if apk { shell = "sh" }; b, err := exec.Command(shell, "-c", "set -e\n"+s).CombinedOutput(); if err != nil { t.Fatalf("%s\n%s\n%v", s, b, err) }; return strings.TrimSpace(string(b)) }
	// One folder is one repository. put replaces its content: name version [needs].
	put := func(dir string, packages ...string) {
		if apk { out("rm -rf " + dir + "/x86_64; mkdir -p " + dir + "; cp -r /stages/" + strings.NewReplacer(" ", "_", ">", "", "=", "").Replace(strings.Join(packages, "+")) + "/x86_64 " + dir + "/"); return }
		out("mkdir -p " + dir + "; rm -f " + dir + "/*.deb " + dir + "/*.rpm " + dir + "/Packages*; rm -rf " + dir + "/repodata")
		for _, p := range packages { f := strings.Fields(p); needs := ""
			if apt { if len(f) > 2 { needs = "Depends: " + f[2] + "\\n" }
				out(fmt.Sprintf(`d=$(mktemp -d); mkdir -p $d/DEBIAN; printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Lab <l@l.invalid>\n%sDescription: lab\n' > $d/DEBIAN/control; dpkg-deb --root-owner-group -b $d %s/%s_%s.deb >/dev/null`, f[0], f[1], needs, dir, f[0], f[1])); continue }
			if len(f) > 2 { needs = "Requires: " + f[2] + "\\n" }
			out(fmt.Sprintf(`mkdir -p /tmp/b/noarch; [ -e /tmp/b/noarch/%s-%s-1.noarch.rpm ] || { printf 'Name: %s\nVersion: %s\nRelease: 1\n%sSummary: lab\nLicense: MIT\nBuildArch: noarch\n%%%%description\nlab\n%%%%files\n' > /tmp/b/x.spec; rpmbuild -bb --define '_rpmdir /tmp/b' --define '_topdir /tmp/b' /tmp/b/x.spec >/dev/null 2>&1; }; cp /tmp/b/noarch/%s-%s-1.noarch.rpm %s/`, f[0], f[1], f[0], f[1], needs, f[0], f[1], dir)) }
		if apt { out(`cd ` + dir + `; : > Packages; for f in *.deb; do dpkg-deb -f $f; printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n\n' $f $(stat -c %s $f) $(sha256sum $f | cut -d' ' -f1); done >> Packages`)
		} else { out("rm -rf " + dir + "/.repodata; sleep 1.1; createrepo_c -q " + dir) } }
	repos := func(list ...string) { // name=folder
		switch m {
		case "apt-get": s := "rm -f /etc/apt/sources.list.d/* /etc/apt/sources.list; rm -rf /var/lib/apt/lists/*\n"; for _, r := range list { s += "echo 'deb [trusted=yes] file:" + strings.Split(r, "=")[1] + " ./' >> /etc/apt/sources.list\n" }; out(s)
		case "apk": s := ": > /etc/apk/repositories\n"; for _, r := range list { s += "echo " + strings.Split(r, "=")[1] + " >> /etc/apk/repositories\n" }; out(s)
		case "zypper": s := "zypper --non-interactive removerepo --all >/dev/null 2>&1 || true\n"; for _, r := range list { f := strings.Split(r, "="); s += "zypper --non-interactive addrepo -G -f dir:" + f[1] + " " + f[0] + " >/dev/null\n" }; out(s)
		default: s := "mkdir -p /etc/yum.repos.d; rm -f /etc/yum.repos.d/*\n"; for _, r := range list { f := strings.Split(r, "="); s += "printf '[" + f[0] + "]\\nname=" + f[0] + "\\nbaseurl=file://" + f[1] + "\\ngpgcheck=0\\nenabled=1\\n' > /etc/yum.repos.d/" + f[0] + ".repo\n" }; out(s) } }
	hook := func() {}; startDenial = func(job) string { hook(); return "" }
	scan := func() inventory { t.Helper(); s, err := collectInventoryAsScanUser(); if err != nil { t.Fatal(err) }; b, _ := json.Marshal(s.Updates); t.Logf("offers %s %s %v", s.UpdateState, b, s.Notes); return s }
	run := func(what, intent string, names []string, more func(*job)) result { t.Helper(); s := scan(); j := job{ID: testID, Action: "linux", Intent: intent, Packages: names, Deadline: time.Now().Add(time.Hour).UnixMilli()}
		if len(names) > 0 { j.Sources = map[string]string{}; for _, n := range names { j.Sources[n] = strings.Join(sourceLines(s.Updates, n), "\n") } }
		if intent == "exact" { j.Versions = map[string]string{}; for _, n := range names { for _, u := range s.Updates { if u.ID == n || u.ID == "" && u.Name == n { j.Versions[n] = u.Candidate } } } }
		if more != nil { more(&j) }; if !validOffer(j) { t.Fatalf("%s: the job is not valid: %+v", what, j) }
		r := applyUpdates(j); b, _ := json.Marshal([]any{r.Changes, r.Outcomes}); t.Logf("%s: state=%s code=%s %s", what, r.State, r.Code, b); if r.State != "installed" && r.State != "noop" { t.Logf("   %q output: %.400s", r.Message, r.PackageOutput) }; return r }
	have := func(n string) string { v, err := installedVersions(m); if err != nil { t.Fatal(err) }; s := v[n+arch]; s, _, _ = strings.Cut(s, "-"); return s }
	want := func(ok bool, what string) { t.Helper(); if ok { t.Log("ok", what) } else { t.Errorf("FAILED %s", what) } }
	said := func(r result, n, state string) bool { for _, o := range r.Outcomes { if o.ID == n && o.State == state { return true } }; return false }
	listed := func(r result, n, version string) bool { if r.Changes == nil || !r.Changes.Complete { return false }; for _, c := range r.Changes.Rows { if v, _, _ := strings.Cut(c.To, "-"); c.ID == n+arch && v == version { return true } }; return false }
	id := func(n string) string { if m == "dnf" || m == "dnf5" { return n + arch }; return n }
	if !apt && !apk { out(`mkdir -p /tmp/b; printf 'Name: lab-sh\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\nBuildArch: noarch\nProvides: /bin/sh\n%%description\nx\n%%files\n' > /tmp/b/s.spec; rpmbuild -bb --define '_rpmdir /tmp/b' --define '_topdir /tmp/b' /tmp/b/s.spec >/dev/null 2>&1; rpm -i --force-debian /tmp/b/noarch/lab-sh-1-1.noarch.rpm`) }
	A, B, C, U := id("lab-a"), id("lab-b"), id("lab-c"), id("lab-u")

	first := []string{"lab-a 1.0", "lab-b 1.0", "lab-c 1.0", "lab-u 1.0", "lab-w 1.0"}; put("/opt/r", first...); repos("lab=/opt/r")
	switch { case apt: out("apt-get update >/dev/null 2>&1; apt-get -y install lab-a lab-b lab-c lab-u lab-w >/dev/null 2>&1"); case apk: out("apk update -q; apk add -q lab-a lab-b lab-c lab-u lab-w")
	default: out("for p in lab-a lab-b lab-c lab-u lab-w; do rpm -i --force-debian /opt/r/$p-1.0-1.noarch.rpm; done") }
	world := ""; if apk { world = out("cat /etc/apk/world") }

	// N06: current is proven by the package manager. lab-w is in no repository any more: that is no proof.
	r := run("everything is current", "latest", []string{A, B}, nil); want(r.State == "noop" && said(r, A, "current") && said(r, B, "current") && r.Changes.Complete && len(r.Changes.Rows) == 0, "a proven noop")
	put("/opt/r", "lab-a 2.0 lab-new", "lab-b 2.0", "lab-c 1.0", "lab-new 1.0", "lab-u 2.0")
	r = run("no repository knows the installed version", "latest", []string{A, id("lab-w")}, nil); want(r.State == "action" && r.Code == "PACKAGE_STATUS_UNKNOWN" && said(r, id("lab-w"), "unknown") && said(r, A, "offered") && have("lab-a") == "1.0", "no offer is no proof, and nothing else is started")
	r = run("one package is not installed", "latest", []string{A, id("lab-new")}, nil); want(r.State == "action" && r.Code == "PACKAGE_NOT_INSTALLED" && have("lab-a") == "1.0" && have("lab-new") == "", "nothing new is installed")
	// N03: the same version from another address, and another name.
	r = run("another address", "latest", []string{A}, func(j *job) { j.Sources[A] = strings.Replace(j.Sources[A], "\t"+strings.Split(j.Sources[A], "\t")[2], "\t"+strings.Repeat("a", 32), 1) }); want(r.State == "action" && r.Code == "SOURCE_CHANGED" && have("lab-a") == "1.0", "the approved source counts")
	// N01, N08: the version is found at the start; only the selected package and what it needs. The rest stays.
	r = run("one of several, with a new dependency", "latest", []string{A, C}, nil); want(r.State == "installed" && have("lab-a") == "2.0" && have("lab-new") == "1.0" && have("lab-b") == "1.0" && have("lab-u") == "1.0" && said(r, A, "updated") && said(r, C, "current") && listed(r, "lab-a", "2.0") && listed(r, "lab-new", "1.0") && len(r.Changes.Rows) == 2, "exactly the selected package and its dependency")
	if apk { want(out("cat /etc/apk/world") == world, "/etc/apk/world is unchanged") }
	// A newer one is published while the job starts, after the host has looked.
	hook = func() { hook = func() {}; put("/opt/r", "lab-a 2.0 lab-new", "lab-b 2.0", "lab-b 3.0", "lab-c 1.0", "lab-new 1.0", "lab-u 2.0"); if m == "zypper" { out("zypper --non-interactive refresh >/dev/null") } }
	r = run("published during the start", "latest", []string{B}, nil); want(r.State == "installed" && (have("lab-b") == "2.0" || apk && have("lab-b") == "3.0" && listed(r, "lab-b", "3.0")) && said(r, B, "updated"), "the version that was checked; APK takes the newer one, from the approved source: "+have("lab-b"))
	r = run("the next job", "latest", []string{B}, nil); want((r.State == "installed" || apk) && have("lab-b") == "3.0", "N22: the next one takes it")
	// N10: one of two is withdrawn between the look and the start.
	put("/opt/r", "lab-a 3.0 lab-new", "lab-b 3.0", "lab-c 2.0", "lab-new 1.0", "lab-u 2.0")
	hook = func() { hook = func() {}; put("/opt/r", "lab-a 3.0 lab-new", "lab-b 3.0", "lab-new 1.0", "lab-u 2.0"); if m == "zypper" { out("zypper --non-interactive refresh >/dev/null") } }
	r = run("one of two is withdrawn", "latest", []string{A, C}, nil); want(have("lab-c") == "1.0" && r.State != "installed" && r.RetryDisposition == "" && (have("lab-a") == "1.0" || have("lab-a") == "2.0" || r.Code == "PARTIAL_RESULT" && said(r, A, "updated") && said(r, C, "unchanged")), "nothing, or a part that is called a part: lab-a "+have("lab-a")+" "+r.State+" "+r.Code)
	hook = func() {}
	// N11: a local lock counts more than an order.
	put("/opt/r", "lab-a 4.0 lab-new", "lab-b 4.0", "lab-c 2.0", "lab-new 1.0", "lab-u 2.0")
	out(map[string]string{"apt-get": "apt-mark hold lab-b", "dnf": "echo 'excludepkgs=lab-b' >> /etc/yum.repos.d/lab.repo", "dnf5": "echo 'excludepkgs=lab-b' >> /etc/yum.repos.d/lab.repo", "zypper": "zypper --non-interactive addlock lab-b", "apk": "sed -i 's/^lab-b$/lab-b<4/' /etc/apk/world"}[m])
	r = run("one is locked here", "latest", []string{A, B}, nil); want(r.State == "action" && (r.Code == "PACKAGE_HELD" || (m == "dnf" || m == "dnf5") && r.Code == "PACKAGE_STATUS_UNKNOWN") && have("lab-b") == "3.0" && have("lab-a") != "4.0", "nothing is started: "+r.Code)
	out(map[string]string{"apt-get": "apt-mark unhold lab-b", "dnf": "sed -i /excludepkgs/d /etc/yum.repos.d/lab.repo", "dnf5": "sed -i /excludepkgs/d /etc/yum.repos.d/lab.repo", "zypper": "zypper --non-interactive removelock lab-b", "apk": "sed -i 's/^lab-b<4$/lab-b/' /etc/apk/world"}[m])
	r = run("an exception of the server", "latest", []string{A, B}, func(j *job) { j.Excluded = []string{B} }); want(r.State == "action" && r.Code == "PACKAGE_HELD" && have("lab-a") != "4.0", "an excepted package stops the job")
	// K13: a second repository has the same version. It is not the approved one.
	approved := scan(); put("/opt/q", "lab-a 4.0 lab-new"); repos("lab=/opt/r", "other=/opt/q")
	r = run("another repository has it too", "latest", []string{A}, func(j *job) { j.Sources[A] = strings.Join(sourceLines(approved.Updates, A), "\n") })
	switch m { case "dnf": want(r.Code == "SOURCE_CHANGED" && have("lab-a") != "4.0", "DNF 4 takes it from any of them, so nothing is started"); default: want(r.State == "installed" && have("lab-a") == "4.0" || r.Code == "SOURCE_CHANGED", "from the approved one, or not at all: "+r.State+" "+r.Code) }
	put("/opt/r", "lab-b 4.0", "lab-c 2.0", "lab-new 1.0", "lab-u 2.0"); put("/opt/q", "lab-b 5.0"); repos("lab=/opt/r")
	approved = scan(); repos("lab=/opt/r", "other=/opt/q")
	r = run("a newer version, but only elsewhere", "latest", []string{B}, func(j *job) { j.Sources[B] = strings.Join(sourceLines(approved.Updates, B), "\n") }); want(r.State == "action" && r.Code == "SOURCE_CHANGED" && have("lab-b") == "3.0", "nothing is started")
	repos("lab=/opt/r")
	// N02, N09: exact. APK has no way to do it, and says so before anything starts.
	r = run("exact", "exact", []string{B}, nil); if apk { want(r.State == "action" && r.Code == "CANDIDATE_UNCLEAR" && have("lab-b") == "3.0", "APK refuses an exact version") } else { want(r.State == "installed" && have("lab-b") == "4.0" && said(r, B, "updated") && listed(r, "lab-b", "4.0"), "exactly the ordered version") }
	// K15: a job for everything lists all that it did.
	r = run("everything", "all", []string{}, nil); want(r.State == "installed" && have("lab-c") == "2.0" && have("lab-u") == "2.0" && listed(r, "lab-c", "2.0") && listed(r, "lab-u", "2.0"), "the complete list"); _ = U
	if apk { want(out("cat /etc/apk/world") == world, "/etc/apk/world is unchanged at the end")
		// The plan of APK is refused when it removes or downgrades something.
		before := have("lab-a"); put("/opt/r", "lab-a 9.0", "lab-b 1.0", "lab-c 2.0"); r = run("an update that also removes a package", "latest", []string{A}, nil); want(r.State == "action" && r.Code == "PLAN_NOT_ALLOWED" && have("lab-a") == before && have("lab-new") == "1.0" && r.Changes == nil, "nothing is started")
		put("/opt/r", "lab-a 9.0 lab-new", "lab-c 9.0", "lab-new 2.0"); out("apk update -q")
		hook = func() { hook = func() {}; put("/opt/q", "lab-c 10.0"); repos("lab=/opt/r", "other=/opt/q") }
		r = run("another repository during the start", "latest", []string{C}, nil); want(have("lab-c") == "9.0" && r.State == "installed" || have("lab-c") == "10.0" && r.State == "action" && r.Code == "VERSION_NOT_CONFIRMED" && said(r, C, "other"), "never called done: lab-c "+have("lab-c")+" "+r.State+" "+r.Code)
		repos("lab=/opt/r"); r = run("a job without intent, as from 3.4.0", "", []string{}, nil); want(r.State == "installed" || r.State == "noop", "works as before") }
	_ = os.Getenv }
