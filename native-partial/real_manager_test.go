package main

import ("encoding/json";"fmt";"os";"os/exec";"strings";"testing";"time")

func TestMain(m *testing.M) { if len(os.Args) > 1 && os.Args[1] == "--inventory" { main(); return }; os.Exit(m.Run()) }

func sh(t *testing.T, s string) string { t.Helper(); b, err := exec.Command("bash", "-c", "set -e\n"+s).CombinedOutput(); if err != nil { t.Fatalf("%s\n%s\n%v", s, b, err) }; return strings.TrimSpace(string(b)) }

func TestRealManager(t *testing.T) {
	m := detectManager(); t.Log("manager", m)
	apt := m == "apt-get"
	provide := ""
	build := func(name, epoch, v, post string) {
		if apt {
			sh(t, fmt.Sprintf(`d=$(mktemp -d); mkdir -p $d/DEBIAN /opt/r; printf 'Package: %s\nVersion: %s%s\nArchitecture: all\nMaintainer: Lab <l@l.invalid>\nDescription: lab\n' > $d/DEBIAN/control; printf '#!/bin/sh\n%s\n' > $d/DEBIAN/postinst; chmod 755 $d $d/DEBIAN/postinst; dpkg-deb --root-owner-group -b $d /opt/r/%s_%s.deb >/dev/null`, name, epoch, v, post, name, v)); return }
		e := strings.TrimSuffix(epoch, ":"); if e != "" { e = "Epoch: " + e + "\\n" }; e += strings.ReplaceAll(provide, "\n", "\\n")
		sh(t, fmt.Sprintf(`mkdir -p /opt/r /tmp/b; printf 'Name: %s\nVersion: %s\nRelease: 1\n%sSummary: lab\nLicense: MIT\nBuildArch: noarch\n%%%%description\nlab\n%%%%post\n%s\n%%%%files\n' > /tmp/b/x.spec; rpmbuild -bb --define '_rpmdir /tmp/b' --define '_topdir /tmp/b' /tmp/b/x.spec >/dev/null 2>&1; cp /tmp/b/noarch/%s-%s-1.noarch.rpm /opt/r/`, name, v, e, post, name, v)) }
	// The change happens in the second of the scan, as far as the times of the files can tell.
	same := func(f func()) { if apt { sh(t, "for f in /opt/r/Packages /var/lib/dpkg/status; do [ ! -e $f ] || touch -r $f /tmp/$(basename $f).time; done") }; f()
		if apt { sh(t, "for f in /opt/r/Packages /var/lib/dpkg/status; do [ ! -e $f ] || touch -r /tmp/$(basename $f).time $f; done") } }
	index := func() {
		if apt { sh(t, `cd /opt/r; rm -f Packages.gz; for f in *.deb; do dpkg-deb -f $f; printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n\n' $f $(stat -c %s $f) $(sha256sum $f | cut -d' ' -f1); done > Packages.new; if [ -n "$PLAIN" ]; then cat Packages.new > Packages; else gzip -c Packages.new > Packages.gz; fi`)
		} else { sh(t, `createrepo_c -q /opt/r`) } }
	file := func(name, v string) string { if apt { return "/opt/r/" + name + "_" + v + ".deb" }; return "/opt/r/" + name + "-" + v + "-1.noarch.rpm" }
	add := map[bool]string{true: "dpkg -i ", false: "rpm -i --force-debian "}[apt]
	add2 := map[bool]string{true: "dpkg -i ", false: "rpm -U --force-debian "}[apt]
	present := func(name string) bool { if apt { return exec.Command("dpkg", "-s", name).Run() == nil }; return exec.Command("rpm", "-q", name).Run() == nil }
	have := func(name string) string { if apt { return sh(t, "dpkg-query -W -f='${Version}' "+name) }; return sh(t, "rpm -q --qf '%{VERSION}' "+name) }
	if !apt { sh(t, `mkdir -p /opt/r /tmp/b; printf 'Name: lab-sh\nVersion: 1\nRelease: 1\nSummary: x\nLicense: MIT\nBuildArch: noarch\nProvides: /bin/sh\n%%description\nx\n%%files\n' > /tmp/b/s.spec; rpmbuild -bb --define '_rpmdir /tmp/b' --define '_topdir /tmp/b' /tmp/b/s.spec >/dev/null 2>&1; rpm -i --force-debian /tmp/b/noarch/lab-sh-1-1.noarch.rpm`) }
	for _, n := range []string{"lab-a", "lab-b", "lab-c", "lab-d", "lab-e", "lab-f", "lab-g", "lab-h"} { build(n, map[string]string{"lab-b": "1:"}[n], "1.0", "true"); sh(t, add+file(n, "1.0")+" >/dev/null 2>&1; rm "+file(n, "1.0")) }
	build("lab-a", "", "2.0", "true"); build("lab-b", "1:", "2.0", "true"); build("lab-c", "", "2.0", "sleep 25"); for _, n := range []string{"lab-d", "lab-e", "lab-f", "lab-g", "lab-h"} { build(n, "", "2.0", "true") }; index()
	switch m {
	case "apt-get": sh(t, "rm -f /etc/apt/sources.list.d/* /etc/apt/sources.list; echo 'deb [trusted=yes] file:/opt/r ./' > /etc/apt/sources.list")
	case "dnf", "dnf5": sh(t, "mkdir -p /etc/yum.repos.d; rm -f /etc/yum.repos.d/*; printf '[lab]\\nname=lab\\nbaseurl=file:///opt/r\\ngpgcheck=0\\nenabled=1\\n' > /etc/yum.repos.d/lab.repo")
	case "zypper": sh(t, "zypper --non-interactive removerepo --all >/dev/null 2>&1 || true; zypper --non-interactive addrepo -G -f dir:/opt/r lab >/dev/null")
	}
	hook := func() {}
	startDenial = func(job) string { hook(); return "" }
	scan := func() map[string]string { t.Helper(); s, err := collectInventoryAsScanUser(); if err != nil { t.Fatal(err) }; r := map[string]string{}
		for _, u := range s.Updates { k := u.ID; if k == "" { k = u.Name }; r[k] = u.Candidate }; b, _ := json.Marshal(s.Updates); t.Logf("offers %s %s notes %v", s.UpdateState, b, s.Notes); return r }
	key := func(offers map[string]string, name string) string { for k := range offers { if k == name || strings.HasPrefix(k, name+".") { return k } }; t.Fatalf("%s is not offered: %v", name, offers); return "" }
	run := func(what string, names []string, versions map[string]string) result { r := applyUpdates(job{ID: testID, Action: "linux", Packages: names, Versions: versions, Deadline: time.Now().Add(time.Hour).UnixMilli()}); t.Logf("%s: state=%s code=%s disposition=%s message=%q installed=%q", what, r.State, r.Code, r.RetryDisposition, r.Message, r.Installed); if r.State != "installed" { t.Logf("   output: %.600s", r.PackageOutput) }; return r }
	want := func(ok bool, what string) { t.Helper(); if !ok { t.Errorf("FAILED %s", what) } else { t.Log("ok", what) } }
	o := scan(); a, b, c := key(o, "lab-a"), key(o, "lab-b"), key(o, "lab-c")
	r := run("another version than ordered", []string{a}, map[string]string{a: "9"}); want(r.Code == "CANDIDATE_CHANGED" && have("lab-a") == "1.0", "nothing is installed")
	r = run("ordered version, with an epoch", []string{b}, map[string]string{b: o[b]}); want(r.State == "installed" && strings.HasSuffix(have("lab-b"), "2.0"), "installed and confirmed")
	// Somebody publishes another version between the comparison and the start, while the ordered one stays.
	hook = func() { hook = func() {}; same(func() { build("lab-a", "", "3.0", "true"); index() }) }
	r = run("the repository gets a newer version after the comparison", []string{a}, map[string]string{a: o[a]})
	want(r.State == "installed" && have("lab-a") == "2.0", "exactly the ordered version is installed, not 3.0")
	// The ordered version is withdrawn in these seconds. lab-d also gets what could stand in for it.
	d := key(o, "lab-d")
	hook = func() { hook = func() {}; build("lab-d", "", "3.0", "true"); if !apt { provide = "Provides: lab-d = 2.0-1\nProvides: lab-d(noarch) = 2.0-1\nObsoletes: lab-d < 2.0\n" }; build("lab-x", "", "1.0", "true"); provide = ""; sh(t, "rm "+file("lab-d", "2.0")); index()
		if m == "zypper" { sh(t, "zypper --non-interactive refresh >/dev/null") } }
	r = run("the ordered version is withdrawn after the comparison", []string{d}, map[string]string{d: o[d]})
	want(r.State == "failed" && have("lab-d") == "1.0" && !present("lab-x"), "nothing is installed: neither 3.0 nor another package that provides the name")
	// The same, now with a second package that is still there: nothing else than ordered versions.
	e := key(o, "lab-e")
	hook = func() { hook = func() {}; same(func() { build("lab-e", "", "3.0", "true"); sh(t, "rm "+file("lab-e", "2.0")); index() }) }
	r = run("one of two is withdrawn", []string{e, key(o, "lab-f")}, map[string]string{e: o[e], key(o, "lab-f"): o["" + key(o, "lab-f")]})
	want(r.State != "installed" && have("lab-e") == "1.0" && have("lab-f") != "3.0", "the job is not called done; lab-e stays, lab-f is "+have("lab-f"))
	// An older version than the installed one is never put back.
	hook = func() { hook = func() {}; same(func() { build("lab-g", "", "3.0", "true"); sh(t, add2+file("lab-g", "3.0")+" >/dev/null 2>&1") }) }
	g := key(o, "lab-g"); r = run("a newer version was installed meanwhile", []string{g}, map[string]string{g: o[g]})
	want(r.State != "installed" && have("lab-g") == "3.0", "no downgrade")
	// A local hold of the administrator counts more than an order.
	h := key(o, "lab-h"); sh(t, map[string]string{"apt-get": "apt-mark hold lab-h", "dnf": "echo 'excludepkgs=lab-h' >> /etc/yum.repos.d/lab.repo", "dnf5": "echo 'excludepkgs=lab-h' >> /etc/yum.repos.d/lab.repo", "zypper": "zypper --non-interactive addlock lab-h"}[m])
	r = run("a local hold", []string{h}, map[string]string{h: o[h]}); want(r.State != "installed" && have("lab-h") == "1.0", "the hold is respected")
	// Another program uses the package manager.
	done := make(chan string); go func() { out, _ := exec.Command("bash", "-c", map[string]string{"apt-get": "apt-get -y install lab-c", "dnf": "dnf -y upgrade lab-c", "dnf5": "dnf5 -y upgrade lab-c", "zypper": "zypper --non-interactive update lab-c"}[m]).CombinedOutput(); done <- string(out) }()
	for i := 0; i < 200; i++ { if s, why := packageManagerState(); s == pmConfirmed && i > 40 { t.Log("busy:", why); break }; time.Sleep(100 * time.Millisecond) }
	rs := refusalFor(job{Packages: []string{a}}); all := refusalFor(job{Packages: []string{}})
	want(rs != nil && rs.Code == "PACKAGE_MANAGER_BUSY" && (rs.RetryDisposition == safeBusy) == (m != "dnf" && m != "dnf5"), "named package while busy: retried unless DNF")
	want(all != nil && all.RetryDisposition == safeBusy, "everything while busy: retried"); _ = c
	out := <-done; want(strings.HasSuffix(have("lab-c"), "2.0"), "the other operation finished"); _ = out
	for i := 0; i < 50; i++ { if s, _ := packageManagerState(); s == pmIdle { break }; time.Sleep(200 * time.Millisecond) }
	s, why := packageManagerState(); want(s == pmIdle, "idle afterwards: "+why)
	r = run("everything afterwards", []string{}, nil); want(r.State == "installed" || r.State == "noop", "bulk job")
}
