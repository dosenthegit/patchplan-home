package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

func TestAgentConfigMustBePrivateRegularRootFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is a deployment invariant; CI executes this test as root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "runner.json")
	if err := os.WriteFile(path, []byte(`{"token":"secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigFile(path); err != nil {
		t.Fatalf("private root-owned config rejected: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigFile(path); err == nil {
		t.Fatal("world-readable agent config was accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "runner-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := validateConfigFile(link); err == nil {
		t.Fatal("symlinked agent config was accepted")
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 {
		t.Fatal("test config is not root-owned")
	}
}


func TestInvalidPendingJournalCanBePreservedWithoutBlockingTheAgent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pending.json")
	contents := []byte("{truncated journal")
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := quarantineJournal(path); err != nil {
		t.Fatalf("quarantine invalid journal: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("invalid journal still blocks the agent")
	}
	archives, err := filepath.Glob(path + ".invalid-*")
	if err != nil || len(archives) != 1 {
		t.Fatalf("preserved journal archives = %v, error = %v", archives, err)
	}
	archived, err := os.ReadFile(archives[0])
	if err != nil || string(archived) != string(contents) {
		t.Fatalf("preserved journal contents = %q, error = %v", archived, err)
	}
}

func TestZypperSettingReplacementIsScopedToMain(t *testing.T) {
	input := "[main]\nlocksfile.path = /etc/zypp/locks\n\n[repo]\nlocksfile.path = leave-me\n"
	got := replaceZypperSetting(input, "locksfile.path", "/tmp/private-locks")
	if value := zypperSetting(got, "locksfile.path"); value != "/tmp/private-locks" {
		t.Fatalf("main setting = %q, want private path", value)
	}
	if !strings.Contains(got, "[repo]\nlocksfile.path = leave-me") {
		t.Fatalf("non-main section changed: %q", got)
	}
}

func TestTrimInventoryMarksTypedPackageSectionsPartial(t *testing.T) {
	rows := make([]installedPackage, 10000)
	for i := range rows {
		rows[i] = installedPackage{Name: fmt.Sprintf("%s-%d", strings.Repeat("pkg", 40), i), Installed: "1.0", Comparison: "unknown"}
	}
	snapshot := inventory{InstalledPackages: map[string]any{"state": "ok", "total": len(rows), "rows": rows}}
	trimInventory(&snapshot)
	if !snapshot.Truncated {
		t.Fatal("oversized inventory was not marked truncated")
	}
	section := snapshot.InstalledPackages
	if section["state"] != "partial" {
		t.Fatalf("installed package state = %v, want partial", section["state"])
	}
	trimmed, ok := section["rows"].([]installedPackage)
	if !ok || len(trimmed) == 0 || len(trimmed) >= len(rows) {
		t.Fatalf("typed inventory rows were not trimmed: type %T, length %d", section["rows"], len(trimmed))
	}
}

func TestLimitReportTextKeepsUTF8AndCapsPayload(t *testing.T) {
	input := strings.Repeat("package → updated\n", 2000)
	got := limitReportText(input, 15000)
	if len(got) > 15000 {
		t.Fatalf("limited report is %d bytes, over 15000", len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatal("limited report contains invalid UTF-8")
	}
	if !strings.HasSuffix(got, "... (truncated)") {
		t.Fatal("limited report does not disclose truncation")
	}
}

func TestCommandOutputBufferCapsButDrainsLargeOutput(t *testing.T) {
	buffer := boundedCommandOutput{limit: 5}
	if n, err := buffer.Write([]byte("1234")); err != nil || n != 4 {
		t.Fatalf("first write = %d, %v", n, err)
	}
	if n, err := buffer.Write([]byte("56789")); err != nil || n != 5 {
		t.Fatalf("overflow write = %d, %v", n, err)
	}
	if got := buffer.String(); got != "12345" {
		t.Fatalf("captured output = %q, want bounded prefix", got)
	}
	if !buffer.overflow {
		t.Fatal("output overflow was not reported")
	}
}

func TestContainerResourceCaps(t *testing.T) {
	for _, tc := range []struct {
		logical int
		quota, period int64
		want int
	}{
		{8, 50000, 100000, 1},
		{8, 200000, 100000, 2},
		{8, -1, 100000, 8},
		{0, 100000, 100000, 1},
	} {
		if got := capCPUCount(tc.logical, tc.quota, tc.period); got != tc.want {
			t.Errorf("capCPUCount(%d, %d, %d) = %d, want %d", tc.logical, tc.quota, tc.period, got, tc.want)
		}
	}
	const gib = uint64(1 << 30)
	if got := capMemorySize(16*gib, 4*gib); got != 4*gib { t.Errorf("container memory = %d, want %d", got, 4*gib) }
	if got := capMemorySize(16*gib, 32*gib); got != 16*gib { t.Errorf("unbounded host memory = %d, want %d", got, 16*gib) }
	if got := capMemorySize(0, 4*gib); got != 4*gib { t.Errorf("memory with unreadable host total = %d, want %d", got, 4*gib) }
}

func TestCgroupDirectoriesIncludeNestedLimitsAndRejectOutOfMountPaths(t *testing.T) {
	dirs := cgroupDirs("/sys/fs/cgroup", "/", "/system.slice/patchplan.service")
	want := []string{
		"/sys/fs/cgroup/system.slice/patchplan.service",
		"/sys/fs/cgroup/system.slice",
		"/sys/fs/cgroup",
	}
	if fmt.Sprint(dirs) != fmt.Sprint(want) {
		t.Fatalf("cgroup directories = %v, want %v", dirs, want)
	}
	if got := cgroupDirs("/sys/fs/cgroup/container", "/container-a", "/container-b/child"); len(got) != 0 {
		t.Fatalf("cgroup path outside mount root was accepted: %v", got)
	}
}

func TestPackageQueryOutputIsNotLimitedToJobLogSize(t *testing.T) {
	data := "linux-image-6.8.0-155-generic\t1\n" + strings.Repeat("ordinary-package\t1\n", 500)
	buffer := boundedCommandOutput{limit:commandOutputLimit}
	if _,err:=buffer.Write([]byte(data));err!=nil{t.Fatal(err)}
	output := strings.TrimRight(buffer.String(),"\r\n")
	if output != strings.TrimSuffix(data, "\n") {
		t.Fatalf("package query returned %d bytes, want %d", len(output), len(data)-1)
	}
	log := packageLog(output)
	if !strings.HasPrefix(log, "[Earlier output omitted]") || len(log) >= len(output) {
		t.Fatal("job log should retain a bounded excerpt")
	}
}

func TestBootChangeRequiresTwoReadableIdentities(t *testing.T) {
	for _, pair := range [][2]string{{"", ""}, {"before", ""}, {"", "after"}, {"same", "same"}} {
		if bootChanged(pair[0], pair[1]) {
			t.Fatal("Restart verified without two distinct boot IDs")
		}
	}
	if !bootChanged("before", "after") {
		t.Fatal("New boot ID was ignored")
	}
}

func TestInventoryPackageMetadata(t *testing.T) {
	for _, test := range []struct{manager,line,name,version,arch,vendor,maintainer string}{
		{"apt-get","ii \tlibc6:amd64\t2:1.0\tamd64\tDebian Team <test@example.org>","libc6:amd64","2:1.0","amd64","","Debian Team"},
		{"dnf","curl.x86_64\t0:1.1-1\tx86_64\tFedora Project","curl.x86_64","1.1-1","x86_64","Fedora Project",""},
		{"zypper","lib.noarch\t1:1-1\tnoarch\t(none)","lib.noarch","1:1-1","noarch","",""},
		{"apk","P:busybox\nA:aarch64\nV:1.1-r1\nm:test@example.org\n","busybox","1.1-r1","aarch64","",""},
	}{
		meta:=map[string]installedPackage{}
		versions:=parseInstalled(test.manager,test.line,meta)
		row:=meta[test.name]
		if versions[test.name]!=test.version || row.Arch!=test.arch || row.Vendor!=test.vendor || row.Maintainer!=test.maintainer {t.Fatalf("%s: %+v %+v",test.manager,versions,row)}
	}
}



func TestLocalCommandBoundary(t *testing.T) {
 allowed:=[][]string{
 {"apt-get","-o","APT::Update::Error-Mode=any","-o","Acquire::Retries=1","-o","Acquire::http::Timeout=15","-o","Acquire::https::Timeout=15","update"},
 {"apt-get","-y","-o","Dpkg::Options::=--force-confold","--no-remove","--only-upgrade","install","--","curl:amd64"},
 {"dnf","--exclude=curl","-y","--refresh","upgrade","openssl.x86_64"},
 {"zypper","--non-interactive","--no-refresh","update","curl.x86_64"},
 {"apk","upgrade"}, {"apk","upgrade","--no-self-upgrade"}, {"apk","upgrade","--","curl"}, {"apk","upgrade","--simulate","--","curl"},
 {"apk","upgrade","--no-self-upgrade","--ignore","--","curl"}, {"apk","upgrade","--simulate","--no-self-upgrade","--ignore","--","curl"},
 {"shutdown","-r","+1","Scheduled Patchplan restart"},
 {"apt-cache","policy","curl"},
 }
 for _,args:=range allowed{if !authorizedCommand(args){t.Errorf("valid command rejected: %q",args)}}
 denied:=[][]string{
 {"systemctl","disable","--now","patchplan-home-agent-go.timer"}, {"userdel","patchplan-home-scan"},
 {"sh","-c","id"}, {"bash","-c","id"}, {"curl","https://example.test/script"},
 {"apt-get","-y","install","curl"}, {"apt-get","-o","APT::Update::Pre-Invoke::=id","update"},
 {"apt-get","-y","-o","Dpkg::Options::=--force-confold","--no-remove","--only-upgrade","install","--","curl-"},
 {"dnf","-y","--refresh","upgrade","--allowerasing"},
 {"zypper","--non-interactive","--no-refresh","update","https://example.test/pkg.rpm"},
 {"apk","upgrade","--","curl;id"}, {"apk","upgrade","--"}, {"apk","upgrade","--simulate","--"}, {"apk","upgrade","--simulate","--simulate","--","curl"},
 {"apk","upgrade","--available"}, {"apk","upgrade","--no-self-upgrade","--ignore","--"}, {"apk","upgrade","--","--available"}, {"apk","upgrade","--simulate"}, {"apk","fix","--upgrade","--simulate","--","curl"}, {"apk","add","--simulate","--upgrade","curl"}, {"apk","add","curl"}, {"apk","del","curl"}, {"systemctl","disable","--now","sshd.service"},
 {"userdel","root"}, {"shutdown","-h","now"}, {"apt-cache","policy","--help"},
 }
 for _,args:=range denied{if authorizedCommand(args){t.Errorf("unsafe command accepted: %q",args)}}
 for _,candidate:=range []job{{Action:"shell",Packages:[]string{}},{Action:"linux"},{Action:"linux",Packages:[]string{"curl-"}},{Action:"reboot",Packages:[]string{"curl"}}}{if validOffer(candidate){t.Errorf("unsafe offer accepted: %+v",candidate)}}
 if !validOffer(job{Action:"linux",Packages:[]string{}}){t.Fatal("explicit update-all rejected")}
 disabled:=false
 c:=config{URL:"https://patchplan.example",AllowPatch:&disabled}
 if c.permits("linux")||c.permits("shell")||c.permits("reboot"){t.Fatal("local permissions not respected")}
 c.URL="http://localhost"
 if c.permits("reboot")||c.permits("agent-update"){t.Fatal("HTTP allowed a remote mutation")}
}

func TestTargetedPolicy(t *testing.T) {
 disabled:=false
 enabled:=true; c:=config{URL:"https://example.test",Profile:"managed",AllowPatch:&enabled,AllowPatchAll:&disabled}
 if c.permitsJob(job{Action:"linux",Packages:[]string{}}) || !c.permitsJob(job{Action:"linux",Packages:[]string{"curl"}}){t.Fatal("targeted policy failed")}
 c.AllowPatch=&disabled
 if c.permitsJob(job{Action:"linux",Packages:[]string{"curl"}}){t.Fatal("patch permission bypassed")}
}

// Minimal installations have no reboot-required hook: a kernel image newer than the boot decides.
func TestKernelReplacedSinceBoot(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UnixMilli()
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("initrd.img-6.1.0-28-amd64")
	write("config-6.1.0-28-amd64")
	if kernelReplacedSinceBoot(dir, now-60000) {
		t.Fatal("an initramfs or config alone is not a new kernel")
	}
	write("vmlinuz-6.1.0-28-amd64")
	old := time.Unix(1, 0)
	if err := os.Chtimes(filepath.Join(dir, "vmlinuz-6.1.0-28-amd64"), old, old); err != nil {
		t.Fatal(err)
	}
	if !kernelReplacedSinceBoot(dir, now-60000) {
		t.Fatal("a kernel placed after the boot needs a restart although the package keeps its date")
	}
	if kernelReplacedSinceBoot(dir, now+60000) || kernelReplacedSinceBoot(dir, 0) || kernelReplacedSinceBoot(filepath.Join(dir, "missing"), now-60000) {
		t.Fatal("no restart after a boot with the current kernel, or without evidence")
	}
}

func TestGuardStatusIsParsedStrictly(t *testing.T) {
	good := `{"schema":1,"guard":"3.3.0","channel":"linux","profile":"managed","patch":true,"bulk":false,"restart":false}`
	s, code := parseGuardStatus([]byte(good), "managed")
	if code != "" || !s.Patch || s.Bulk || s.Restart || s.Guard != "3.3.0" {
		t.Fatal(s, code)
	}
	if s, code = parseGuardStatus([]byte(good), "restricted"); code != "GUARD_PROFILE_MISMATCH" || s.Patch {
		t.Fatal(s, code)
	}
	for _, bad := range []string{"", "{}", "3.3.0", good + good, strings.Replace(good, `"schema":1`, `"schema":2`, 1), strings.Replace(good, "linux", "winget", 1),
		strings.Replace(good, "3.3.0", "3.3", 1), strings.Replace(good, `"bulk":false`, `"bulk":false,"bulk":true`, 1), strings.Replace(good, `"bulk"`, `"Bulk"`, 1), strings.Replace(good, `"bulk":false`, `"bulk":"yes"`, 1), strings.Replace(good, `}`, `,"extra":1}`, 1)} {
		if s, code := parseGuardStatus([]byte(bad), "managed"); code != "GUARD_POLICY_INVALID" || s.Patch {
			t.Fatal(bad, s, code)
		}
	}
}

func TestExecutorAsksForTheRightOfTheJob(t *testing.T) {
	selected, all, restart := job{Action: "linux", Packages: []string{"tzdata"}}, job{Action: "linux"}, job{Action: "reboot"}
	for _, row := range []struct {
		s    guardStatus
		want [3]string
	}{
		{guardStatus{}, [3]string{"PATCH_NOT_ALLOWED", "PATCH_NOT_ALLOWED", "REBOOT_NOT_ALLOWED"}},
		{guardStatus{Patch: true}, [3]string{"", "BULK_PATCH_NOT_ALLOWED", "REBOOT_NOT_ALLOWED"}},
		{guardStatus{Patch: true, Bulk: true}, [3]string{"", "", "REBOOT_NOT_ALLOWED"}},
		{guardStatus{Patch: true, Bulk: true, Restart: true}, [3]string{"", "", ""}},
	} {
		if got := [3]string{row.s.missingRight(selected), row.s.missingRight(all), row.s.missingRight(restart)}; got != row.want {
			t.Fatal(row, got)
		}
	}
}
