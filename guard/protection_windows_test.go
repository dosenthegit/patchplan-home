package main

import (
	"os"
	"os/exec"
	"testing"
)

// Set an exact protected DACL rather than editing the runner's existing ACL.
// icacls /grant:r replaces only the named trustees, not other explicit ACEs.
func TestPrivateWindowsACL(t *testing.T) {
	if err := exec.Command("fltmc.exe").Run(); err != nil {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatalf("CI requires an elevated Windows ACL test: %v", err)
		}
		t.Skip("elevated Windows test required")
	}
	path := t.TempDir()
	set := func(sddl string) {
		t.Helper()
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `$ErrorActionPreference = 'Stop'; $acl = New-Object System.Security.AccessControl.DirectorySecurity; $acl.SetSecurityDescriptorSddlForm($env:PP_TEST_SDDL); Set-Acl -LiteralPath $env:PP_TEST_PATH -AclObject $acl`)
		cmd.Env = append(os.Environ(), "PP_TEST_PATH="+path, "PP_TEST_SDDL="+sddl)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("setting exact ACL: %v: %s", err, out)
		}
	}
	check := func(want bool) {
		t.Helper()
		if got := privateACL(path); got != want {
			out, _ := exec.Command("icacls.exe", path).CombinedOutput()
			t.Fatalf("privateACL = %v, want %v; ACL: %s", got, want, out)
		}
	}
	const private = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	set(private)
	check(true)
	set(private + "(A;OICI;FR;;;WD)")
	check(false)
	set(private + "(A;OICIIO;FR;;;BU)")
	check(false)
	set(private)
	check(true)
}
