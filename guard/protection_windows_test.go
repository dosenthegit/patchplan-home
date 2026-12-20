package main

import (
	"os/exec"
	"testing"
)

// Requires a Windows test account able to assign Administrators ownership.
func TestPrivateWindowsACL(t *testing.T) {
	if err := exec.Command("fltmc.exe").Run(); err != nil {
		t.Skip("elevated Windows test required")
	}
	path := t.TempDir()
	run := func(args ...string) error {
		return exec.Command("icacls.exe", append([]string{path}, args...)...).Run()
	}
	if err := run("/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"); err != nil {
		t.Skipf("elevated Windows test required: %v", err)
	}
	if err := run("/setowner", "*S-1-5-32-544"); err != nil {
		t.Skipf("elevated Windows test required: %v", err)
	}
	if !privateACL(path) {
		t.Fatal("private administrators/SYSTEM ACL rejected")
	}
	if err := run("/grant:r", "*S-1-1-0:(OI)(CI)R"); err != nil {
		t.Fatal(err)
	}
	if privateACL(path) {
		t.Fatal("Everyone read access accepted")
	}
	if err := run("/remove:g", "*S-1-1-0"); err != nil {
		t.Fatal(err)
	}
	if !privateACL(path) {
		t.Fatal("private ACL not restored")
	}
}
