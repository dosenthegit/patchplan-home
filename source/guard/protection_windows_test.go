package main

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"unsafe"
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
		name, err := syscall.UTF16PtrFromString(path)
		if err != nil {
			t.Fatal(err)
		}
		text, err := syscall.UTF16PtrFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		var sd syscall.Handle
		convert := advapi.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
		ok, _, callErr := convert.Call(uintptr(unsafe.Pointer(text)), 1, uintptr(unsafe.Pointer(&sd)), 0)
		if ok == 0 {
			t.Fatalf("convert test SDDL: %v", callErr)
		}
		defer syscall.LocalFree(sd)
		var owner *syscall.SID
		var dacl *aclHeader
		var defaulted, present int32
		ok, _, callErr = advapi.NewProc("GetSecurityDescriptorOwner").Call(uintptr(sd), uintptr(unsafe.Pointer(&owner)), uintptr(unsafe.Pointer(&defaulted)))
		if ok == 0 || owner == nil {
			t.Fatalf("read test owner: %v", callErr)
		}
		ok, _, callErr = advapi.NewProc("GetSecurityDescriptorDacl").Call(uintptr(sd), uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&defaulted)))
		if ok == 0 || present == 0 || dacl == nil {
			t.Fatalf("read test DACL: %v", callErr)
		}
		// SE_FILE_OBJECT; OWNER | DACL | PROTECTED_DACL_SECURITY_INFORMATION.
		result, _, _ := advapi.NewProc("SetNamedSecurityInfoW").Call(uintptr(unsafe.Pointer(name)), 1, 0x80000005, uintptr(unsafe.Pointer(owner)), 0, uintptr(unsafe.Pointer(dacl)), 0)
		if result != 0 {
			t.Fatalf("set exact test ACL: %v", syscall.Errno(result))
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
