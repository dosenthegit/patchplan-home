package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	advapi               = syscall.NewLazyDLL("advapi32.dll")
	getNamedSecurityInfo = advapi.NewProc("GetNamedSecurityInfoW")
	getAce               = advapi.NewProc("GetAce")
)

// Only SYSTEM and local Administrators may access private Home agent state.
// A missing/null DACL grants unrestricted access and must never be accepted.
func trustedSID(p *syscall.SID) bool {
	if p == nil {
		return false
	}
	s, err := p.String()
	return err == nil && (s == "S-1-5-18" || s == "S-1-5-32-544")
}

// Win32 ACL and ACE_HEADER layouts; the descriptor owns this memory.
type aclHeader struct {
	Revision, Reserved     byte
	Size, Count, Reserved2 uint16
}
type aceHeader struct {
	Type, Flags byte
	Size        uint16
}

func privateACL(path string) bool {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	var owner *syscall.SID
	var dacl *aclHeader
	var descriptor syscall.Handle
	// SE_FILE_OBJECT=1; OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION=5.
	result, _, _ := getNamedSecurityInfo.Call(uintptr(unsafe.Pointer(name)), 1, 5, uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&descriptor)))
	if descriptor != 0 {
		defer syscall.LocalFree(descriptor)
	}
	if result != 0 || dacl == nil || !trustedSID(owner) {
		return false
	}
	for i := uint16(0); i < dacl.Count; i++ {
		var ace *aceHeader
		ok, _, _ := getAce.Call(uintptr(unsafe.Pointer(dacl)), uintptr(i), uintptr(unsafe.Pointer(&ace)))
		if ok == 0 || ace == nil {
			return false
		}
		if ace.Type == 1 {
			continue
		} // Access-denied ACE cannot grant access.
		if ace.Type != 0 || ace.Size < 16 {
			return false
		} // Reject unsupported access-allow formats.
		// Inherit-only ACEs must also be private: they would affect future children.
		if !trustedSID((*syscall.SID)(unsafe.Add(unsafe.Pointer(ace), 8))) {
			return false
		}
	}
	return true
}

func protectedPath(path string, directory bool) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	for {
		st, e := os.Lstat(path)
		if e != nil {
			return false
		}
		sys, ok := st.Sys().(*syscall.Win32FileAttributeData)
		if !ok || sys.FileAttributes&0x400 != 0 || st.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if directory && !st.IsDir() || !directory && !st.Mode().IsRegular() {
			return false
		}
		// Check private dedicated paths; the OS-owned Program Files and volume root
		// have different, system-defined ACLs and are checked for reparse points.
		if strings.HasPrefix(strings.ToLower(path), `c:\program files\patchplan`) && !privateACL(path) {
			return false
		}
		parent := filepath.Dir(path)
		if parent == path {
			return true
		}
		path = parent
		directory = true
	}
}
