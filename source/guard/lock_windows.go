package main

import (
	"os"
	"syscall"
	"time"
)

// exclusiveLock opens path with no sharing. A second opener fails with a sharing violation
// until the handle is closed; Windows closes it when the process exits.
func exclusiveLock(path string, wait time.Duration) (func(), bool) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, false
	}
	deadline := time.Now().Add(wait)
	for {
		// FILE_FLAG_OPEN_REPARSE_POINT (0x00200000) prevents following a planted reparse point.
		h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS,
			syscall.FILE_ATTRIBUTE_NORMAL|0x00200000, 0)
		if err == nil {
			return func() { _ = syscall.CloseHandle(h) }, true
		}
		if time.Now().After(deadline) {
			return nil, false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func singleLink(st os.FileInfo) bool {
	// os.FileInfo on Windows does not expose the link count; openNoFollow + linkCount checks it.
	return true
}

func openNoFollow(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 || st.Mode()&os.ModeIrregular != 0 {
		return nil, os.ErrPermission
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil ||
		info.NumberOfLinks != 1 || info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = f.Close()
		return nil, os.ErrPermission
	}
	return f, nil
}
