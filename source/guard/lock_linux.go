package main

import (
	"os"
	"syscall"
	"time"
)

// exclusiveLock takes an exclusive advisory lock on path (flock). The lock belongs to the
// open file description and is released when the returned function runs or the process exits.
func exclusiveLock(path string, wait time.Duration) (func(), bool) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, false
	}
	deadline := time.Now().Add(wait)
	for {
		if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, true
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// singleLink rejects hard-linked files: a second name could be changed outside the protected tree.
func singleLink(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Nlink == 1
}

// openNoFollow opens a regular file without following a final symlink.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}
