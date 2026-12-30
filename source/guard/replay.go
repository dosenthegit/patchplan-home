package main

// Replay protection with bounded storage (Home 3.3.0, H-06).
//
// Every admitted job leaves a marker u-<deadline>-<id>. A job may only be admitted while
// now < deadline <= now+24h, so a marker is needed only until its deadline has passed.
// Markers whose deadline is older than retention are pruned, but only after the persisted
// security floor has been raised to at least the highest pruned deadline. Any job whose
// deadline is <= floor is rejected regardless of the clock, so pruned jobs can never become
// valid again after a clock change or restart. The floor only rises and is derived from real
// admitted deadlines, so a clock that was briefly far ahead does not lock out new jobs.
//
// Legacy 3.2.x markers (used-<id>) carry no deadline. They are kept until their directory
// mtime is older than retention, then folded into the floor as mtime+24h (an upper bound of the
// deadline Guard could have admitted) before removal.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	replayRetention = 48 * time.Hour
	pruneBatch      = 1000
	floorFile       = "replay-floor"
	lockFile        = "replay.lock"
)

func readFloor(dir string) (int64, bool) {
	b, err := os.ReadFile(filepath.Join(dir, floorFile))
	if os.IsNotExist(err) {
		return 0, true
	}
	if err != nil || len(b) == 0 || len(b) > 20 {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return v, err == nil && v >= 0
}

// writeFloor persists v durably (temp file, fsync, rename, fsync dir). It never lowers the floor.
func writeFloor(dir string, v int64) bool {
	old, ok := readFloor(dir)
	if !ok {
		return false
	}
	if v <= old {
		return true
	}
	tmp := filepath.Join(dir, floorFile+".tmp")
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return false
	}
	_, werr := f.WriteString(strconv.FormatInt(v, 10))
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil || os.Rename(tmp, filepath.Join(dir, floorFile)) != nil {
		_ = os.Remove(tmp)
		return false
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return true
}

func markerName(j job) string { return fmt.Sprintf("u-%013d-%s", j.Deadline, j.ID) }

// seen reports whether the job ID was ever admitted (any deadline, or legacy marker).
func seen(dir, id string) (bool, bool) {
	if _, err := os.Lstat(filepath.Join(dir, "used-"+id)); err == nil {
		return true, true
	} else if !os.IsNotExist(err) {
		return false, false
	}
	matches, err := filepath.Glob(filepath.Join(dir, "u-*-"+id))
	if err != nil {
		return false, false
	}
	return len(matches) > 0, true
}

// prune removes expired markers after raising the floor. Failure to persist the floor
// skips removal; failure to remove leaves extra markers (safe).
func prune(dir string, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := now.Add(-replayRetention)
	var floor int64
	var remove []string
	for _, e := range entries {
		if len(remove) >= pruneBatch {
			break
		}
		name := e.Name()
		switch {
		case strings.HasPrefix(name, "u-") && len(name) > 16:
			d, err := strconv.ParseInt(name[2:15], 10, 64)
			if err != nil || d >= cutoff.UnixMilli() {
				continue
			}
			floor = max(floor, d)
			remove = append(remove, name)
		case strings.HasPrefix(name, "used-"):
			info, err := e.Info()
			if err != nil || info.ModTime().After(cutoff) {
				continue
			}
			floor = max(floor, info.ModTime().Add(24*time.Hour+time.Minute).UnixMilli())
			remove = append(remove, name)
		case strings.HasPrefix(name, "slot-") && len(name) == 17:
			t, err := time.Parse("200601021504", name[5:])
			if err == nil && t.Before(cutoff) {
				remove = append(remove, name)
			}
		case strings.HasPrefix(name, "reboot-") && len(name) == 15:
			t, err := time.Parse("20060102", name[7:])
			if err == nil && t.Before(cutoff.Add(-24*time.Hour)) {
				remove = append(remove, name)
			}
		}
	}
	if len(remove) == 0 {
		return
	}
	if floor > 0 && !writeFloor(dir, floor) {
		return
	}
	for _, name := range remove {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

func consumeDecision(p policy, j job, now time.Time, dir string) int {
	if code := decision(p, j, now, dir); code != admitted {
		return code
	}
	unlock, ok := exclusiveLock(filepath.Join(dir, lockFile), 10*time.Second)
	if !ok {
		return replayOrRateLimit
	}
	defer unlock()
	floor, ok := readFloor(dir)
	if !ok || j.Deadline <= floor {
		return replayOrRateLimit
	}
	if used, ok := seen(dir, j.ID); !ok || used {
		return replayOrRateLimit
	}
	// A crash after any mkdir consumes permission (fail closed).
	for _, name := range []string{markerName(j), "slot-" + now.UTC().Format("200601021504")} {
		if os.Mkdir(filepath.Join(dir, name), 0700) != nil {
			return replayOrRateLimit
		}
	}
	if j.Action == "reboot" && os.Mkdir(filepath.Join(dir, "reboot-"+now.UTC().Format("20060102")), 0700) != nil {
		return replayOrRateLimit
	}
	prune(dir, now)
	return admitted
}

func consume(p policy, j job, now time.Time, dir string) bool {
	return consumeDecision(p, j, now, dir) == admitted
}
