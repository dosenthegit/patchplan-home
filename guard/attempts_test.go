package main

// 3.4.1 gives every attempt of a job a new ID. These tests hold the unchanged Guard to what that relies on.

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEveryAttemptNeedsItsOwnAdmission(t *testing.T) {
	dir, now := t.TempDir(), time.Unix(1800000000, 0).Add(10*time.Second)
	first := jobAt(uuid(1), now)
	try := func(what string, p policy, j job, at time.Time, want int) {
		t.Helper()
		if got := consumeDecision(p, j, at, dir); got != want {
			t.Fatalf("%s: %d, want %d", what, got, want)
		}
	}
	retry := first // the same order and the same deadline, a new ID
	retry.ID = uuid(2)
	try("first attempt", managedPolicy(), first, now, admitted)
	try("R-11: another ID in the same minute", managedPolicy(), retry, now.Add(20*time.Second), replayOrRateLimit)
	limited := retry
	retry.ID = uuid(4)
	try("R-02: 65 seconds after the first", managedPolicy(), retry, now.Add(65*time.Second), admitted)
	for i, j := range []job{first, retry, limited} { // the refused one is used up as well
		later := j
		later.Deadline += time.Hour.Milliseconds()
		try("S-03: a used ID", managedPolicy(), j, now.Add(time.Duration(5+i)*time.Minute), replayOrRateLimit)
		try("S-03: a used ID with a later deadline", managedPolicy(), later, now.Add(time.Duration(8+i)*time.Minute), replayOrRateLimit)
	}
	next := first
	next.ID = uuid(3)
	at := now.Add(20 * time.Minute)
	less := managedPolicy()
	less.AllowPatch = false
	try("S-05: the right was taken away meanwhile", less, next, at, patchDenied)
	bulk := next
	bulk.Packages = []string{}
	try("S-05: never all updates instead", managedPolicy(), bulk, at, bulkDenied)
	minute := at.UTC().Hour()*60 + at.UTC().Minute()
	start, end := (minute+60)%1440, (minute+60)%1440+1
	closed := managedPolicy()
	closed.StartUTC, closed.EndUTC = &start, &end
	try("S-10: the local window has closed", closed, next, at, outsideWindow)
	try("R-04: after the deadline", managedPolicy(), next, now.Add(2*time.Hour), expired)
	try("a refusal uses nothing up", managedPolicy(), next, at, admitted)
}

func TestSignatureOfOneIDDoesNotCoverAnother(t *testing.T) {
	dir, now := t.TempDir(), time.Unix(1800000000, 0)
	pub, priv, _ := ed25519.GenerateKey(nil)
	p := managedPolicy()
	p.Profile, p.ApprovalKey = "restricted", base64.StdEncoding.EncodeToString(pub)
	first := jobAt(uuid(1), now)
	first.Profile = "restricted"
	if err := os.WriteFile(filepath.Join(dir, first.ID+".sig"), ed25519.Sign(priv, message(p, first)), 0600); err != nil {
		t.Fatal(err)
	}
	if got := consumeDecision(p, first, now, dir); got != admitted {
		t.Fatal(got)
	}
	retry := first
	retry.ID = uuid(2)
	if got := consumeDecision(p, retry, now.Add(2*time.Minute), dir); got != approvalRequired {
		t.Fatalf("S-06: %d", got)
	}
	// Also not when the old signature is found under the new ID.
	b, _ := os.ReadFile(filepath.Join(dir, first.ID+".sig"))
	_ = os.WriteFile(filepath.Join(dir, retry.ID+".sig"), b, 0600)
	if got := consumeDecision(p, retry, now.Add(2*time.Minute), dir); got != approvalRequired {
		t.Fatalf("S-06: %d", got)
	}
}
