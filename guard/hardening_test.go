package main

// Regression tests for Home 3.3.0 Guard hardening: N-06 (strict JSON, shared package grammar),
// H-06 (bounded replay with monotonic floor) and P0-A (release and rotation verification).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestStrictJSON(t *testing.T) {
	ok := `{"id":"12345678-1111-2222-3333-555555555555","action":"linux","profile":"managed","deadline":1,"packages":["curl"],"excluded":[]}`
	var j job
	if !decode([]byte(ok), &j) || j.Packages[0] != "curl" {
		t.Fatal("valid job rejected")
	}
	bad := map[string]string{
		"duplicate":      `{"id":"a","id":"12345678-1111-2222-3333-555555555555","action":"linux","deadline":1,"packages":[]}`,
		"case variant":   `{"ID":"12345678-1111-2222-3333-555555555555","action":"linux","deadline":1,"packages":[]}`,
		"case variant 2": `{"id":"x","Packages":["curl"]}`,
		"unknown field":  `{"id":"x","extra":1}`,
		"trailing value": ok + ` {}`,
		"bom":            "\ufeff" + ok,
		"invalid utf8":   "{\"id\":\"\xff\"}",
		"wrong type":     `{"id":1}`,
		"array root":     `[]`,
		"empty":          ``,
	}
	for name, raw := range bad {
		if decode([]byte(raw), new(job)) {
			t.Errorf("%s accepted", name)
		}
	}
	var anyDoc any
	if strictDecode([]byte(`{"a":{"b":1,"b":2}}`), &anyDoc, 1024) == nil {
		t.Fatal("nested duplicate accepted")
	}
	var p policy
	if decode([]byte(`{"profile":"managed","Profile":"restricted"}`), &p) {
		t.Fatal("policy case-variant duplicate accepted")
	}
}

func TestSharedPackageGrammar(t *testing.T) {
	accept := map[string][]string{
		"linux":          {"curl", "libc6:amd64", "bash.x86_64", "libstdc++6", "python3.12", "linux-image-6.1.0-28-amd64", "openssl:arm64"},
		"windows-update": {"KB5034441", "KB2267602"},
		"winget":         {"Vendor.App", "Microsoft.PowerShell", "7zip.7zip"},
	}
	reject := map[string][]string{
		"linux": {"openssh-server-", "bash+", "libc6:", "so:libssl.so.3", "cmd:sh", "pattern:base", "patch:openSUSE-1",
			"product:sles", "-rf", "a/b", "a*b", "x=1", "x>1", "a..b", "foo.", "", "pkg:evil", "name(x)", "a b"},
		"windows-update": {"kb5034441", "KB12", "KB5034441;", "5034441"},
		"winget":         {"--force", "Vendor..App", "Vendor.", "a b", "Vendor/App"},
	}
	for channel, names := range accept {
		for _, n := range names {
			if !packageNameFor(channel, n) {
				t.Errorf("%s: %q rejected", channel, n)
			}
		}
	}
	for channel, names := range reject {
		for _, n := range names {
			if packageNameFor(channel, n) {
				t.Errorf("%s: %q accepted", channel, n)
			}
		}
	}
	if packageNameFor("shell", "curl") {
		t.Fatal("unknown channel accepted")
	}
}

func managedPolicy() policy {
	start, end := 0, 1440
	return policy{Profile: "managed", Device: "12345678-1111-2222-3333-444444444444", Channel: "linux", StartUTC: &start, EndUTC: &end, AllowPatch: true, AllowReboot: true}
}
func jobAt(id string, now time.Time) job {
	return job{ID: id, Action: "linux", Profile: "managed", Deadline: now.Add(time.Hour).UnixMilli(), Packages: []string{"curl"}}
}
func uuid(i int) string { return fmt.Sprintf("12345678-1111-2222-3333-%012x", i) }

func TestGuardRejectsAmbiguousPackageEvenIfAgentWouldNot(t *testing.T) {
	now := time.Unix(1800000000, 0)
	j := jobAt(uuid(1), now)
	j.Packages = []string{"openssh-server-"}
	if decision(managedPolicy(), j, now, t.TempDir()) != invalidPackage {
		t.Fatal("removal marker admitted")
	}
}

func TestReplayConcurrentSingleAdmission(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1800000000, 0)
	j := jobAt(uuid(7), now)
	var wg sync.WaitGroup
	var mu sync.Mutex
	admittedCount := 0
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if consume(managedPolicy(), j, now, dir) {
				mu.Lock()
				admittedCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if admittedCount != 1 {
		t.Fatalf("admitted %d times", admittedCount)
	}
	// Same ID with another deadline is still a replay.
	j2 := j
	j2.Deadline += 60000
	if consume(managedPolicy(), j2, now.Add(2*time.Minute), dir) {
		t.Fatal("same ID with new deadline admitted")
	}
}

func TestReplayPruneRaisesFloorAndSurvivesClockRewind(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Unix(1800000000, 0)
	old := jobAt(uuid(1), t0)
	if !consume(managedPolicy(), old, t0, dir) {
		t.Fatal("first admission")
	}
	// Three days later another job prunes the old marker.
	t1 := t0.Add(72 * time.Hour)
	if !consume(managedPolicy(), jobAt(uuid(2), t1), t1, dir) {
		t.Fatal("second admission")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "u-*-"+old.ID)); len(m) != 0 {
		t.Fatal("old marker not pruned")
	}
	floor, ok := readFloor(dir)
	if !ok || floor < old.Deadline {
		t.Fatalf("floor %d below pruned deadline %d", floor, old.Deadline)
	}
	// Clock goes back to t0: the pruned job must not be admitted again.
	if consume(managedPolicy(), old, t0.Add(time.Minute), dir) {
		t.Fatal("pruned job admitted after clock rewind")
	}
	// A new job at the rewound time with a deadline above the floor is still possible.
	fresh := jobAt(uuid(3), t0.Add(2*time.Minute))
	fresh.Deadline = floor + 60000
	if fresh.Deadline <= t0.Add(2*time.Minute).Add(24*time.Hour).UnixMilli() {
		if !consume(managedPolicy(), fresh, t0.Add(2*time.Minute), dir) {
			t.Fatal("new job above floor rejected")
		}
	}
	// Storage is bounded: markers for 300 jobs over 5 days do not accumulate.
	tn := t1
	for i := 10; i < 310; i++ {
		tn = tn.Add(25 * time.Minute)
		consume(managedPolicy(), jobAt(uuid(i), tn), tn, dir)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) > 2*int(replayRetention/(25*time.Minute))+8 {
		t.Fatalf("replay storage not bounded: %d entries", len(entries))
	}
}

func TestReplayLegacyMarkerIsFoldedIntoFloor(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Unix(1800000000, 0)
	legacy := jobAt(uuid(9), t0)
	if err := os.Mkdir(filepath.Join(dir, "used-"+legacy.ID), 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(filepath.Join(dir, "used-"+legacy.ID), t0, t0)
	if consume(managedPolicy(), legacy, t0, dir) {
		t.Fatal("legacy 3.2.x marker ignored")
	}
	t1 := t0.Add(72 * time.Hour)
	if !consume(managedPolicy(), jobAt(uuid(10), t1), t1, dir) {
		t.Fatal("admission")
	}
	if _, err := os.Stat(filepath.Join(dir, "used-"+legacy.ID)); !os.IsNotExist(err) {
		t.Fatal("legacy marker kept past retention")
	}
	if consume(managedPolicy(), legacy, t0.Add(time.Minute), dir) {
		t.Fatal("legacy job admitted after its marker was pruned")
	}
}

func TestReplayFailsClosedWhenStateCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1800000000, 0)
	// Simulated full or broken state: the minute slot cannot be created.
	if err := os.WriteFile(filepath.Join(dir, "slot-"+now.UTC().Format("200601021504")), nil, 0600); err != nil {
		t.Fatal(err)
	}
	j := jobAt(uuid(11), now)
	if consume(managedPolicy(), j, now, dir) {
		t.Fatal("admitted without slot")
	}
	if consume(managedPolicy(), j, now.Add(time.Minute), dir) {
		t.Fatal("a failed admission must consume the ID (fail closed)")
	}
	// Floor cannot be persisted: pruning is skipped and markers stay.
	dir2 := t.TempDir()
	if !consume(managedPolicy(), jobAt(uuid(12), now), now, dir2) {
		t.Fatal("admission")
	}
	if err := os.MkdirAll(filepath.Join(dir2, floorFile+".tmp", "blocker"), 0700); err != nil {
		t.Fatal(err)
	}
	later := now.Add(72 * time.Hour)
	consume(managedPolicy(), jobAt(uuid(13), later), later, dir2)
	if m, _ := filepath.Glob(filepath.Join(dir2, "u-*-"+uuid(12))); len(m) != 1 {
		t.Fatal("marker removed although the floor could not be written")
	}
	// A corrupt floor rejects everything.
	dir3 := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir3, floorFile), []byte("garbage"), 0600)
	if consume(managedPolicy(), jobAt(uuid(14), now), now, dir3) {
		t.Fatal("corrupt floor accepted")
	}
}

// --- release verification -------------------------------------------------------------

type fixture struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newFixture(t *testing.T) fixture {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{pub, priv}
}
func (f fixture) trust() trustStore {
	return trustStore{Schema: trustSchema, Keys: []trustedKey{{ID: keyID(f.pub), PublicKey: base64.StdEncoding.EncodeToString(f.pub), Source: "bootstrap", Added: 1}}}
}

func canonical(t *testing.T, v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := canonicalJSON(raw)
	if !ok {
		t.Fatalf("not canonical: %s", raw)
	}
	return c
}

// stage writes files plus a release.json signed by signer and returns the directory.
func stage(t *testing.T, signer fixture, version, target string, files map[string][]byte, mutate func(m map[string]any)) string {
	dir := t.TempDir()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var list []any
	for _, n := range names {
		sum := sha256.Sum256(files[n])
		list = append(list, map[string]any{"name": n, "size": len(files[n]), "sha256": hex.EncodeToString(sum[:])})
		if err := os.WriteFile(filepath.Join(dir, n), files[n], 0600); err != nil {
			t.Fatal(err)
		}
	}
	platform, arch := target[:len(target)-6], target[len(target)-5:]
	m := map[string]any{"schema": releaseSchema, "product": "patchplan-home", "edition": "home", "platform": platform, "arch": arch,
		"target": target, "version": version, "components": map[string]any{"agent": version, "guard": version, "api": 1},
		"files": list, "keyId": keyID(signer.pub)}
	if mutate != nil {
		mutate(m)
	}
	raw := canonical(t, m)
	if err := os.WriteFile(filepath.Join(dir, releaseName), raw, 0600); err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(signer.priv, raw))
	if err := os.WriteFile(filepath.Join(dir, signatureName), []byte(sig+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func safe(string) bool { return true }

func completeFiles(t *testing.T, target string) map[string][]byte {
	names, ok := requiredPackageFiles(target)
	if !ok {
		t.Fatalf("no release contents for %s", target)
	}
	files := map[string][]byte{}
	for _, n := range names {
		files[n] = []byte("fixture " + n)
	}
	return files
}

func TestReleaseVerification(t *testing.T) {
	owner := newFixture(t)
	attacker := newFixture(t)
	target := "linux-amd64"
	files := completeFiles(t, target)
	files["setup.sh"] = []byte("#!/bin/sh\n")
	verify := func(dir, mode, installed, expect string) int {
		_, code := verifyRelease(owner.trust(), dir, mode, installed, expect, target, safe)
		return code
	}
	if c := verify(stage(t, owner, "3.2.0", target, files, nil), "upgrade", "3.1.11", ""); c != releaseOK {
		t.Fatalf("valid upgrade rejected: %d", c)
	}
	// Compromised server: its own key, correct hashes and a self-consistent manifest.
	if c := verify(stage(t, attacker, "3.2.0", target, files, nil), "upgrade", "3.1.11", ""); c != releaseBadSignature {
		t.Fatalf("attacker key: %d", c)
	}
	// Attacker claims the owner's key ID but signs with its own key.
	forged := stage(t, attacker, "3.2.0", target, files, func(m map[string]any) { m["keyId"] = keyID(owner.pub) })
	if c := verify(forged, "upgrade", "3.1.11", ""); c != releaseBadSignature {
		t.Fatalf("forged key id: %d", c)
	}
	tampered := stage(t, owner, "3.2.0", target, files, nil)
	_ = os.WriteFile(filepath.Join(tampered, "setup.sh"), []byte("#!/bin/sh\nevil\n"), 0600)
	if c := verify(tampered, "upgrade", "3.1.11", ""); c != releaseFilesMismatch {
		t.Fatalf("tampered file: %d", c)
	}
	extra := stage(t, owner, "3.2.0", target, files, nil)
	_ = os.WriteFile(filepath.Join(extra, "extra.sh"), []byte("x"), 0600)
	if c := verify(extra, "upgrade", "3.1.11", ""); c != releaseFilesMismatch {
		t.Fatalf("extra file: %d", c)
	}
	missing := stage(t, owner, "3.2.0", target, files, nil)
	_ = os.Remove(filepath.Join(missing, "setup.sh"))
	if c := verify(missing, "upgrade", "3.1.11", ""); c != releaseFilesMismatch {
		t.Fatalf("missing file: %d", c)
	}
	subdir := stage(t, owner, "3.2.0", target, files, nil)
	_ = os.Mkdir(filepath.Join(subdir, "nested"), 0700)
	if c := verify(subdir, "upgrade", "3.1.11", ""); c != releaseFilesMismatch {
		t.Fatalf("directory entry: %d", c)
	}
	link := stage(t, owner, "3.2.0", target, files, nil)
	outside := filepath.Join(t.TempDir(), "outside")
	_ = os.WriteFile(outside, files["setup.sh"], 0600)
	_ = os.Remove(filepath.Join(link, "setup.sh"))
	_ = os.Symlink(outside, filepath.Join(link, "setup.sh"))
	if c := verify(link, "upgrade", "3.1.11", ""); c != releaseFilesMismatch {
		t.Fatalf("symlink: %d", c)
	}
	hard := stage(t, owner, "3.2.0", target, files, nil)
	_ = os.Link(filepath.Join(hard, "setup.sh"), filepath.Join(t.TempDir(), "second-name"))
	if c := verify(hard, "upgrade", "3.1.11", ""); c != releaseFilesMismatch {
		t.Fatalf("hard link: %d", c)
	}
	if c := verify(stage(t, owner, "3.2.0", "linux-arm64", files, nil), "upgrade", "3.1.11", ""); c != releaseWrongTarget {
		t.Fatalf("wrong architecture: %d", c)
	}
	enterprise := stage(t, owner, "3.2.0", target, files, func(m map[string]any) { m["edition"] = "enterprise" })
	if c := verify(enterprise, "upgrade", "3.1.11", ""); c != releaseBadManifest {
		t.Fatalf("wrong edition: %d", c)
	}
	if c := verify(stage(t, owner, "3.1.10", target, files, nil), "upgrade", "3.1.11", ""); c != releaseDowngrade {
		t.Fatalf("downgrade: %d", c)
	}
	if c := verify(stage(t, owner, "3.2.0", target, files, nil), "upgrade", "3.2.0", ""); c != releaseDowngrade {
		t.Fatalf("same version as upgrade: %d", c)
	}
	if c := verify(stage(t, owner, "3.2.0", target, files, nil), "repair", "3.2.0", ""); c != releaseOK {
		t.Fatalf("repair: %d", c)
	}
	if c := verify(stage(t, owner, "3.1.11", target, files, nil), "rollback", "3.2.0", "3.1.10"); c != releaseDowngrade {
		t.Fatalf("rollback to unexpected version: %d", c)
	}
	if c := verify(stage(t, owner, "3.1.11", target, files, nil), "rollback", "3.2.0", "3.1.11"); c != releaseOK {
		t.Fatalf("rollback to recorded version: %d", c)
	}
	// Non-canonical bytes are rejected even with a valid signature over them.
	nc := stage(t, owner, "3.2.0", target, files, nil)
	raw, _ := os.ReadFile(filepath.Join(nc, releaseName))
	spaced := bytes.Replace(raw, []byte(`,"edition"`), []byte(`, "edition"`), 1)
	_ = os.WriteFile(filepath.Join(nc, releaseName), spaced, 0600)
	_ = os.WriteFile(filepath.Join(nc, signatureName), []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(owner.priv, spaced))), 0600)
	if c := verify(nc, "upgrade", "3.1.11", ""); c != releaseBadManifest {
		t.Fatalf("non-canonical manifest: %d", c)
	}
	// K-06: correctly signed, but a required file is not in the signed list.
	incomplete := map[string][]byte{}
	for k, v := range files {
		if k != "maint-linux.py" {
			incomplete[k] = v
		}
	}
	if c := verify(stage(t, owner, "3.2.0", target, incomplete, nil), "upgrade", "3.1.11", ""); c != releaseFilesMismatch {
		t.Fatalf("signed but incomplete package: %d", c)
	}
	// A Windows package that is complete for Windows still needs the Windows file set.
	win := completeFiles(t, "windows-amd64")
	delete(win, "Maint-Windows.ps1")
	if _, c := verifyRelease(owner.trust(), stage(t, owner, "3.2.0", "windows-amd64", win, nil), "upgrade", "3.1.11", "", "windows-amd64", safe); c != releaseFilesMismatch {
		t.Fatalf("incomplete windows package: %d", c)
	}
	if _, c := verifyRelease(owner.trust(), stage(t, owner, "3.2.0", "windows-amd64", completeFiles(t, "windows-amd64"), nil), "upgrade", "3.1.11", "", "windows-amd64", safe); c != releaseOK {
		t.Fatalf("complete windows package: %d", c)
	}
	unsafeStage := stage(t, owner, "3.2.0", target, files, nil)
	if _, c := verifyRelease(owner.trust(), unsafeStage, "upgrade", "3.1.11", "", target, func(string) bool { return false }); c != releaseStagingUnsafe {
		t.Fatalf("unsafe staging: %d", c)
	}
	// Unsigned package (no release.sig) is rejected: there is no unsigned fallback.
	unsigned := stage(t, owner, "3.2.0", target, files, nil)
	_ = os.Remove(filepath.Join(unsigned, signatureName))
	if c := verify(unsigned, "upgrade", "3.1.11", ""); c != releaseBadSignature {
		t.Fatalf("unsigned: %d", c)
	}
}

func TestRotation(t *testing.T) {
	owner, next, attacker := newFixture(t), newFixture(t), newFixture(t)
	statement := func(signer fixture, seq int64, add []fixture, remove []string) ([]byte, []byte) {
		var keys []any
		for _, k := range add {
			keys = append(keys, map[string]any{"id": keyID(k.pub), "publicKey": base64.StdEncoding.EncodeToString(k.pub)})
		}
		if keys == nil {
			keys = []any{}
		}
		if remove == nil {
			remove = []string{}
		}
		raw := canonical(t, map[string]any{"schema": rotationSchema, "product": "patchplan-home", "edition": "home",
			"sequence": seq, "add": keys, "remove": remove, "signedBy": keyID(signer.pub)})
		return raw, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(signer.priv, raw)))
	}
	raw, sig := statement(owner, 1, []fixture{next}, []string{keyID(owner.pub)})
	store, code := verifyRotation(owner.trust(), raw, sig, 5)
	if code != releaseOK || len(store.Keys) != 1 || store.Keys[0].ID != keyID(next.pub) || store.Sequence != 1 {
		t.Fatalf("rotation: %d %+v", code, store)
	}
	if _, code := verifyRotation(store, raw, sig, 6); code != rotationInvalid {
		t.Fatal("replayed rotation accepted")
	}
	raw2, sig2 := statement(attacker, 2, []fixture{attacker}, nil)
	if _, code := verifyRotation(store, raw2, sig2, 6); code != rotationInvalid {
		t.Fatal("rotation signed by untrusted key accepted")
	}
	raw3, sig3 := statement(next, 2, nil, []string{keyID(next.pub)})
	if _, code := verifyRotation(store, raw3, sig3, 6); code != rotationInvalid {
		t.Fatal("rotation removing every key accepted")
	}
}

func TestTrustStoreValidation(t *testing.T) {
	f := newFixture(t)
	tr := f.trust()
	if !validTrust(tr) {
		t.Fatal("valid trust rejected")
	}
	tr.Keys[0].ID = "0000000000000000"
	if validTrust(tr) {
		t.Fatal("key id mismatch accepted")
	}
	if validTrust(trustStore{Schema: trustSchema}) {
		t.Fatal("empty trust accepted")
	}
}

func TestGuardVersionBinding(t *testing.T) {
	if !versionPattern.MatchString(guardVersion) {
		t.Fatal(guardVersion)
	}
}
