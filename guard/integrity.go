package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The installation manifest (patchplan-release-v1) is written by the local installer next to
// Guard. Its SHA-256 is pinned in the root/SYSTEM-protected Guard policy. Since 3.3.0 the package
// it came from is verified before installation against an Ed25519-signed release.json
// (release.go); the v1 manifest itself is an installation pin, not a signature.
func matchesFile(path, want string) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 67108864 {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 67108865))
	return err == nil && n == st.Size() && fmt.Sprintf("%x", h.Sum(nil)) == want
}
func installed(base string, p policy) bool {
	path := filepath.Join(base, p.Channel+".manifest.json")
	if !matchesFile(path, p.ManifestSHA256) {
		return false
	}
	b, err := os.ReadFile(path)
	var m struct {
		Target, Schema, Profile string
		Files                   map[string]string
	}
	if err != nil || len(b) > 8192 || fmt.Sprintf("%x", sha256.Sum256(b)) != p.ManifestSHA256 ||
		json.Unmarshal(b, &m) != nil || m.Schema != "patchplan-release-v1" || m.Profile != "home" || m.Target != runtime.GOOS+"-"+runtime.GOARCH {
		return false
	}
	if runtime.GOOS == "linux" {
		return matchesFile("/usr/local/lib/patchplan-home-agent-go/patchplan-agent", m.Files["patchplan-agent-"+m.Target])
	}
	root := `C:\Program Files\PatchplanHomeAgent - Windows Update`
	if p.Channel == "winget" {
		root = `C:\Program Files\PatchplanHomeAgent - WinGet System`
	}
	// Verify both the independently protected local deployment and its exact build.
	if !protectedPath(root, true) || !protectedPath(filepath.Join(root, "runner.json"), false) {
		return false
	}
	if !protectedPath(filepath.Join(base, "home.id"), false) || !protectedPath(filepath.Join(base, "manifest.json"), false) || !protectedPath(filepath.Join(base, "patchplan-guard.exe"), false) {
		return false
	}
	pin, err := os.ReadFile(filepath.Join(base, "home.id"))
	if err != nil || !strings.EqualFold(strings.TrimSpace(string(pin)), p.ManifestSHA256) || !matchesFile(filepath.Join(base, "manifest.json"), p.ManifestSHA256) || !matchesFile(filepath.Join(base, "patchplan-guard.exe"), m.Files["patchplan-guard.exe"]) {
		return false
	}
	for _, name := range []string{"patchplan-windows-inventory.exe", "Runner.ps1", "Transport.ps1", "Inventory.ps1"} {
		if !protectedPath(filepath.Join(root, name), false) || !matchesFile(filepath.Join(root, name), m.Files[name]) {
			return false
		}
	}
	return true
}
