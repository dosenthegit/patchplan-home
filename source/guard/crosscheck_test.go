package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestPythonCanonicalAcceptedByGuard checks that the bootstrap verifier's canonical encoder
// (packaging/release_verify.py) and Guard agree byte for byte, so a release that the launcher
// accepts is also accepted by the installed Guard and vice versa.
func TestPythonCanonicalAcceptedByGuard(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("BLOCKED: python3 not available")
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	stage := filepath.Join(dir, "stage")
	script := `
import hashlib, json, os, runpy, sys
V = runpy.run_path(sys.argv[1])
stage, kid = sys.argv[2], sys.argv[3]
os.mkdir(stage, 0o700)
files = {n: ('fixture ' + n).encode() for n in V['required_package_files']('linux-amd64')}
files['setup.sh'] = b'#!/bin/sh\n'
for n, b in files.items():
    open(os.path.join(stage, n), 'wb').write(b)
doc = dict(schema='patchplan-home-release-v2', product='patchplan-home', edition='home', platform='linux', arch='amd64',
           target='linux-amd64', version='3.2.0', components=dict(agent='3.2.0', guard='3.2.0', api=1),
           files=[dict(name=n, size=len(b), sha256=hashlib.sha256(b).hexdigest()) for n, b in sorted(files.items())], keyId=kid)
open(os.path.join(stage, 'release.json'), 'wb').write(V['canonical'](doc))
`
	cmd := exec.Command(python, "-I", "-c", script, filepath.Join("..", "packaging", "release_verify.py"), stage, keyID(pub))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("python fixture: %v %s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(stage, "release.json"))
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw)) + "\n"
	if err := os.WriteFile(filepath.Join(stage, "release.sig"), []byte(sig), 0o600); err != nil {
		t.Fatal(err)
	}
	trust := trustStore{Schema: trustSchema, Keys: []trustedKey{{ID: keyID(pub), PublicKey: base64.StdEncoding.EncodeToString(pub), Source: "bootstrap"}}}
	if m, code := verifyRelease(trust, stage, "install", "none", "", "linux-amd64", func(string) bool { return true }); code != releaseOK || m.Version != "3.2.0" {
		t.Fatalf("Guard rejected the Python-canonical release: %d", code)
	}
}
