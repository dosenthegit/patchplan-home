package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCanonicalRules(t *testing.T) {
	good := []string{`{"a":1,"b":[{"c":"d"},{}],"e":{"f":null}}`, `{}`, `{"x":{"y":{"z":[1,2,{"k":true}]}},"z":0}`}
	for _, g := range good {
		if err := canonical([]byte(g)); err != nil {
			t.Fatalf("%s: %v", g, err)
		}
	}
	bad := []string{`{"b":1,"a":2}`, `{"a": 1}`, `{"a":1,"a":1}`, `{"a":1,"A":2}`, `{"a":{"k":1,"K":1}}`,
		`{"a":1}` + "\n", `{"a":1}{}`, "{\"a\":\"\u00e9\"}", `{"a":1.0e0}`, ``, `{"a":[1,2],"b":{"c":1,"c":2}}`}
	for _, b := range bad {
		if canonical([]byte(b)) == nil {
			t.Fatalf("accepted non-canonical %q", b)
		}
	}
}

func TestKeygenSignVerifyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k.pem")
	var out bytes.Buffer
	if err := run([]string{"keygen", key}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if run([]string{"keygen", key}, nil, &bytes.Buffer{}) == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	fields := strings.Fields(out.String())
	pub, _ := base64.StdEncoding.DecodeString(fields[1])
	if fields[0] != keyID(pub) {
		t.Fatal("key id mismatch")
	}
	doc := `{"keyId":"` + fields[0] + `","schema":"x"}`
	var sig bytes.Buffer
	if err := run([]string{"sign", key}, strings.NewReader(doc), &sig); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(sig.String()))
	if !ed25519.Verify(pub, []byte(doc), raw) {
		t.Fatal("signature invalid")
	}
	os.WriteFile(filepath.Join(dir, "d"), []byte(doc), 0o600)
	os.WriteFile(filepath.Join(dir, "s"), sig.Bytes(), 0o600)
	if err := run([]string{"verify", fields[1], filepath.Join(dir, "d"), filepath.Join(dir, "s")}, nil, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "d"), []byte(strings.Replace(doc, "x", "y", 1)), 0o600)
	if run([]string{"verify", fields[1], filepath.Join(dir, "d"), filepath.Join(dir, "s")}, nil, &bytes.Buffer{}) == nil {
		t.Fatal("tampered document verified")
	}
	if run([]string{"sign", key}, strings.NewReader(`{"keyId":"0000000000000000"}`), &bytes.Buffer{}) == nil {
		t.Fatal("signed a document naming another key")
	}
	if run([]string{"sign", key}, strings.NewReader(`{"b":1,"a":1}`), &bytes.Buffer{}) == nil {
		t.Fatal("signed a non-canonical document")
	}
	os.Chmod(key, 0o640)
	if run([]string{"sign", key}, strings.NewReader(`{}`), &bytes.Buffer{}) == nil {
		t.Fatal("used a group-readable private key")
	}
}
