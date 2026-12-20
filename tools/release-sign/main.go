// Command release-sign is the Patchplan Home release builder's signing tool.
//
// It runs only on the release builder. The private key never enters the repository, the server
// image or an agent package. Commands:
//
//	release-sign keygen <private-key.pem>        create a new Ed25519 key (PKCS#8 PEM, mode 0600, never overwrites)
//	release-sign pubkey <private-key.pem>        print "<keyId> <base64 raw public key>"
//	release-sign sign <private-key.pem>          read a canonical JSON document on stdin, print the base64 signature
//	release-sign verify <base64-public-key> <document> <signature-file>
//
// A document is canonical when it is ASCII JSON with sorted keys, no insignificant whitespace,
// no duplicate keys and no trailing data. Guard and the bootstrap verifier compare bytes, so the
// signer refuses anything else instead of normalising it silently.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

const maxDocument = 262144

func keyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// canonical reports whether raw is exactly the canonical encoding of its own content.
func canonical(raw []byte) error {
	if len(raw) == 0 || len(raw) > maxDocument {
		return errors.New("document size out of range")
	}
	for _, c := range raw {
		if c < 0x20 || c > 0x7e {
			return errors.New("document must be printable ASCII on one line")
		}
	}
	if err := noDuplicates(raw); err != nil {
		return err
	}
	if err := integersOnly(raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSuffix(buf.Bytes(), []byte("\n")), raw) {
		return errors.New("document is not canonical (sorted keys, no spaces)")
	}
	return nil
}

// integersOnly rejects fractions and exponents: every verifier must agree on the bytes.
func integersOnly(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if n, ok := tok.(json.Number); ok && !integerPattern.MatchString(string(n)) {
			return errors.New("only integer numbers are allowed")
		}
	}
}

var integerPattern = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,17})$`)

// noDuplicates rejects duplicate and case-variant keys in any object.
func noDuplicates(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		expect bool // next string token in an object is a key
	}
	var stack []*frame
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.expect {
			if delim, ok := tok.(json.Delim); ok && delim == '}' {
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].expect = true
				}
				continue
			}
			key := strings.ToLower(tok.(string))
			if top.keys[key] {
				return errors.New("duplicate or case-variant key")
			}
			top.keys[key] = true
			top.expect = false
			continue
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, &frame{object: true, keys: map[string]bool{}, expect: true})
				continue
			case '[':
				stack = append(stack, &frame{})
				continue
			default:
				stack = stack[:len(stack)-1]
			}
		}
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].expect = true
		}
	}
}

func readKey(path string) (ed25519.PrivateKey, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("private key must be a regular owner-only file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PKCS#8 PEM private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	return priv, nil
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: release-sign keygen|pubkey|sign|verify ...")
	}
	switch args[0] {
	case "keygen":
		if len(args) != 2 {
			return errors.New("usage: release-sign keygen <private-key.pem>")
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s %s\n", keyID(pub), base64.StdEncoding.EncodeToString(pub))
	case "pubkey":
		if len(args) != 2 {
			return errors.New("usage: release-sign pubkey <private-key.pem>")
		}
		priv, err := readKey(args[1])
		if err != nil {
			return err
		}
		pub := priv.Public().(ed25519.PublicKey)
		fmt.Fprintf(stdout, "%s %s\n", keyID(pub), base64.StdEncoding.EncodeToString(pub))
	case "sign":
		if len(args) != 2 {
			return errors.New("usage: release-sign sign <private-key.pem> < document")
		}
		priv, err := readKey(args[1])
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, maxDocument+1))
		if err != nil {
			return err
		}
		if err := canonical(raw); err != nil {
			return err
		}
		pub := priv.Public().(ed25519.PublicKey)
		var doc map[string]any
		if json.Unmarshal(raw, &doc) == nil {
			if id, ok := doc["keyId"]; ok && id != keyID(pub) {
				return errors.New("document keyId does not match the signing key")
			}
		}
		sig := ed25519.Sign(priv, raw)
		if !ed25519.Verify(pub, raw, sig) {
			return errors.New("signature self-check failed")
		}
		fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(sig))
	case "verify":
		if len(args) != 4 {
			return errors.New("usage: release-sign verify <base64-public-key> <document> <signature-file>")
		}
		pub, err := base64.StdEncoding.Strict().DecodeString(args[1])
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("invalid public key")
		}
		raw, err := os.ReadFile(args[2])
		if err != nil {
			return err
		}
		sigRaw, err := os.ReadFile(args[3])
		if err != nil {
			return err
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(string(sigRaw), "\n"))
		if err != nil || len(sig) != ed25519.SignatureSize {
			return errors.New("invalid signature encoding")
		}
		if err := canonical(raw); err != nil {
			return err
		}
		if !ed25519.Verify(ed25519.PublicKey(pub), raw, sig) {
			return errors.New("signature does not verify")
		}
		fmt.Fprintf(stdout, "OK %s\n", keyID(pub))
	default:
		return errors.New("unknown command")
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "release-sign:", err)
		os.Exit(1)
	}
}
