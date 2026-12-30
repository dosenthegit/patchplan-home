package main

// Release verification (Home 3.3.0, P0-A: H-01, H-05, N-02).
//
// Guard is the already-trusted local verifier on an installed host. It verifies a staged
// package against Ed25519 keys pinned in a root/SYSTEM-protected trust directory before any
// byte of the package is executed. The server only distributes packages; it can neither add
// nor replace a trusted key. Key rotation requires a statement signed by an already trusted
// key (verify-rotation) or a local administrator action in the maintenance tool.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	releaseSchema  = "patchplan-home-release-v2"
	trustSchema    = "patchplan-home-trust-v1"
	rotationSchema = "patchplan-home-key-rotation-v1"
	releaseName    = "release.json"
	signatureName  = "release.sig"
	maxRelease     = 262144
	maxFile        = 128 << 20
)

type releaseFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type releaseComponents struct {
	Agent string `json:"agent"`
	Guard string `json:"guard"`
	API   int    `json:"api"`
}
type releaseManifest struct {
	Schema     string            `json:"schema"`
	Product    string            `json:"product"`
	Edition    string            `json:"edition"`
	Platform   string            `json:"platform"`
	Arch       string            `json:"arch"`
	Target     string            `json:"target"`
	Version    string            `json:"version"`
	Components releaseComponents `json:"components"`
	Files      []releaseFile     `json:"files"`
	KeyID      string            `json:"keyId"`
}
// K-06: the single, versioned definition of a complete Home release, embedded verbatim from
// packaging/release-contents.json (scripts/check-shared-sources.py enforces the copy).
//
//go:embed release-contents.json
var releaseContentsJSON []byte

type releaseContents struct {
	Schema       string              `json:"schema"`
	Product      string              `json:"product"`
	Edition      string              `json:"edition"`
	Targets      []string            `json:"targets"`
	Package      string              `json:"package"`
	Launchers    []string            `json:"launchers"`
	Metadata     []string            `json:"metadata"`
	PackageFiles map[string][]string `json:"packageFiles"`
}

// requiredPackageFiles lists the files every signed package for target must contain. Installed
// verifiers require this minimum set, so a correctly signed but incomplete package is refused.
func requiredPackageFiles(target string) ([]string, bool) {
	var c releaseContents
	if strictDecode(bytes.TrimSpace(releaseContentsJSON), &c, 65536) != nil || c.Schema != "patchplan-home-release-contents-v1" ||
		c.Product != "patchplan-home" || c.Edition != "home" {
		return nil, false
	}
	known := false
	for _, t := range c.Targets {
		known = known || t == target
	}
	platform, _, _ := strings.Cut(target, "-")
	names := c.PackageFiles[platform]
	if !known || len(names) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, strings.ReplaceAll(n, "{target}", target))
	}
	return out, true
}

type trustedKey struct {
	ID        string `json:"id"`
	PublicKey string `json:"publicKey"`
	Source    string `json:"source"`
	Added     int64  `json:"added"`
}
type trustStore struct {
	Schema   string       `json:"schema"`
	Sequence int64        `json:"sequence"`
	Keys     []trustedKey `json:"keys"`
}
type rotationKey struct {
	ID        string `json:"id"`
	PublicKey string `json:"publicKey"`
}
type rotationStatement struct {
	Schema   string        `json:"schema"`
	Product  string        `json:"product"`
	Edition  string        `json:"edition"`
	Sequence int64         `json:"sequence"`
	Add      []rotationKey `json:"add"`
	Remove   []string      `json:"remove"`
	SignedBy string        `json:"signedBy"`
}

var (
	versionPattern  = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$`)
	fileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	keyIDPattern    = regexp.MustCompile(`^[a-f0-9]{16}$`)
	hexPattern      = regexp.MustCompile(`^[a-f0-9]{64}$`)
	integerPattern  = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,17})$`)
)

// Exit codes for release subcommands (distinct from admission codes).
const (
	releaseOK            = 0
	releaseUsage         = 30
	releaseTrustInvalid  = 31
	releaseBadManifest   = 32
	releaseBadSignature  = 33
	releaseWrongTarget   = 34
	releaseFilesMismatch = 35
	releaseDowngrade     = 36
	releaseStagingUnsafe = 37
	rotationInvalid      = 38
)

// keyID is the first 16 hex characters of SHA-256 over the raw 32-byte public key.
func keyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// canonicalJSON re-encodes a strictly decoded document with sorted keys and no spaces.
// Signed documents must already be in this form: the verifier compares bytes.
func canonicalJSON(raw []byte) ([]byte, bool) {
	var v any
	if strictDecode(raw, &v, maxRelease) != nil {
		return nil, false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&v) != nil || enc.Encode(v) != nil {
		return nil, false
	}
	// Integers only: the bootstrap verifier and the signer reject fractions and exponents.
	nd := json.NewDecoder(bytes.NewReader(raw))
	nd.UseNumber()
	for {
		tok, err := nd.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		if n, ok := tok.(json.Number); ok && !integerPattern.MatchString(string(n)) {
			return nil, false
		}
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	for _, c := range out {
		if c > 0x7e {
			return nil, false // signed documents are ASCII only
		}
	}
	return out, true
}

func parseSignature(raw []byte) ([]byte, bool) {
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	sig, err := base64.StdEncoding.Strict().DecodeString(string(raw))
	return sig, err == nil && len(sig) == ed25519.SignatureSize
}

func validTrust(t trustStore) bool {
	if t.Schema != trustSchema || t.Sequence < 0 || len(t.Keys) == 0 || len(t.Keys) > 8 {
		return false
	}
	ids := map[string]bool{}
	for _, k := range t.Keys {
		pub, err := base64.StdEncoding.Strict().DecodeString(k.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize || k.ID != keyID(pub) || ids[k.ID] ||
			(k.Source != "bootstrap" && k.Source != "rotation" && k.Source != "local") {
			return false
		}
		ids[k.ID] = true
	}
	return true
}

func readTrust(dir string) (trustStore, bool) {
	var t trustStore
	path := filepath.Join(dir, "release-keys.json")
	if !protectedPath(path, false) {
		return t, false
	}
	b, err := os.ReadFile(path)
	if err != nil || strictDecode(b, &t, 16384) != nil || !validTrust(t) {
		return t, false
	}
	return t, true
}

func (t trustStore) key(id string) (ed25519.PublicKey, bool) {
	for _, k := range t.Keys {
		if k.ID == id {
			pub, _ := base64.StdEncoding.Strict().DecodeString(k.PublicKey)
			return ed25519.PublicKey(pub), true
		}
	}
	return nil, false
}

func semver(v string) ([3]int, bool) {
	var out [3]int
	m := versionPattern.FindStringSubmatch(v)
	if m == nil {
		return out, false
	}
	for i := 0; i < 3; i++ {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out, true
}

func compareVersions(a, b string) (int, bool) {
	x, ok1 := semver(a)
	y, ok2 := semver(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if x[i] != y[i] {
			if x[i] < y[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func validManifest(m releaseManifest) bool {
	if m.Schema != releaseSchema || m.Product != "patchplan-home" || m.Edition != "home" ||
		(m.Platform != "linux" && m.Platform != "windows") || (m.Arch != "amd64" && m.Arch != "arm64") ||
		m.Target != m.Platform+"-"+m.Arch || !versionPattern.MatchString(m.Version) ||
		!versionPattern.MatchString(m.Components.Agent) || !versionPattern.MatchString(m.Components.Guard) ||
		m.Components.API != 1 || !keyIDPattern.MatchString(m.KeyID) || len(m.Files) == 0 || len(m.Files) > 64 {
		return false
	}
	names := map[string]bool{}
	for i, f := range m.Files {
		lower := strings.ToLower(f.Name)
		if !fileNamePattern.MatchString(f.Name) || names[lower] || f.Name == releaseName || f.Name == signatureName ||
			f.Size <= 0 || f.Size > maxFile || !hexPattern.MatchString(f.SHA256) || (i > 0 && m.Files[i-1].Name >= f.Name) {
			return false // sorted, unique (case-insensitively, for Windows), bounded
		}
		names[lower] = true
	}
	return true
}

// verifyStagedFile hashes one staged file without following links and rejects hard links.
func verifyStagedFile(dir string, f releaseFile) bool {
	path := filepath.Join(dir, f.Name)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() != f.Size || !singleLink(st) {
		return false
	}
	h, err := openNoFollow(path)
	if err != nil {
		return false
	}
	defer h.Close()
	st2, err := h.Stat()
	if err != nil || !os.SameFile(st, st2) || st2.Size() != f.Size {
		return false
	}
	sum := sha256.New()
	n, err := io.Copy(sum, io.LimitReader(h, f.Size+1))
	return err == nil && n == f.Size && hex.EncodeToString(sum.Sum(nil)) == f.SHA256
}

// verifyRelease checks a staged directory against trust. mode is install, upgrade, repair or
// rollback; installed is the current version ("none" for install); expect pins the exact
// version for rollback. target is the host's GOOS-GOARCH.
func verifyRelease(trust trustStore, staging, mode, installed, expect, target string, stagingSafe func(string) bool) (releaseManifest, int) {
	var m releaseManifest
	if !stagingSafe(staging) {
		return m, releaseStagingUnsafe
	}
	raw, err := os.ReadFile(filepath.Join(staging, releaseName))
	if err != nil || len(raw) > maxRelease {
		return m, releaseBadManifest
	}
	canonical, ok := canonicalJSON(raw)
	if !ok || !bytes.Equal(canonical, raw) || strictDecode(raw, &m, maxRelease) != nil || !validManifest(m) {
		return m, releaseBadManifest
	}
	sigRaw, err := os.ReadFile(filepath.Join(staging, signatureName))
	sig, okSig := parseSignature(sigRaw)
	pub, known := trust.key(m.KeyID)
	if err != nil || !okSig || !known || !ed25519.Verify(pub, raw, sig) {
		return m, releaseBadSignature
	}
	if m.Target != target {
		return m, releaseWrongTarget
	}
	// Exactly the signed files plus release.json and release.sig; nothing else, no directories.
	entries, err := os.ReadDir(staging)
	if err != nil || len(entries) != len(m.Files)+2 {
		return m, releaseFilesMismatch
	}
	for _, f := range m.Files {
		if !verifyStagedFile(staging, f) {
			return m, releaseFilesMismatch
		}
	}
	required, ok := requiredPackageFiles(m.Target)
	if !ok {
		return m, releaseBadManifest
	}
	listed := map[string]bool{}
	for _, f := range m.Files {
		listed[f.Name] = true
	}
	for _, n := range required {
		if !listed[n] {
			return m, releaseFilesMismatch // signed, but not a complete Home package (K-06)
		}
	}
	switch mode {
	case "install":
		if installed != "none" {
			return m, releaseUsage
		}
	case "upgrade", "repair", "rollback":
		c, ok := compareVersions(m.Version, installed)
		if !ok {
			return m, releaseUsage
		}
		if mode == "upgrade" && c <= 0 || mode == "repair" && c != 0 || mode == "rollback" && (c >= 0 || m.Version != expect) {
			return m, releaseDowngrade
		}
	default:
		return m, releaseUsage
	}
	return m, releaseOK
}

// verifyRotation checks a rotation statement against current trust and returns the new store.
func verifyRotation(trust trustStore, raw, sigRaw []byte, now int64) (trustStore, int) {
	var r rotationStatement
	canonical, ok := canonicalJSON(raw)
	if !ok || !bytes.Equal(canonical, raw) || strictDecode(raw, &r, 16384) != nil ||
		r.Schema != rotationSchema || r.Product != "patchplan-home" || r.Edition != "home" || r.Sequence <= trust.Sequence {
		return trust, rotationInvalid
	}
	sig, okSig := parseSignature(sigRaw)
	pub, known := trust.key(r.SignedBy)
	if !okSig || !known || !ed25519.Verify(pub, raw, sig) {
		return trust, rotationInvalid
	}
	removed := map[string]bool{}
	for _, id := range r.Remove {
		if _, ok := trust.key(id); !ok || removed[id] {
			return trust, rotationInvalid
		}
		removed[id] = true
	}
	next := trustStore{Schema: trustSchema, Sequence: r.Sequence}
	for _, k := range trust.Keys {
		if !removed[k.ID] {
			next.Keys = append(next.Keys, k)
		}
	}
	for _, k := range r.Add {
		pub, err := base64.StdEncoding.Strict().DecodeString(k.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize || k.ID != keyID(pub) {
			return trust, rotationInvalid
		}
		if _, exists := next.key(k.ID); exists {
			return trust, rotationInvalid
		}
		next.Keys = append(next.Keys, trustedKey{ID: k.ID, PublicKey: k.PublicKey, Source: "rotation", Added: now})
	}
	sort.Slice(next.Keys, func(i, j int) bool { return next.Keys[i].ID < next.Keys[j].ID })
	if !validTrust(next) {
		return trust, rotationInvalid
	}
	return next, releaseOK
}

func hostTarget() string { return runtime.GOOS + "-" + runtime.GOARCH }
