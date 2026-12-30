package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// releaseCommand implements:
//
//	patchplan-guard release-verify <staging-dir> <install|upgrade|repair|rollback> <installed|none> [expected]
//	patchplan-guard rotation-verify <statement.json> <statement.sig>
//	patchplan-guard trust-show
//
// It never writes trust state: the local maintenance tool (root/SYSTEM) writes the store that
// rotation-verify prints, after an administrator ran it locally.
func releaseCommand(args []string, trustDir string, out io.Writer) int {
	trust, ok := readTrust(trustDir)
	if !ok {
		return releaseTrustInvalid
	}
	switch args[0] {
	case "trust-show":
		if len(args) != 1 {
			return releaseUsage
		}
		for _, k := range trust.Keys {
			fmt.Fprintf(out, "%s %s %s\n", k.ID, k.Source, k.PublicKey)
		}
		return releaseOK
	case "release-verify":
		if len(args) != 4 && len(args) != 5 {
			return releaseUsage
		}
		expect := ""
		if len(args) == 5 {
			expect = args[4]
		}
		m, code := verifyRelease(trust, args[1], args[2], args[3], expect, hostTarget(), func(p string) bool { return protectedPath(p, true) })
		if code != releaseOK {
			return code
		}
		b, _ := json.Marshal(map[string]any{"version": m.Version, "target": m.Target, "keyId": m.KeyID,
			"agent": m.Components.Agent, "guard": m.Components.Guard, "api": m.Components.API})
		fmt.Fprintln(out, string(b))
		return releaseOK
	case "rotation-verify":
		if len(args) != 3 {
			return releaseUsage
		}
		raw, err1 := os.ReadFile(args[1])
		sig, err2 := os.ReadFile(args[2])
		if err1 != nil || err2 != nil || len(raw) > 16384 || len(sig) > 256 {
			return rotationInvalid
		}
		next, code := verifyRotation(trust, raw, sig, time.Now().UnixMilli())
		if code != releaseOK {
			return code
		}
		b, err := json.Marshal(next)
		if err != nil {
			return rotationInvalid
		}
		fmt.Fprintln(out, string(b))
		return releaseOK
	}
	return releaseUsage
}
