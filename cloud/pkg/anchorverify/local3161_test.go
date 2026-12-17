// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
//go:build localtsa

package anchorverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLocal3161(t *testing.T) {
	var chain []seal
	if err := json.Unmarshal(fixture(t, "chain.json"), &chain); err != nil || len(chain) == 0 {
		t.Fatal("fixture", err)
	}
	s := chain[0]
	keys := fixture(t, "keys.json")
	script, err := filepath.Abs("../../../anchor_saas/testdata/local3161.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"valid", "tamper", "wrong-root", "digest", "missing"} {
		t.Run(name, func(t *testing.T) {
			d := t.TempDir()
			r := s
			issue := exec.CommandContext(t.Context(), "sh", script)
			issue.Dir = d
			issue.Stdin = bytes.NewReader(r.Canon)
			if out, e := issue.CombinedOutput(); e != nil {
				t.Fatalf("issue: %v %s", e, out)
			} else {
				t.Logf("%s", out)
			}
			read := func(file string) []byte {
				b, e := os.ReadFile(filepath.Join(d, file))
				if e != nil || len(b) == 0 {
					t.Fatal(file, e)
				}
				return b
			}
			r.Status = "ok"
			r.Token = read("token.der")
			root := "root.pem"
			want := "FINDING"
			t.Logf("response=%d token=%d bytes", len(read("response.der")), len(r.Token))
			switch name {
			case "valid":
				want = "VERIFIED"
			case "tamper":
				r.Token[len(r.Token)-1] ^= 1
			case "wrong-root":
				root = "other.pem"
			case "digest":
				r.Token = read("other.der")
			case "missing":
				r.Token = nil
			}
			data, e := json.Marshal([]seal{r})
			if e != nil {
				t.Fatal(e)
			}
			called := false
			got := verifyWithTimestamp("seal", data, keys, func(b []byte, h [32]byte) bool {
				called = true
				if h != sha256.Sum256(r.Canon) || !bytes.Equal(b, r.Token) {
					t.Fatal("callback input")
				}
				c := exec.CommandContext(t.Context(), "openssl", "ts", "-verify", "-token_in", "-in", "-", "-digest", fmt.Sprintf("%x", h), "-CAfile", root)
				c.Dir = d
				c.Stdin = bytes.NewReader(b)
				out, e := c.CombinedOutput()
				t.Logf("ts -verify token: %v %s", e, out)
				if e != nil && (!bytes.Contains(out, []byte("Verification: FAILED")) || c.ProcessState.ExitCode() != 1) {
					t.Fatal("unexpected verification error")
				}
				return e == nil && bytes.Contains(out, []byte("Verification: OK"))
			})
			plain := Verify("seal", data, keys)
			t.Logf("check=%v injected=%s default=%s", called, got, plain)
			if called != (name != "missing") || got != want || plain != "FINDING" {
				t.Fatal("unexpected trust decision")
			}
		})
	}
}
