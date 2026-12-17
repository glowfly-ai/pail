// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestKM2CLI(t *testing.T) {
	d := t.TempDir()
	run := func(args ...string) string {
		c := exec.Command(d+"/cli", args...)
		c.Dir = d
		b, e := c.CombinedOutput()
		if e != nil {
			t.Fatal(e, string(b))
		}
		return string(b)
	}
	if b, e := exec.Command("go", "build", "-o", d+"/cli", ".").CombinedOutput(); e != nil {
		t.Fatal(e, string(b))
	}
	out := run("gen-root", "--pq", "--out", "key")
	for _, line := range strings.Split(out, "\n") {
		if n, v, ok := strings.Cut(line, "="); ok && strings.HasPrefix(n, "ROOT_") {
			if e := os.WriteFile(d+"/"+n, []byte(v), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	if f, e := os.Stat(d + "/key.pq"); e != nil || f.Mode().Perm() != 0600 {
		t.Fatal("seed mode")
	}
	pk, _, _ := ed25519.GenerateKey(nil)
	p := fmt.Sprintf(`{"bundle_version":1,"expires_at_unix":%d,"policy_generation":2,"keys":[{"key_id":"a","role":"issuer","ed25519_public_key_base64":"%s"}]}`, time.Now().Unix()+300, base64.StdEncoding.EncodeToString(pk))
	if e := os.WriteFile(d+"/p", []byte(p), 0600); e != nil {
		t.Fatal(e)
	}
	run("sign", "--both", "--payload", "p", "--root", "key", "--root-pq", "key.pq", "--out", "bundle")
	for _, name := range []string{"bundle", "bundle.v2"} {
		run("verify", "--root-pub", "ROOT_PUBKEY_B64", "--root-pq-pub", "ROOT_PQ_PUBKEY_B64", "--bundle", name)
		b, _ := os.ReadFile(d + "/" + name)
		var env map[string]any
		json.Unmarshal(b, &env)
		raw, _ := base64.StdEncoding.DecodeString(env["payload_b64"].(string))
		if !strings.Contains(string(raw), base64.StdEncoding.EncodeToString(pk)) || strings.Contains(string(raw), "policy_generation") != (name == "bundle.v2") {
			t.Fatal(name)
		}
	}
}
