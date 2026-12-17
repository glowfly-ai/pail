// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestKM2V2(t *testing.T) {
	pub, k, _ := ed25519.GenerateKey(nil)
	pq, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	other, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	der, _ := x509.MarshalPKIXPublicKey(pq.PublicKey())
	spki, _ := x509.MarshalPKIXPublicKey(other.PublicKey())
	b64 := base64.StdEncoding.EncodeToString
	enc := func(x any) []byte {
		b, e := json.Marshal(x)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	now := time.Now().Unix()
	type obj = map[string]any
	entry := func(id string) obj {
		pk, _, _ := ed25519.GenerateKey(nil)
		return obj{"key_id": id, "role": id, "ed25519_public_key_base64": b64(pk), "ed_generation": 1, "ml_generation": 2, "ml_key_id": id + "-pq", "mldsa65_spki_base64": b64(spki)}
	}
	a, r := entry("issuer"), entry("record")
	p := obj{"bundle_version": 2, "policy_generation": 2, "issued_at_unix": now, "expires_at_unix": now + 7200, "keys": []obj{a, r}}
	sign := func() obj {
		b := enc(p)
		sig, e := pq.Sign(nil, append([]byte("pail-keyring-bundle:v2:"), b...), nil)
		if e != nil {
			t.Fatal(e)
		}
		return obj{"schema_version": 2, "root_key_id": "root", "root_pq_key_id": "root-pq", "payload_b64": b64(b), "root_sig_b64": b64(ed25519.Sign(k, b)), "root_pq_sig_b64": b64(sig)}
	}
	good := enc(sign())
	d := t.TempDir()
	write := func(path string, b []byte) {
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(d+"/pq", []byte(b64(der)))
	t.Setenv("PAIL_ROOT_PQ_PUBKEY_FILE", d+"/pq")
	if dir := os.Getenv("KM2_TEST_EXPORT"); dir != "" {
		write(dir+"/root.pub", []byte(b64(pub)))
		write(dir+"/root-pq.pub", []byte(b64(der)))
		write(dir+"/bundle-v2.json", good)
	}
	load := func(b []byte, want bool) {
		t.Helper()
		write(d+"/bundle", b)
		kr, e := LoadKeyringBundle(d+"/bundle", pub, d+"/state", BundlePolicy{MaxLifetime: 3 * time.Hour})
		if (e == nil) != want {
			t.Errorf("want %v got %v", want, e)
		}
		if want && e == nil {
			out := enc(kr.Keys)
			if !bytes.Contains(out, enc(a["mldsa65_spki_base64"])) || !bytes.Contains(out, []byte(`"ml_generation":2`)) || !bytes.Contains(out, []byte(`"ed_generation":1`)) || !bytes.Contains(out, []byte(`"issuer-pq"`)) {
				t.Error("lost fields")
			}
		}
	}
	load(good, true)
	load(good, true)
	if _, _, e := VerifyBundle(good, pub); e == nil {
		t.Error("legacy")
	}
	for _, field := range []string{"root_sig_b64", "root_pq_sig_b64"} {
		m := sign()
		s, _ := base64.StdEncoding.DecodeString(m[field].(string))
		s[0] ^= 1
		m[field] = b64(s)
		load(enc(m), false)
		delete(m, field)
		load(enc(m), false)
	}
	load(append([]byte(`{"schema_version":2,`), good[1:]...), false)
	load(append(good, '0'), false)
	m := sign()
	m["extra"] = 1
	load(enc(m), false)
	write(d+"/pq", []byte(b64(spki)))
	load(good, false)
	write(d+"/pq", []byte(b64(der)))
	p["bundle_version"] = 3
	delete(a, "ml_generation")
	load(enc(sign()), false)
	a["ml_generation"] = 2
	for _, v := range []int{0, 1} {
		p["policy_generation"] = v
		load(enc(sign()), false)
	}
	delete(p, "policy_generation")
	load(enc(sign()), false)
	p["policy_generation"] = 2
	p["bundle_version"] = 1
	load(enc(sign()), false)
	p["bundle_version"] = 2
	p["expires_at_unix"] = now + 3600
	load(enc(sign()), false)
	p["bundle_version"] = 3
	p["expires_at_unix"] = now - 1
	load(enc(sign()), false)
	load(good, true)
	write(d+"/state", []byte("bad"))
	load(good, false)
}
