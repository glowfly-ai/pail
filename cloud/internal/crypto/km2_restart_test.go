// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package crypto

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestKM2ProcessRestart(t *testing.T) {
	if d := os.Getenv("KM2_CHILD_DIR"); d != "" {
		pub, e := ReadRootPubFile(d + "/ed")
		if e != nil {
			t.Fatal(e)
		}
		for _, name := range []string{"latest", "prior", "lower"} {
			k, e := LoadKeyringBundle(d+"/"+name, pub, d+"/state", BundlePolicy{RequireState: true, MaxLifetime: time.Hour})
			if (e == nil) != (name == "latest") || (k != nil) != (name == "latest") {
				t.Fatal(name, e)
			}
		}
		return
	}
	d := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)
	pq, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	der, _ := x509.MarshalPKIXPublicKey(pq.PublicKey())
	enc := base64.StdEncoding.EncodeToString
	write := func(n string, b []byte) {
		if e := os.WriteFile(d+"/"+n, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("ed", []byte(enc(pub)))
	write("pq", []byte(enc(der)))
	t.Setenv("PAIL_ROOT_PQ_PUBKEY_FILE", d+"/pq")
	for name, v := range map[string][2]uint64{"latest": {2, 2}, "prior": {1, 2}, "lower": {3, 1}} {
		body, _ := json.Marshal(BundlePayload{BundleVersion: v[0], PolicyGeneration: v[1], ExpiresAtUnix: time.Now().Unix() + 900, Keys: []KeyringEntry{{KeyID: "k", Role: "issuer", PublicKeyB64: enc(pub)}}})
		sig, _ := pq.Sign(nil, append([]byte("pail-keyring-bundle:v2:"), body...), nil)
		b, _ := json.Marshal(BundleEnvelopeV2{BundleEnvelope: BundleEnvelope{SchemaVersion: 2, RootKeyID: "r", PayloadB64: enc(body), RootSigB64: enc(ed25519.Sign(priv, body))}, RootPQKeyID: "q", RootPQSigB64: enc(sig)})
		write(name, b)
	}
	if _, e := InitBundleFloor(d+"/latest", pub, d+"/state"); e != nil {
		t.Fatal(e)
	}
	c := exec.Command(os.Args[0], "-test.run=^TestKM2ProcessRestart$", "-test.v")
	c.Env = append(os.Environ(), "KM2_CHILD_DIR="+d)
	if b, e := c.CombinedOutput(); e != nil {
		t.Fatal(e, string(b))
	} else {
		t.Log(string(b))
	}
}
