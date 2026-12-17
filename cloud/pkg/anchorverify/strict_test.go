// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package anchorverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"
)

func TestSealAmbiguity(t *testing.T) {
	c := fixture(t, "chain.json")
	k := fixture(t, "keys.json")
	i := bytes.LastIndex(c, []byte(`"tsa_status"`))
	bad := append(append([]byte{}, c[:i]...), append([]byte(`"tsa_status":"ok",`), c[i:]...)...)
	if Verify("seal", bad, k) != "FINDING" {
		t.Fatal("duplicate status accepted")
	}
}
func TestTimestampBinding(t *testing.T) {
	var a []json.RawMessage
	json.Unmarshal(fixture(t, "chain.json"), &a)
	var m map[string]json.RawMessage
	json.Unmarshal(a[2], &m)
	var canon []byte
	json.Unmarshal(m["canon_b64"], &canon)
	sum := sha256.Sum256(canon)
	m["tsa_status"] = json.RawMessage(`"ok"`)
	keys := fixture(t, "keys.json")
	check := func(token []byte, h [32]byte) bool { return bytes.Equal(token, h[:]) }
	for _, want := range []string{"VERIFIED_TSA_PENDING", "FINDING"} {
		m["tsa_token_b64"], _ = json.Marshal(sum[:])
		a[2], _ = json.Marshal(m)
		b, _ := json.Marshal(a)
		if got := verifyWithTimestamp("seal", b, keys, check); got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
		if Verify("seal", b, keys) == "VERIFIED" {
			t.Fatal("untrusted timestamp")
		}
		sum[0] ^= 1
	}
}
