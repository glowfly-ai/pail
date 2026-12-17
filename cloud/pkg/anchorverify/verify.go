// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
// Package anchorverify checks offline evidence using independently pinned keys.
package anchorverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

const (
	pending = "VERIFIED_TSA_PENDING"
	finding = "FINDING"
	cannot  = "CANNOT_VERIFY"
)

type trust struct {
	Previous         []json.RawMessage
	history          []*trust
	check            func([]byte, [32]byte) bool
	waiting          bool
	Ed25519, MLDSA65 []byte
	Log              []string `json:"log_vkeys"`
	Origin           string
	Generation       uint64
	pq               *mldsa.PublicKey
	logs             map[string]ed25519.PublicKey
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func (k *trust) load(raw []byte) bool {
	if !unique(raw) || json.Unmarshal(raw, k) != nil || len(k.Ed25519) != 32 || k.Generation == 0 || k.Origin == "" || strings.ContainsAny(k.Origin, ":\r\n") || len(k.Log) == 0 {
		return false
	}
	return k.parseKeys()
}
func (k *trust) parseKeys() bool {
	seen := map[string]bool{string(k.Ed25519): true, string(k.MLDSA65): true}
	var last uint64
	for _, raw := range k.Previous {
		var old trust
		if !unique(raw) || json.Unmarshal(raw, &old) != nil || len(old.Previous) != 0 || old.Generation <= last || old.Generation >= k.Generation || old.Origin != k.Origin || !slices.Equal(old.Log, k.Log) || len(old.Ed25519) != 32 || seen[string(old.Ed25519)] || seen[string(old.MLDSA65)] || !old.parseKeys() {
			return false
		}
		last = old.Generation
		seen[string(old.Ed25519)], seen[string(old.MLDSA65)] = true, true
		k.history = append(k.history, &old)
	}
	key, e := x509.ParsePKIXPublicKey(k.MLDSA65)
	if e != nil {
		return false
	}
	k.pq, _ = key.(*mldsa.PublicKey)
	if k.pq == nil || k.pq.Parameters() != mldsa.MLDSA65() {
		return false
	}
	k.logs = make(map[string]ed25519.PublicKey)
	for _, v := range k.Log {
		p := strings.SplitN(v, "+", 3)
		if len(p) != 3 || p[0] == "" {
			return false
		}
		b, e := base64.StdEncoding.DecodeString(p[2])
		if e != nil || len(b) != 33 || b[0] != 1 || digest(append([]byte(p[0]+"\n"), b...))[:8] != p[1] {
			return false
		}
		k.logs[p[0]+":"+p[1]] = b[1:]
	}
	return true
}

func (k *trust) at(g uint64) *trust {
	if k.Generation == g {
		return k
	}
	for _, p := range k.history {
		if p.Generation == g {
			return p
		}
	}
	return nil
}

// Reconstruct the sole permitted PAIL-SIG v1 header rather than trusting
// algorithm choices, key IDs, lengths or generations supplied by the sender.
func (k *trust) dual(purpose uint16, msg, wire []byte) bool {
	be := binary.BigEndian
	h := be.AppendUint16([]byte("PAIL-SIG\x01"), purpose)
	h = append(be.AppendUint64(h, 1), 2) // policy version, not key generation
	for i, key := range [][]byte{k.Ed25519, k.MLDSA65} {
		h = be.AppendUint16(h, uint16(i+1))
		h = be.AppendUint64(h, k.Generation)
		h = append(append(h, 64), digest(key)...)
	}
	h = be.AppendUint32(h, uint32(len(msg)))
	h = append(h, msg...)
	if len(wire) != len(h)+3377 || !bytes.HasPrefix(wire, h) {
		return false
	}
	s := wire[len(h):]
	return be.Uint16(s) == 64 && be.Uint16(s[66:]) == 3309 && ed25519.Verify(k.Ed25519, h, s[2:66]) && mldsa.Verify(k.pq, h, s[68:], nil) == nil
}

type seal struct {
	Renews                    []string
	Generation, Seq, Size     uint64
	Canon                     []byte `json:"canon_b64"`
	Envelope                  []byte `json:"envelope_b64"`
	Status                    string `json:"tsa_status"`
	Token                     []byte `json:"tsa_token_b64,omitempty"`
	Checkpoint, MLDSA65, Root []byte
	Time                      int64 `json:"sealed_unix_ms"`
	Consistency               [][]byte
}

func (k *trust) note(s seal) bool {
	body := fmt.Sprintf("%s\n%d\n%s\n", k.Origin, s.Size, base64.StdEncoding.EncodeToString(s.Root))
	tail, ok := strings.CutPrefix(string(s.Checkpoint), body+"\n")
	if !ok || !strings.HasSuffix(tail, "\n") || mldsa.Verify(k.pq, s.Checkpoint, s.MLDSA65, nil) != nil {
		return false
	}
	valid := false
	for _, line := range strings.Split(strings.TrimSuffix(tail, "\n"), "\n") {
		f := strings.Split(line, " ")
		if len(f) != 3 || f[0] != "—" {
			return false
		}
		sig, e := base64.StdEncoding.DecodeString(f[2])
		if e != nil || len(sig) != 68 {
			return false
		}
		if pub := k.logs[fmt.Sprintf("%s:%x", f[1], sig[:4])]; pub != nil {
			if !ed25519.Verify(pub, []byte(body), sig[4:]) {
				return false
			}
			valid = true
		}
	}
	return valid
}
func (k *trust) chain(items []json.RawMessage) (seal, bool) {
	prev := strings.Repeat("0", 64)
	var last seal
	for i, b := range items {
		var s seal
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if !unique(b) || dec.Decode(&s) != nil || s.Seq != uint64(i+1) || s.Generation < last.Generation || len(s.Root) != 32 || s.Time <= 0 || s.Time < last.Time {
			return seal{}, false
		}
		canon := fmt.Sprintf("pail-saas-seal:v1:%s:%d:%x:%s:%d:%s:%d", k.Origin, s.Size, s.Root, digest(s.Checkpoint), s.Time, prev, s.Generation)
		signer := k.at(s.Generation)
		if last.Seq != 0 && last.Generation != s.Generation {
			want := []string{prev}
			if len(last.Token) > 0 {
				want = append(want, digest(last.Token))
			}
			if !slices.Equal(s.Renews, want) {
				return seal{}, false
			}
			raw, _ := json.Marshal(want)
			canon += ":renews:" + string(raw)
		} else if s.Renews != nil {
			return seal{}, false
		}
		if signer == nil || string(s.Canon) != canon || !signer.dual(3, s.Canon, s.Envelope) || !signer.note(s) || !consistent(last, s) {
			return seal{}, false
		}
		switch s.Status {
		case "pending":
			if s.Token != nil {
				return seal{}, false
			}
			k.waiting = true
		case "ok":
			if len(s.Token) == 0 || k.check == nil || !k.check(s.Token, sha256.Sum256(s.Canon)) {
				return seal{}, false
			}
		default:
			return seal{}, false
		}
		last = s
		prev = digest(b)
	}
	return last, len(items) > 0
}

// Verify accepts a JSON seal array or an export ZIP. No external timestamp
// authority is trusted in this profile; pending is never full verification.
func Verify(mode string, data, keys []byte) string {
	return verifyWithTimestamp(mode, data, keys, nil)
}
func verifyWithTimestamp(mode string, data, keys []byte, check func([]byte, [32]byte) bool) string {
	k := trust{check: check}
	if !k.load(keys) {
		return cannot
	}
	switch mode {
	case "seal":
		var items []json.RawMessage
		if json.Unmarshal(data, &items) == nil {
			if _, ok := k.chain(items); ok {
				return k.result()
			}
		}
	case "export":
		if k.archive(data) {
			return k.result()
		}
	default:
		return cannot
	}
	return finding
}

func (k *trust) result() string {
	if k.waiting {
		return pending
	}
	return "VERIFIED"
}

// Reject ambiguous fields before encoding/json can apply last-key-wins.
func unique(b []byte) bool {
	if !json.Valid(b) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if t, _ := d.Token(); t != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		t, e := d.Token()
		name, ok := t.(string)
		name = strings.ToLower(name)
		if e != nil || !ok || seen[name] {
			return false
		}
		seen[name] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
	}
	return true
}
