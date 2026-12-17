// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package crypto

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	strict "encoding/json/v2"
	"errors"
	"fmt"
	"github.com/glowfly/pail/services/pkg/ag1"
	"os"
	"regexp"
	"strings"
)

const BundleDomainV2 = "pail-keyring-bundle:v2:"

type BundleEnvelopeV2 struct {
	BundleEnvelope
	RootPQKeyID  string `json:"root_pq_key_id"`
	RootPQSigB64 string `json:"root_pq_sig_b64"`
}

var mlID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func ParsePQPublic(s string) (*mldsa.PublicKey, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e == nil && len(b) == 1974 && base64.StdEncoding.EncodeToString(b) == s {
		v, e := x509.ParsePKIXPublicKey(b)
		if k, ok := v.(*mldsa.PublicKey); ok && e == nil && k.Parameters() == mldsa.MLDSA65() {
			return k, nil
		}
	}
	return nil, errors.New("bundle: invalid ML-DSA-65 SPKI")
}

// ParseIssuerPQPublic never applies trial parameters to a root or another role.
func ParseIssuerPQPublic(s string) (*mldsa.PublicKey, error) {
	if !ag1.TrialBuild {
		return ParsePQPublic(s)
	}
	if len(s) <= base64.StdEncoding.EncodedLen(2614) {
		b, err := base64.StdEncoding.Strict().DecodeString(s)
		if err == nil {
			v, err := x509.ParsePKIXPublicKey(b)
			if k, ok := v.(*mldsa.PublicKey); ok && err == nil {
				canonical, err := x509.MarshalPKIXPublicKey(k)
				if err == nil && base64.StdEncoding.EncodeToString(canonical) == s {
					for _, suite := range []uint16{1, 2, 3} {
						if params, ok := ag1.PermitParameters(suite); ok && params == k.Parameters() {
							return k, nil
						}
					}
				}
			}
		}
	}
	return nil, errors.New("bundle: invalid issuer ML-DSA SPKI")
}
func VerifyConfiguredBundle(b []byte, pub ed25519.PublicKey, path string) (*BundlePayload, []byte, error) {
	var probe struct {
		Version int `json:"schema_version"`
	}
	if e := strict.Unmarshal(b, &probe); e != nil {
		return nil, nil, fmt.Errorf("bundle: parse envelope: %w", e)
	}
	if probe.Version != 2 {
		return VerifyBundle(b, pub)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return nil, nil, e
	}
	pq, e := ParsePQPublic(strings.TrimSpace(string(raw)))
	if e != nil {
		return nil, nil, e
	}
	return VerifyBundleV2(b, pub, pq)
}
func VerifyBundleV2(b []byte, pub ed25519.PublicKey, pq *mldsa.PublicKey) (*BundlePayload, []byte, error) {
	var v BundleEnvelopeV2
	if e := strict.Unmarshal(b, &v, strict.RejectUnknownMembers(true)); e != nil {
		return nil, nil, e
	}
	if v.SchemaVersion != 2 || v.RootKeyID == "" || v.RootPQKeyID == "" || len(pub) != 32 || pq == nil || pq.Parameters() != mldsa.MLDSA65() {
		return nil, nil, ErrBundleSignature
	}
	dec := base64.StdEncoding.Strict().DecodeString
	raw, e := dec(v.PayloadB64)
	sig, f := dec(v.RootSigB64)
	q, g := dec(v.RootPQSigB64)
	if e != nil || f != nil || g != nil || !ed25519.Verify(pub, raw, sig) || mldsa.Verify(pq, append([]byte(BundleDomainV2), raw...), q, nil) != nil {
		return nil, nil, ErrBundleSignature
	}
	p, e := ParsePayloadV2(raw)
	if e != nil {
		return nil, nil, e
	}
	return p, raw, nil
}
func ParsePayloadV2(raw []byte) (*BundlePayload, error) {
	var p BundlePayload
	if e := strict.Unmarshal(raw, &p, strict.RejectUnknownMembers(true)); e != nil {
		return nil, e
	}
	if p.PolicyGeneration == 0 {
		return nil, errors.New("bundle: missing policy generation")
	}
	var lists map[string]json.RawMessage
	if e := json.Unmarshal(raw, &lists); e != nil {
		return nil, e
	}
	for i, list := range [][]KeyringEntry{p.Keys, p.RevokedKeys} {
		var entries []map[string]json.RawMessage
		if len(list) == 0 {
			continue
		}
		if e := json.Unmarshal(lists[[]string{"keys", "revoked_keys"}[i]], &entries); e != nil {
			return nil, e
		}
		for j, k := range list {
			switch k.Role {
			case "issuer", "record", "operator":
			default:
				return nil, errors.New("bundle: invalid v2 role")
			}
			for _, name := range []string{"ed_generation", "ml_generation", "ml_key_id", "mldsa65_spki_base64"} {
				if _, ok := entries[j][name]; ok {
					if k.EdGeneration == 0 || k.MLGeneration == 0 || !mlID.MatchString(k.MLKeyID) {
						return nil, errors.New("bundle: incomplete ML fields")
					}
					parse := ParsePQPublic
					if k.Role == "issuer" {
						parse = ParseIssuerPQPublic
					}
					if _, e := parse(k.MLDSA65SPKIBase64); e != nil {
						return nil, e
					}
					break
				}
			}
		}
	}
	return validatePayload(p)
}
func LegacyProjection(p BundlePayload) BundlePayload {
	p.PolicyGeneration = 0
	strip := func(in []KeyringEntry) []KeyringEntry {
		var out []KeyringEntry
		for _, k := range in {
			out = append(out, KeyringEntry{KeyID: k.KeyID, Role: k.Role, PublicKeyB64: k.PublicKeyB64})
		}
		return out
	}
	p.Keys = strip(p.Keys)
	p.RevokedKeys = strip(p.RevokedKeys)
	return p
}
