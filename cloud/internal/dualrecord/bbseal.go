// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package dualrecord

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"github.com/glowfly/pail/services/internal/blackbox"
)

type JournalSeal struct {
	Issuer string `json:"issuer_key_id"`
	Key    struct {
		ID         string `json:"id"`
		Generation uint64 `json:"generation"`
		SPKI       []byte `json:"spki_b64"`
	} `json:"record_key"`
	Segments [2]uint64 `json:"segments"`
	Head     string    `json:"last_head_hex"`
	Count    int       `json:"checkpoints"`
	Proofs   [][]byte  `json:"proofs_b64"`
}

// InspectLegacy checks position, head, count, signature and tail before signing.
func InspectLegacy(dir string, p ed25519.PublicKey) (s JournalSeal, err error) {
	a := blackbox.Attestor{Trusted: []ed25519.PublicKey{p}}
	torn, e := blackbox.WalkDir(dir, func(r blackbox.Record) error {
		if r.Type == blackbox.RecordCheckpoint || r.Type == blackbox.RecordCheckpointPQ {
			return errInvalid
		}
		if e := a.Observe(r); e != nil {
			return e
		}
		if r.Type == blackbox.RecordCheckpointV2 {
			if s.Count == 0 {
				s.Segments[0] = r.SegmentSeq
			}
			s.Segments[1] = r.SegmentSeq
			s.Count++
			s.Head = hex.EncodeToString(r.PrevHash[:])
		}
		return nil
	})
	if e != nil {
		return s, e
	}
	if torn || s.Count == 0 || a.Coverage().Tail() != 0 {
		return s, errInvalid
	}
	return s, nil
}
func (s JournalSeal) Verify(dir string, p ed25519.PublicKey, q *mldsa.PublicKey) error {
	a, e := InspectLegacy(dir, p)
	if e != nil {
		return e
	}
	der, e := x509.MarshalPKIXPublicKey(q)
	if e != nil || !bytes.Equal(der, s.Key.SPKI) || a.Segments != s.Segments || s.Count != a.Count || s.Head != a.Head || s.Issuer == "" || s.Key.ID == "" || s.Key.Generation == 0 {
		return errInvalid
	}
	return VerifyJournal(dir, p, q, s.Proofs)
}
