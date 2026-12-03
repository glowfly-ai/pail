// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package main

import (
	"bytes"
	"sync"
)

// seenReportsMax bounds the memory of report ids: the gate's stop-report queue holds 64 reports, and a
// resend follows the first attempt within seconds.
const seenReportsMax = 4096

// seenReports remembers the report id and digest of recent non-mutating reports (neither fatal nor
// step-completing), oldest out first. A gate resends such a report under the same id when it did not hear
// the acknowledgement in time — while this agent may have queued the first one already. Without this
// memory the resend is stamped with a new agent sequence and recorded a second time by the issuer.
// The memory is not persisted: a resend that straddles an agent restart can still be recorded twice.
type seenReports struct {
	mu    sync.Mutex
	byID  map[string][]byte
	order []string
}

// check says whether the id was seen before and, if so, whether it came with the same content. An unseen id
// is remembered.
func (s *seenReports) check(id string, digest []byte) (known, same bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.byID[id]; ok {
		return true, bytes.Equal(old, digest)
	}
	if s.byID == nil {
		s.byID = map[string][]byte{}
	}
	s.byID[id] = append([]byte(nil), digest...)
	s.order = append(s.order, id)
	if len(s.order) > seenReportsMax {
		delete(s.byID, s.order[0])
		s.order = s.order[1:]
	}
	return false, false
}
