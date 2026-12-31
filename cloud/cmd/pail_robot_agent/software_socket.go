// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// The declaration socket of the software_inventory module (function LLD v3 §3.3): one operation, declare;
// peers outside the allowed group are cut off; at most 5 requests a second and 4 KiB a request. What a
// peer declares is recorded as said; PAIL does not say whether the change was authorized.

const (
	swSockMaxBytes = 4 << 10
	swSockPerSec   = 5
)

// swReadbackMaxLine is the longest first line of a readback program the agent keeps, in bytes (the line feed
// not counted). A longer first line is no reading.
const swReadbackMaxLine = 4 << 10

type swSocket struct {
	ln   net.Listener
	gid  int
	m    *swModule
	mu   sync.Mutex
	hits []time.Time
	wg   sync.WaitGroup
}

func startSWSocket(path string, gid int, m *swModule) (*swSocket, error) {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o660)
	if os.Geteuid() == 0 {
		_ = os.Chown(path, 0, gid)
	}
	s := &swSocket{ln: ln, gid: gid, m: m}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *swSocket) Close() { _ = s.ln.Close(); s.wg.Wait() }

func (s *swSocket) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.handle(c)
	}
}

func (s *swSocket) allow(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := s.hits[:0]
	for _, h := range s.hits {
		if now.Sub(h) < time.Second {
			keep = append(keep, h)
		}
	}
	s.hits = keep
	if len(s.hits) >= swSockPerSec {
		return false
	}
	s.hits = append(s.hits, now)
	return true
}

func swAnswer(c net.Conn, m map[string]any) {
	b, _ := json.Marshal(m)
	_, _ = c.Write(append(b, '\n'))
}

func swRefuse(c net.Conn, why string) { swAnswer(c, map[string]any{"ok": false, "error": why}) }

func (s *swSocket) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if !swPeerInGroup(c, s.gid) {
		return // cut off, no answer
	}
	if !s.allow(time.Now()) {
		swRefuse(c, "rate")
		return
	}
	line, err := bufio.NewReader(io.LimitReader(c, swSockMaxBytes+1)).ReadBytes('\n')
	if len(line) > swSockMaxBytes {
		swRefuse(c, "too_large")
		return
	}
	if err != nil && !errors.Is(err, io.EOF) {
		swRefuse(c, "read")
		return
	}
	var req struct {
		Op          string `json:"op"`
		ComponentID string `json:"component_id"`
		Phase       string `json:"phase"`
		NewVersion  string `json:"new_version"`
		Actor       string `json:"actor"`
		Reason      string `json:"reason"`
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil {
		swRefuse(c, "json")
		return
	}
	if req.Op != "declare" {
		swRefuse(c, "op")
		return
	}
	if req.Phase != "before" && req.Phase != "after" {
		swRefuse(c, "phase")
		return
	}
	measured, ok := s.m.Declare(swDecl{component: req.ComponentID, phase: req.Phase, actor: req.Actor, reason: req.Reason,
		newVersion: req.NewVersion})
	if !ok {
		swRefuse(c, "component")
		return
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second)) // measuring a large file may have used up the first one
	swAnswer(c, map[string]any{"ok": true, "measured": measured, "pending_evidence": s.m.cfg.Queue.Len(),
		"note": "recorded by the issuer only when the report reaches it; a declaration is recorded as said, not checked"})
}

// swPeerInGroup: the peer's primary or supplementary groups include gid.
func swPeerInGroup(c net.Conn, gid int) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	uid, gids, err := swPeerCred(uc)
	if err != nil {
		return false
	}
	for _, g := range gids {
		if g == gid {
			return true
		}
	}
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		if ids, err := u.GroupIds(); err == nil {
			for _, g := range ids {
				if g == strconv.Itoa(gid) {
					return true
				}
			}
		}
	}
	return false
}

// swFirstLine receives the standard output of a readback program. It keeps the first line, up to
// swReadbackMaxLine bytes, and throws the rest away: what the agent holds does not grow with what the program
// prints (list row 142: a program that never stopped printing made the agent hold 4 to 8 GiB until the time
// limit ended it). It never refuses a write, so the program is not blocked and can end by itself.
type swFirstLine struct {
	buf  []byte
	done bool // the line feed of the first line was seen, or the line is over the limit
	over bool // the first line is longer than swReadbackMaxLine
}

func (w *swFirstLine) Write(p []byte) (int, error) {
	if w.done {
		return len(p), nil
	}
	line := p
	if i := bytes.IndexByte(p, '\n'); i >= 0 {
		line, w.done = p[:i], true
	}
	if len(w.buf)+len(line) > swReadbackMaxLine {
		w.done, w.over = true, true
		return len(p), nil
	}
	w.buf = append(w.buf, line...)
	return len(p), nil
}

// swExecReadback runs the manifest's readback program directly (no shell), with an empty environment, no
// input and a time limit, as the user pail-oem when the agent runs as root. The first output line is
// {"version": "...", "sha256": "..."}, at most swReadbackMaxLine bytes long; anything else makes the running
// layer unavailable. Output after the first line and the error output are read and not kept.
func swExecReadback(c swComponent) swRunning {
	rb := c.Readback
	if rb == nil {
		return swRunning{State: "unavailable"}
	}
	limit := time.Duration(rb.TimeoutMs) * time.Millisecond
	if limit <= 0 || limit > 30*time.Second {
		limit = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, rb.Exec, rb.Args...)
	cmd.Env, cmd.Dir, cmd.Stdin = []string{}, filepath.Dir(rb.Exec), nil
	cmd.WaitDelay = 200 * time.Millisecond
	if os.Geteuid() == 0 {
		if u, err := user.Lookup("pail-oem"); err == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		}
	}
	var first swFirstLine
	cmd.Stdout = &first
	// The error output is read and thrown away, through a pipe as before (cmd.Output did so): the program cannot
	// write into the agent's own error output, nothing of it is kept, and a child that is left holding it makes
	// the call fail after WaitDelay, as a child that holds the standard output does.
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil || first.over {
		return swRunning{State: "unavailable"}
	}
	var r struct {
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
	}
	if json.Unmarshal(first.buf, &r) != nil || r.Version == "" {
		return swRunning{State: "unavailable"}
	}
	// What was read is written again, into an observation, and the Issuer refuses an observation over 16 KiB.
	// Written the way the agent writes it (encoding/json: each of <, > and & becomes six bytes), the reading
	// must still fit in the limit of the line: otherwise the refused record stays at the head of the robot's
	// observation queue and nothing behind it is recorded.
	vb, _ := json.Marshal(r.Version)
	sb, _ := json.Marshal(r.SHA256)
	if len(vb)+len(sb) > swReadbackMaxLine {
		return swRunning{State: "unavailable"}
	}
	return swRunning{State: "reported", Version: r.Version, SHA256: r.SHA256}
}
