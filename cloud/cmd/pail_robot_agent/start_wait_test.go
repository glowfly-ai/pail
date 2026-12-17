// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"bytes"
	"errors"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// startWait is what a start told the test: whether the address accepted a connection
// while the process ran, and how the process ended (-1: it was still running when the
// test stopped it).
type startWait struct {
	exitCode int
	reached  bool
	output   string
}

// startUntilListening decides on events, not on the speed of the machine. It returns as
// soon as addr accepts a connection or the process ends; hang only bounds a start that
// does neither. When the address was reached, the process must also still be running
// minAlive after it started (the "keeps running" half of the old fixed-time check);
// running, when given, is called while it still runs. The process is stopped at the end.
func startUntilListening(t *testing.T, argv, env []string, addr string, minAlive, hang time.Duration, running func()) startWait {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	// Own process group: stopping the start also stops anything it left behind, so Wait
	// (which waits for the output copy) cannot hang on a child holding the pipe.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	started := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	exited := func(err error) startWait {
		var exit *exec.ExitError
		code := 0
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return startWait{exitCode: code, output: out.String()}
	}

	deadline := started.Add(hang)
	reached := false
	for !reached {
		select {
		case err := <-done:
			return exited(err)
		default:
		}
		if dialable(addr) {
			reached = true
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !reached {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		return startWait{exitCode: -1, output: out.String()}
	}
	select {
	case err := <-done:
		r := exited(err)
		r.reached = true
		return r
	case <-time.After(time.Until(started.Add(minAlive))):
	}
	if running != nil {
		running()
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	<-done
	return startWait{exitCode: -1, reached: true, output: out.String()}
}

// S4: a process that ends at once is reported as ended, never as a running listener.
func TestStartWaitReportsAnEarlyExit(t *testing.T) {
	r := startUntilListening(t, []string{"/bin/sh", "-c", "exit 3"}, nil, "127.0.0.1:"+freePort(t), 4*time.Second, 60*time.Second, nil)
	if r.exitCode != 3 || r.reached {
		t.Fatalf("early exit: exit %d reached %t, want exit 3 reached false", r.exitCode, r.reached)
	}
}

// S5: a process that stays up without listening is stopped at the hang bound and is not "reached".
func TestStartWaitBoundsAStartThatNeverListens(t *testing.T) {
	began := time.Now()
	r := startUntilListening(t, []string{"/bin/sh", "-c", "sleep 30"}, nil, "127.0.0.1:"+freePort(t), 4*time.Second, time.Second, nil)
	took := time.Since(began)
	if r.reached || r.exitCode != -1 {
		t.Fatalf("silent process: exit %d reached %t, want exit -1 reached false", r.exitCode, r.reached)
	}
	if took > 10*time.Second {
		t.Fatalf("the hang bound of 1 s took %v", took)
	}
}
