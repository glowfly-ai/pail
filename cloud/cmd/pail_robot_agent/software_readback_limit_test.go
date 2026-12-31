// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// List row 142 (2026-12-27). The readback is the robot maker's small program that prints the version the
// controller runs, as one JSON line. swExecReadback took everything the program printed into memory and then
// cut the first line: a program that never stops printing made the agent hold 4 to 8 GiB before the time limit
// ended it (measured in the review of row 135), on robot computers with 1 GiB; and a version of 8 MiB was
// accepted and then refused by the Issuer as a whole observation.
//
// The rule these tests hold: the agent keeps the first line only, up to 4096 bytes (the line feed not counted);
// a longer first line is no reading; what comes after the first line is read and thrown away, so the program
// can end by itself and its exit status still decides; the agent's memory does not grow with the output.

// rbLineLimit is the longest first line the agent keeps. It is written here as a number, not taken from the
// code: a test that follows the constant passes whatever the constant becomes.
const rbLineLimit = 4096

// rbMaxAlloc is what one call may allocate in this test process, whatever the program prints. A call that
// keeps the output allocates at least the size of the output (8 MiB and more in the cases below); a call that
// keeps one line allocates some tens of KiB.
const rbMaxAlloc = 2 << 20

// rbLine is a line the readback accepts, exactly n bytes long, and the version it carries.
func rbLine(t *testing.T, n int) (string, string) {
	t.Helper()
	const head, tail = `{"version":"`, `","sha256":"ab"}`
	if n < len(head)+len(tail)+1 {
		t.Fatalf("a line of %d bytes cannot hold a version", n)
	}
	v := strings.Repeat("a", n-len(head)-len(tail))
	line := head + v + tail
	if len(line) != n {
		t.Fatalf("the line is %d bytes, want %d", len(line), n)
	}
	return line, v
}

// rbAlloc is how many bytes the test process allocated while f ran. No test of this package runs in parallel.
func rbAlloc(f func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// rbFlood prints lines without end: 128 x and eight times the path of the program, some hundred bytes to 1 KiB.
const rbFlood = `while :; do echo ` + "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" +
	"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" + `$0$0$0$0$0$0$0$0; done`

func TestSS_I2_ReadbackOutputLimit(t *testing.T) {
	dir := rbDir(t)
	const short = `{"version":"3.2.1","sha256":"ab"}`
	atLimit, vAtLimit := rbLine(t, rbLineLimit)
	overLimit, _ := rbLine(t, rbLineLimit+1)

	reported := func(t *testing.T, c swComponent, version string) {
		t.Helper()
		start := time.Now()
		r := swExecReadback(c)
		if r.State != "reported" || r.Version != version || r.SHA256 != "ab" {
			t.Fatalf("state=%s version of %d bytes sha256=%q, want reported with the version of %d bytes and ab", r.State, len(r.Version), r.SHA256, len(version))
		}
		rbEndedByItself(t, c.ID, start)
	}
	unavailable := func(t *testing.T, c swComponent) {
		t.Helper()
		start := time.Now()
		r := swExecReadback(c)
		rbRan(t, c)
		if r.State != "unavailable" || r.Version != "" || r.SHA256 != "" {
			t.Fatalf("state=%s version of %d bytes sha256=%q, want unavailable and nothing else", r.State, len(r.Version), r.SHA256)
		}
		rbEndedByItself(t, c.ID, start)
	}

	t.Run("T-RO-1 a first line of 4096 bytes is read", func(t *testing.T) {
		reported(t, rbProg(t, dir, "at-limit", `printf '%s\n' '`+atLimit+`'`, rbLongest), vAtLimit)
	})
	t.Run("T-RO-2 a first line of 4097 bytes is no reading", func(t *testing.T) {
		unavailable(t, rbProg(t, dir, "over-limit", rbMark+`printf '%s\n' '`+overLimit+`'`, rbLongest))
	})
	t.Run("T-RO-3 4096 bytes without a line feed are read", func(t *testing.T) {
		reported(t, rbProg(t, dir, "at-limit-nolf", `printf '%s' '`+atLimit+`'`, rbLongest), vAtLimit)
	})
	t.Run("T-RO-4 4097 bytes without a line feed are no reading", func(t *testing.T) {
		unavailable(t, rbProg(t, dir, "over-limit-nolf", rbMark+`printf '%s' '`+overLimit+`'`, rbLongest))
	})
	t.Run("T-RO-5 8 MiB after the first line are thrown away and the reading stands", func(t *testing.T) {
		c := rbProg(t, dir, "line-then-8mib", `echo '`+short+`'; head -c 8388608 /dev/zero`, rbLongest)
		if got := rbAlloc(func() { reported(t, c, "3.2.1") }); got >= rbMaxAlloc {
			t.Fatalf("the call allocated %d bytes for 8 MiB of output after the line, want under %d", got, rbMaxAlloc)
		}
	})
	t.Run("T-RO-6 a program that never stops printing is ended by the limit and costs no memory", func(t *testing.T) {
		c := rbProg(t, dir, "flood", rbMark+rbFlood, 2000)
		var r swRunning
		start := time.Now()
		got := rbAlloc(func() { r = swExecReadback(c) })
		took := time.Since(start)
		rbRan(t, c)
		t.Logf("flood: %+v after %v, %d bytes allocated", r, took, got)
		if r.State != "unavailable" || took < 2*time.Second || took > 20*time.Second {
			t.Fatalf("%+v after %v, want unavailable at the limit of 2 s, not before it and not long after", r, took)
		}
		if got >= rbMaxAlloc {
			t.Fatalf("the call allocated %d bytes while the program printed for 2 s, want under %d", got, rbMaxAlloc)
		}
	})
	t.Run("T-RO-7 a good line and then printing without end is no reading and costs no memory", func(t *testing.T) {
		c := rbProg(t, dir, "line-then-flood", rbMark+`echo '`+short+`'; `+rbFlood, 2000)
		var r swRunning
		start := time.Now()
		got := rbAlloc(func() { r = swExecReadback(c) })
		took := time.Since(start)
		rbRan(t, c)
		if r.State != "unavailable" || took < 2*time.Second || took > 20*time.Second {
			t.Fatalf("%+v after %v, want unavailable at the limit of 2 s: the program did not end", r, took)
		}
		if got >= rbMaxAlloc {
			t.Fatalf("the call allocated %d bytes, want under %d", got, rbMaxAlloc)
		}
	})
	t.Run("T-RO-8 a version of 8 MiB is no reading and costs no memory", func(t *testing.T) {
		c := rbProg(t, dir, "huge-version", rbMark+`printf '{"version":"'; head -c 8388608 /dev/zero | tr '\0' a; printf '","sha256":"ab"}\n'`, rbLongest)
		if got := rbAlloc(func() { unavailable(t, c) }); got >= rbMaxAlloc {
			t.Fatalf("the call allocated %d bytes for a first line of 8 MiB, want under %d", got, rbMaxAlloc)
		}
	})
	t.Run("T-RO-9 after a first line that is too long the next line is not taken for the first", func(t *testing.T) {
		unavailable(t, rbProg(t, dir, "long-then-good", rbMark+`printf '%s\n' '`+strings.Repeat("x", 5000)+`'; echo '`+short+`'`, rbLongest))
	})
	t.Run("T-RO-10 a first line that arrives in two pieces is one line", func(t *testing.T) {
		reported(t, rbProg(t, dir, "two-pieces", `printf '%s' '`+short[:17]+`'; sleep 1; printf '%s\n' '`+short[17:]+`'`, rbLongest), "3.2.1")
	})
	t.Run("T-RO-11 a line feed that arrives after 4096 bytes ends a line of 4096 bytes", func(t *testing.T) {
		reported(t, rbProg(t, dir, "full-then-lf", `printf '%s' '`+atLimit+`'; sleep 1; printf '\nmore text\n'`, rbLongest), vAtLimit)
	})
	t.Run("T-RO-12 4096 bytes and one more in a later piece are a line of 4097 bytes", func(t *testing.T) {
		unavailable(t, rbProg(t, dir, "full-then-one", rbMark+`printf '%s' '`+overLimit[:rbLineLimit]+`'; sleep 1; printf '%s\n' '`+overLimit[rbLineLimit:]+`'`, rbLongest))
	})
	t.Run("T-RO-13 a line of 4097 bytes is not cut to 4096 and read", func(t *testing.T) {
		// 4096 bytes that are a whole JSON value, then one space: cut at the limit, the line would be accepted
		unavailable(t, rbProg(t, dir, "good-then-space", rbMark+`printf '%s \n' '`+atLimit+`'`, rbLongest))
	})
	t.Run("T-RO-14 a good value and, in a later piece, enough spaces to pass the limit are no reading", func(t *testing.T) {
		// the first piece alone would be accepted; the line it begins is 4133 bytes long
		unavailable(t, rbProg(t, dir, "good-then-spaces", rbMark+`printf '%s' '`+short+`'; sleep 1; printf '%s\n' '`+strings.Repeat(" ", 4100)+`'`, rbLongest))
	})
}
