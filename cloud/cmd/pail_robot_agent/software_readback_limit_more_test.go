// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

// List row 142, after its independent review (2026-12-27). The reviewer planted 22 defects of his own and 14 passed
// the first test of this row: the error output kept whole in memory (the row's own defect on the other stream),
// a write larger than the limit refused although its first line was short, the limit counted in characters, the
// limit across pieces held only when the crossing piece carried the line feed, the program cut off when its
// line passed the limit. The cases T-RO-15 to T-RO-23 are the reviewer's; T-RO-18 holds the answer of before
// this row (see there). T-RO-24 and T-RO-25 hold what the review found beyond the line: read and written again
// into an observation, a reading must still be small.

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSS_I3_ReadbackOutputLimitMore(t *testing.T) {
	dir := rbDir(t)
	const short = `{"version":"3.2.1","sha256":"ab"}`
	atLimit, _ := rbLine(t, rbLineLimit)
	overLimit, _ := rbLine(t, rbLineLimit+1)
	call := func(c swComponent) swRunning {
		t.Helper()
		start := time.Now()
		r := swExecReadback(c)
		rbEndedByItself(t, c.ID, start)
		return r
	}

	t.Run("T-RO-15 a short first line and 9000 more bytes in the same write are read", func(t *testing.T) {
		// a program with buffered output writes everything at once when it ends
		c := rbProg(t, dir, "one-write", `printf '%s\n%s\n' '`+short+`' '`+strings.Repeat("y", 9000)+`'`, rbLongest)
		if r := call(c); r.State != "reported" || r.Version != "3.2.1" {
			t.Fatalf("%+v, want reported 3.2.1", r)
		}
	})
	t.Run("T-RO-16 64 MiB on the error output cost no memory", func(t *testing.T) {
		c := rbProg(t, dir, "err-flood", `head -c 67108864 /dev/zero >&2; echo '`+short+`'`, rbLongest)
		var r swRunning
		if got := rbAlloc(func() { r = call(c) }); got >= rbMaxAlloc || r.State != "reported" {
			t.Fatalf("%+v, %d bytes allocated for 64 MiB on the error output, want reported and under %d", r, got, rbMaxAlloc)
		}
	})
	t.Run("T-RO-17 the error output of the program does not reach the agent's own", func(t *testing.T) {
		c := rbProg(t, dir, "err-mark", `echo 'PAIL-RB-STDERR-MARK' >&2; echo '`+short+`'`, rbLongest)
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		keep := os.Stderr
		os.Stderr = pw
		r := call(c)
		os.Stderr = keep
		pw.Close()
		got, _ := io.ReadAll(pr)
		pr.Close()
		if r.State != "reported" || strings.Contains(string(got), "PAIL-RB-STDERR-MARK") {
			t.Fatalf("%+v; on the agent's error output: %q", r, got)
		}
	})
	t.Run("T-RO-18 a child left behind that holds only the error output is no reading, as before this row", func(t *testing.T) {
		// Before row 142 the error output was read through a pipe (cmd.Output), so a child that kept it open made
		// the call fail after its short wait; a child that keeps the standard output open does the same (row 135).
		// The first version of this row gave the program the null device and answered "reported" here, a change
		// for output within the limit that the design said did not exist. The answer of before is kept. The
		// child sleeps 5 s; the call must not wait for it.
		c := rbProg(t, dir, "err-child", rbMark+`echo '`+short+`'; sleep 5 >/dev/null &`, rbLongest)
		start := time.Now()
		r := call(c)
		rbRan(t, c)
		if r.State != "unavailable" || time.Since(start) > 4*time.Second {
			t.Fatalf("%+v after %v, want unavailable before the child ends", r, time.Since(start))
		}
	})
	t.Run("T-RO-19 the limit counts bytes, not characters", func(t *testing.T) {
		// 2000 characters of two bytes each and ASCII up to 4096 and 4097 bytes
		const head, tail = `{"version":"`, `","sha256":"ab"}`
		two := strings.Repeat("\u00e9", 2000)
		for _, n := range []int{rbLineLimit, rbLineLimit + 1} {
			v := two + strings.Repeat("a", n-len(head)-len(tail)-len(two))
			c := rbProg(t, dir, "bytes-"+map[bool]string{true: "at", false: "over"}[n == rbLineLimit], rbMark+`printf '%s\n' '`+head+v+tail+`'`, rbLongest)
			r := call(c)
			rbRan(t, c)
			if want := map[bool]string{true: "reported", false: "unavailable"}[n == rbLineLimit]; r.State != want {
				t.Fatalf("a line of %d bytes and %d characters: %s, want %s", n, n-2000, r.State, want)
			}
		}
	})
	t.Run("T-RO-20 4096 bytes and one more byte in a later piece, without a line feed, are 4097 bytes", func(t *testing.T) {
		c := rbProg(t, dir, "two-pieces-nolf", rbMark+`printf '%s' '`+overLimit[:rbLineLimit]+`'; sleep 1; printf '%s' '`+overLimit[rbLineLimit:]+`'`, rbLongest)
		r := call(c)
		rbRan(t, c)
		if r.State != "unavailable" {
			t.Fatalf("%+v, want unavailable", r)
		}
	})
	t.Run("T-RO-21 a program whose line passed the limit is not cut off: it writes again and ends by itself", func(t *testing.T) {
		c := rbProg(t, dir, "long-then-work", rbMark+`printf '%s' '`+strings.Repeat("x", 5000)+`'; sleep 1; echo more; echo more; : > "$0.finished"`, rbLongest)
		r := call(c)
		rbRan(t, c)
		if _, err := os.Stat(c.Readback.Exec + ".finished"); err != nil || r.State != "unavailable" {
			t.Fatalf("%+v, reached its end: %v; want unavailable and a program that reached its end", r, err == nil)
		}
	})
	t.Run("T-RO-22 an empty first line is the first line", func(t *testing.T) {
		c := rbProg(t, dir, "empty-first", rbMark+`echo; echo '`+short+`'`, rbLongest)
		r := call(c)
		rbRan(t, c)
		if r.State != "unavailable" {
			t.Fatalf("%+v, want unavailable", r)
		}
	})
	t.Run("T-RO-23 a carriage return is part of the line: it does not end it, and it counts", func(t *testing.T) {
		if r := call(rbProg(t, dir, "cr-inside", `printf '{"version":\r"3.2.1"}\n'`, rbLongest)); r.State != "reported" || r.Version != "3.2.1" {
			t.Fatalf("a carriage return inside the value: %+v, want reported", r)
		}
		c := rbProg(t, dir, "cr-at-limit", rbMark+`printf '%s\r\n' '`+atLimit+`'`, rbLongest)
		r := call(c)
		rbRan(t, c)
		if r.State != "unavailable" {
			t.Fatalf("4096 bytes, CR, LF: %+v, want unavailable (4097 bytes with the carriage return)", r)
		}
	})
}

// What was read is written again: the agent puts the version and the hash into an observation, and the Issuer
// refuses an observation over 16 KiB. encoding/json writes each of the characters <, > and & as six bytes, so a
// line within the limit could become an observation of 24 KiB that the Issuer refused in every round, and no
// later observation of that robot was recorded (measured in the review with the real Issuer handler).
func TestSS_I4_ReadbackWrittenSize(t *testing.T) {
	dir := rbDir(t)
	const head, mid, tail = `{"version":"`, `","sha256":"`, `"}`
	sum := strings.Repeat("0", 64)
	t.Run("T-RO-24 a line of 4096 bytes whose version is written six times as large is no reading", func(t *testing.T) {
		v := strings.Repeat("<", rbLineLimit-len(head)-len(mid)-len(sum)-len(tail))
		c := rbProg(t, dir, "angle", rbMark+`printf '%s\n' '`+head+v+mid+sum+tail+`'`, rbLongest)
		r := swExecReadback(c)
		rbRan(t, c)
		written, _ := json.Marshal(map[string]any{"version": r.Version, "sha256": r.SHA256})
		if r.State != "unavailable" || len(written) > rbLineLimit {
			t.Fatalf("state=%s; written into an observation the reading takes %d bytes, want unavailable", r.State, len(written))
		}
	})
	t.Run("T-RO-25 a version with a few such characters is read as it is", func(t *testing.T) {
		c := rbProg(t, dir, "few", `printf '%s\n' '`+head+`3.2.1 <beta> R&D`+mid+sum+tail+`'`, rbLongest)
		if r := swExecReadback(c); r.State != "reported" || r.Version != "3.2.1 <beta> R&D" || r.SHA256 != sum {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("T-RO-26 the written size of the version and the hash together may be 4096 bytes, not 4097", func(t *testing.T) {
		// 600 characters < are written as 3600 bytes; with the two quotes of each string and the hash "ab" the
		// reading is written in 3606 bytes plus the plain characters of the version
		for _, plain := range []int{490, 491} {
			v := strings.Repeat("<", 600) + strings.Repeat("a", plain)
			c := rbProg(t, dir, map[int]string{490: "written-at", 491: "written-over"}[plain], rbMark+`printf '%s\n' '`+head+v+mid+`ab`+tail+`'`, rbLongest)
			r := swExecReadback(c)
			rbRan(t, c)
			if want := map[int]string{490: "reported", 491: "unavailable"}[plain]; r.State != want {
				t.Fatalf("written in %d bytes: %s, want %s", 3606+plain, r.State, want)
			}
			if plain == 490 && r.Version != v {
				t.Fatalf("the version read has %d bytes, want %d", len(r.Version), len(v))
			}
		}
		// the hash counts too: the version alone is written in 4032 bytes, with a hash of 64 characters in 4098
		v := strings.Repeat("<", 600) + strings.Repeat("a", 430)
		c := rbProg(t, dir, "written-with-hash", rbMark+`printf '%s\n' '`+head+v+mid+sum+tail+`'`, rbLongest)
		r := swExecReadback(c)
		rbRan(t, c)
		if r.State != "unavailable" {
			t.Fatalf("version written in 4032 bytes and a hash in 66: %s, want unavailable", r.State)
		}
	})
}
