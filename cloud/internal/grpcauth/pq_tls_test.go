// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package grpcauth

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"google.golang.org/grpc/credentials"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTTNegotiation(t *testing.T) {
	d := t.TempDir()
	ca := newTestCA(t)
	root := d + "/ca.crt"
	if e := os.WriteFile(root, ca.pem, 0600); e != nil {
		t.Fatal(e)
	}
	sc, sk := ca.issue(t, "server", d)
	cc, ck := ca.issue(t, "client", d)
	t.Run("TT-4", func(t *testing.T) {
		t.Setenv("PAIL_TLS_PQ", "requrie")
		_, s := ServerTLS(root, sc, sk)
		_, c := ClientTLS(root, cc, ck)
		if s == nil || c == nil || !strings.Contains(s.Error(), "PAIL_TLS_PQ") || !strings.Contains(c.Error(), "PAIL_TLS_PQ") {
			t.Fatalf("server=%v client=%v", s, c)
		}
	})
	for _, tc := range []struct {
		name, mode string
		only       []tls.CurveID
		want       tls.CurveID
		max        uint16
	}{
		// Review finding F2: the stock gRPC of Ubuntu 22.04 offers P-256 over TLS 1.2 only.
		{"TP-P256-tls12", "prefer", []tls.CurveID{tls.CurveP256}, tls.CurveP256, tls.VersionTLS12}, {"TP-require-tls12", "require", []tls.CurveID{tls.CurveP256}, 0, tls.VersionTLS12},
		{"TT-1", "prefer", nil, tls.X25519MLKEM768, 0}, {"TT-1-default", "", nil, tls.X25519MLKEM768, 0},
		// PAIL-TLS-P256 design v1: prefer serves stock-gRPC Gates that offer P-256 only (TP-R1).
		{"TP-P256", "prefer", []tls.CurveID{tls.CurveP256}, tls.CurveP256, 0}, {"TP-P256-default", "", []tls.CurveID{tls.CurveP256}, tls.CurveP256, 0},
		// A Go client that lists both groups: Go orders its own offer, so this case equals TT-1 on the wire
		// (review finding F1). TP-R2 is judged by TestTTHybridRetry below.
		{"TP-hybrid-wins", "prefer", []tls.CurveID{tls.CurveP256, tls.X25519MLKEM768}, tls.X25519MLKEM768, 0},
		// A group outside the list is still refused (TP-R4).
		{"TT-1-pin", "prefer", []tls.CurveID{tls.CurveP384}, 0, 0},
		{"TT-2", "prefer", []tls.CurveID{tls.X25519}, tls.X25519, 0}, {"TT-3", "require", []tls.CurveID{tls.X25519}, 0, 0},
		{"TP-require-P256", "require", []tls.CurveID{tls.CurveP256}, 0, 0}, {"TT-3-positive", "require", nil, tls.X25519MLKEM768, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PAIL_TLS_PQ", tc.mode)
			srv, e := ServerTLS(root, sc, sk)
			if e != nil {
				t.Fatal(e)
			}
			cli, e := ClientTLS(root, cc, ck)
			if e != nil {
				t.Fatal(e)
			}
			if tc.only != nil {
				cert, e := tls.LoadX509KeyPair(cc, ck)
				if e != nil {
					t.Fatal(e)
				}
				pool, e := loadCAPool(root)
				if e != nil {
					t.Fatal(e)
				}
				cfg := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, CurvePreferences: tc.only, MinVersion: tls.VersionTLS13}
				if tc.max != 0 {
					cfg.MinVersion, cfg.MaxVersion = tc.max, tc.max
				}
				cli = credentials.NewTLS(cfg)
			}
			addr, done := ttListen(t, srv)
			conn, e := net.DialTimeout("tcp", addr, 3*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, info, ce := cli.ClientHandshake(ctx, "localhost", conn)
			r := <-done
			t.Logf("group=%v server=%v client=%v", r.group, r.err, ce)
			if tc.want == 0 {
				// require is TLS 1.3 only: a TLS 1.2 peer is refused for its version before any group is compared.
				if tc.max == tls.VersionTLS12 {
					if ce == nil || r.err == nil || !strings.Contains(r.err.Error(), "unsupported versions") {
						t.Fatal("expected version rejection")
					}
					return
				}
				if ce == nil || r.err == nil || !strings.Contains(r.err.Error(), "no key exchanges supported") && !strings.Contains(r.err.Error(), "no ECDHE curve") && !strings.Contains(r.err.Error(), "no mutually supported") {
					t.Fatal("expected group rejection")
				}
				return
			}
			if ce != nil || r.err != nil || r.group != tc.want || info.(credentials.TLSInfo).State.CurveID != tc.want {
				t.Fatal("wrong negotiation")
			}
			if tc.max != 0 && info.(credentials.TLSInfo).State.Version != tc.max {
				t.Fatal("wrong protocol version")
			}
		})
	}
}

type ttResult struct {
	group tls.CurveID
	err   error
}

func ttListen(t *testing.T, s credentials.TransportCredentials) (string, <-chan ttResult) {
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	l.SetDeadline(time.Now().Add(8 * time.Second))
	done := make(chan ttResult, 1)
	go func() {
		c, e := l.Accept()
		if e != nil {
			done <- ttResult{err: e}
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		secured, a, e := s.ServerHandshake(c)
		if e != nil {
			done <- ttResult{err: e}
			return
		}
		done <- ttResult{a.(credentials.TLSInfo).State.CurveID, nil}
		secured.Close()
	}()
	return l.Addr().String(), done
}

// TestTTHybridRetry judges TP-R2 on the wire (review finding F1). A hand-built
// TLS 1.3 ClientHello sends a key share for P-256 only. When its supported
// groups also name X25519MLKEM768, the prefer server must ask for that group
// with a HelloRetryRequest instead of taking the P-256 share. Sources: the
// HelloRetryRequest random of RFC 8446 section 4.1.3 and the IANA group
// numbers 0x0017 (P-256) and 0x11ec (X25519MLKEM768).
func TestTTHybridRetry(t *testing.T) {
	d := t.TempDir()
	ca := newTestCA(t)
	root := d + "/ca.crt"
	if e := os.WriteFile(root, ca.pem, 0600); e != nil {
		t.Fatal(e)
	}
	sc, sk := ca.issue(t, "server", d)
	retry, _ := hex.DecodeString("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
	for _, tc := range []struct {
		name      string
		groups    []uint16
		wantRetry bool
		want      uint16
	}{{"p256-share-with-hybrid-listed", []uint16{0x0017, 0x11ec}, true, 0x11ec}, {"p256-share-alone", []uint16{0x0017}, false, 0x0017}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PAIL_TLS_PQ", "prefer")
			srv, e := ServerTLS(root, sc, sk)
			if e != nil {
				t.Fatal(e)
			}
			addr, _ := ttListen(t, srv)
			conn, e := net.DialTimeout("tcp", addr, 3*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, e = conn.Write(ttClientHello(t, tc.groups)); e != nil {
				t.Fatal(e)
			}
			head := make([]byte, 5)
			if _, e = io.ReadFull(conn, head); e != nil || head[0] != 22 {
				t.Fatalf("no handshake record: %v %x", e, head)
			}
			body := make([]byte, binary.BigEndian.Uint16(head[3:]))
			if _, e = io.ReadFull(conn, body); e != nil || body[0] != 2 {
				t.Fatalf("no ServerHello: %v", e)
			}
			random := body[6:38]
			i := 38 + 1 + int(body[38]) + 3 // session id, cipher suite, compression
			end := i + 2 + int(binary.BigEndian.Uint16(body[i:]))
			i += 2
			var group uint16
			for i+4 <= end {
				k, l := binary.BigEndian.Uint16(body[i:]), int(binary.BigEndian.Uint16(body[i+2:]))
				if k == 51 {
					group = binary.BigEndian.Uint16(body[i+4:])
				}
				i += 4 + l
			}
			t.Logf("retry=%v group=%#04x", bytes.Equal(random, retry), group)
			if bytes.Equal(random, retry) != tc.wantRetry || group != tc.want {
				t.Fatal("wrong group selection")
			}
		})
	}
}

// ttClientHello builds one TLS 1.3 ClientHello record: the supported groups
// given, and a key share for P-256 only.
func ttClientHello(t *testing.T, groups []uint16) []byte {
	key, e := ecdh.P256().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	u16 := func(v int) []byte { return []byte{byte(v >> 8), byte(v)} }
	ext := func(kind int, b []byte) []byte { return append(append(u16(kind), u16(len(b))...), b...) }
	list := []byte{}
	for _, g := range groups {
		list = append(list, u16(int(g))...)
	}
	share := append(append(u16(0x0017), u16(65)...), key.PublicKey().Bytes()...)
	exts := bytes.Join([][]byte{
		ext(43, []byte{2, 3, 4}),                   // supported_versions: TLS 1.3
		ext(10, append(u16(len(list)), list...)),   // supported_groups
		ext(13, []byte{0, 4, 4, 3, 8, 4}),          // signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256
		ext(16, []byte{0, 3, 2, 'h', '2'}),         // ALPN h2
		ext(51, append(u16(len(share)), share...)), // key_share: P-256 only
	}, nil)
	random := make([]byte, 64)
	rand.Read(random)
	body := bytes.Join([][]byte{{3, 3}, random[:32], {32}, random[32:], {0, 2, 0x13, 0x01}, {1, 0}, u16(len(exts)), exts}, nil)
	msg := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append(append([]byte{22, 3, 1}, u16(len(msg))...), msg...)
}
