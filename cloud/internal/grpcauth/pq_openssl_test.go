//go:build tt5

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package grpcauth

import (
	"context"
	"crypto/tls"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestTT5OpenSSL(t *testing.T) {
	t.Setenv("PAIL_TLS_PQ", "prefer")
	d := t.TempDir()
	ca := newTestCA(t)
	root := d + "/ca.crt"
	if e := os.WriteFile(root, ca.pem, 0600); e != nil {
		t.Fatal(e)
	}
	sc, sk := ca.issue(t, "server", d)
	cc, ck := ca.issue(t, "client", d)
	s, e := ServerTLS(root, sc, sk)
	if e != nil {
		t.Fatal(e)
	}
	addr, done := ttListen(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, "openssl", "s_client", "-brief", "-connect", addr, "-alpn", "h2", "-cert", cc, "-key", ck, "-CAfile", root, "-verify_return_error", "-verify_hostname", "localhost").CombinedOutput()
	r := <-done
	t.Logf("group=%v server=%v client=%v\n%s", r.group, r.err, e, out)
	if e != nil || r.err != nil || r.group != tls.X25519MLKEM768 {
		t.Fatal("TT-5")
	}
}
