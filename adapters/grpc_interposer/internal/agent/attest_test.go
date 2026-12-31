// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net"
	"testing"
	"time"

	tp "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
)

type attestServer struct {
	tp.UnimplementedTokenServiceServer
	got chan *tp.AttestRequest
}

func (s *attestServer) Attest(ctx context.Context, q *tp.AttestRequest) (*tp.AttestResponse, error) {
	select {
	case s.got <- q:
	default:
	}
	return &tp.AttestResponse{Status: "OK", TtlS: 60}, nil
}

// T-SM-A2: the loop sends exactly the measurement it was handed (the caller
// hashed the executable; the loop holds 32 bytes, not the executable).
func TestAttestLoopSendsTheMeasurementItWasGiven(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	srv := &attestServer{got: make(chan *tp.AttestRequest, 4)}
	tp.RegisterTokenServiceServer(server, srv)
	go server.Serve(listener)
	defer server.Stop()
	a, err := Dial(context.Background(), listener.Addr().String(), "robot-7")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	measurement := sha256.Sum256([]byte("the bytes of some executable"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.AttestLoop(ctx, "pep_gate", "pail-build:v1:pep_gate:t:-:-:-", measurement, 50*time.Millisecond)
	for i := 0; i < 2; i++ { // the one at the start and a periodic one
		select {
		case q := <-srv.got:
			if !bytes.Equal(q.GetMeasurementSha256(), measurement[:]) || q.GetRobotId() != "robot-7" ||
				q.GetComponent() != "pep_gate" || q.GetBuildInfo() != "pail-build:v1:pep_gate:t:-:-:-" {
				t.Fatalf("attestation %d: %x robot=%q component=%q build=%q", i, q.GetMeasurementSha256(), q.GetRobotId(), q.GetComponent(), q.GetBuildInfo())
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("attestation %d did not arrive", i)
		}
	}
}
