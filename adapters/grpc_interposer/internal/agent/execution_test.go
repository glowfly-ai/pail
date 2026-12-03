// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd
package agent

import (
	"context"
	tp "github.com/glowfly/pail/services/proto/tokenv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"net"
	"testing"
	"time"
)

type echoServer struct {
	tp.UnimplementedTokenServiceServer
	mode string
}

func (s *echoServer) GetActiveToken(ctx context.Context, q *tp.GetActiveTokenRequest) (*tp.GetActiveTokenResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	ids := md.Get("pail-execution-instance")
	if len(ids) == 1 {
		switch s.mode {
		case "valid":
			grpc.SendHeader(ctx, metadata.Pairs("pail-execution-instance", ids[0]))
		case "wrong":
			grpc.SendHeader(ctx, metadata.Pairs("pail-execution-instance", "other"))
		case "duplicate":
			grpc.SendHeader(ctx, metadata.Pairs("pail-execution-instance", ids[0], "pail-execution-instance", ids[0]))
		}
	}
	return &tp.GetActiveTokenResponse{Status: tp.ActiveTokenStatus_NO_TOKEN}, nil
}
func TestExecutionEchoMustMatchExactlyOnce(t *testing.T) {
	for _, mode := range []string{"valid", "missing", "wrong", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("PAIL_CORE_COMM_CONTRACT", "")
			listener, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			server := grpc.NewServer()
			tp.RegisterTokenServiceServer(server, &echoServer{mode: mode})
			go server.Serve(listener)
			defer server.Stop()
			a, e := Dial(context.Background(), listener.Addr().String(), "robot-1")
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			if !a.coreContract || a.executionID == "" {
				t.Fatal("default v1 identity missing")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			got := make(chan *TokenView, 1)
			go a.TokenLoop(ctx, 20*time.Millisecond, func(v *TokenView) {
				select {
				case got <- v:
				default:
				}
			})
			select {
			case v := <-got:
				if v.Reachable != (mode == "valid") {
					t.Fatalf("mode=%s reachable=%v", mode, v.Reachable)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("probe timeout")
			}
		})
	}
}
