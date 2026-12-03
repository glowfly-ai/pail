// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

// rigtap — the robot-side observer of the Viam conformance rig. It stands on the
// robot network between the interposer and the robot, passes every call through
// with its bytes untouched, and writes one NDJSON line per call that reached the
// robot side: {"t_ms":…,"method":"/pkg.Service/Method"}.
//
// The rig needs it because the interposer's own log is the interposer's word. A
// case such as "nothing is forwarded after the permit ends" is decided from what
// arrived in front of the robot, not from what the adapter says it sent. The tap
// judges nothing and refuses nothing; it is test equipment, not part of a
// deployment.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/glowfly/pail/adapters/grpc_interposer/internal/proxy"
)

type tapLog struct {
	mu sync.Mutex
	f  *os.File
}

func (t *tapLog) line(method string) {
	b, _ := json.Marshal(map[string]any{"t_ms": time.Now().UnixMilli(), "method": method})
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = t.f.Write(append(b, '\n'))
}

func main() {
	listen := flag.String("listen", ":8080", "address the interposer dials instead of the robot")
	upstream := flag.String("upstream", "127.0.0.1:8080", "the robot (viam-server)")
	logPath := flag.String("log", "", "NDJSON file: one line per call that reached the robot side")
	flag.Parse()
	if *logPath == "" {
		log.Fatal("rigtap: --log is required: a tap that records nothing observes nothing")
	}
	f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Fatalf("rigtap: log: %v", err)
	}
	tl := &tapLog{f: f}
	up, err := grpc.NewClient(*upstream, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatalf("rigtap: upstream: %v", err)
	}
	defer up.Close()

	handler := func(_ any, ss grpc.ServerStream) error {
		method, ok := grpc.MethodFromServerStream(ss)
		if !ok {
			return status.Error(codes.Internal, "rigtap: no method on stream")
		}
		tl.line(method)
		md, _ := metadata.FromIncomingContext(ss.Context())
		ctx, cancel := context.WithCancel(metadata.NewOutgoingContext(ss.Context(), md.Copy()))
		defer cancel()
		cs, err := up.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, method, grpc.ForceCodec(proxy.RawCodec{}))
		if err != nil {
			return err
		}
		c2s := make(chan error, 1)
		go func() {
			for {
				var fr proxy.Frame
				if err := ss.RecvMsg(&fr); err != nil {
					if err == io.EOF {
						c2s <- cs.CloseSend()
						return
					}
					c2s <- err
					return
				}
				if err := cs.SendMsg(&fr); err != nil {
					c2s <- err
					return
				}
			}
		}()
		for {
			var fr proxy.Frame
			if err := cs.RecvMsg(&fr); err != nil {
				ss.SetTrailer(cs.Trailer())
				if err == io.EOF {
					return nil
				}
				return err
			}
			if err := ss.SendMsg(&fr); err != nil {
				return err
			}
		}
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("rigtap: listen: %v", err)
	}
	srv := grpc.NewServer(grpc.ForceServerCodec(proxy.RawCodec{}), grpc.UnknownServiceHandler(handler))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		srv.Stop()
	}()
	log.Printf("rigtap serving %s → %s, log %s", *listen, *upstream, *logPath)
	if err := srv.Serve(ln); err != nil {
		log.Printf("rigtap: serve: %v", err)
	}
}
