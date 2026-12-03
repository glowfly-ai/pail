# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
#
# Build recipe of the gRPC interposer (adapters/grpc_interposer) and its rig programs.
# Context: public repository root.
#
#   docker build -f examples/viam/Dockerfile -t pail/viam-interposer:local .
#
# It builds libpail_gate from this tree, links the interposer through cgo, and runs the Go tests with cgo on, so
# the binding is exercised against the real library before any binary is kept. The image is built on the machine
# that uses it. It is not part of an evaluation bundle, and it holds no robot software: the rig starts its fake
# robot from a separate image (pvs-public/conformance/viam/Dockerfile.viam).
ARG GO_IMAGE=golang:1.27.4-trixie@sha256:f18c3d73a184fb0582828510722e723b63a93f7188d11dd223d9be6f6880e65d
ARG RUNTIME_IMAGE=python:3.13-slim-trixie@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
FROM ${GO_IMAGE} AS gate
ENV CMAKE_BUILD_PARALLEL_LEVEL=2
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake pkg-config libprotobuf-dev protobuf-compiler libsodium-dev libyaml-cpp-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY sdk/proto /src/sdk/proto
COPY libpail_gate /src/libpail_gate
RUN cmake -S libpail_gate -B /build -DBUILD_TESTING=OFF -DCMAKE_INSTALL_PREFIX=/opt/pail_gate \
    && cmake --build /build -j2 && cmake --install /build

FROM gate AS build
ENV GOMAXPROCS=2
COPY cloud /src/cloud
# A public tree carries no Issuer source; this recipe does not build one.
RUN test ! -d /src/cloud/issuer
COPY config/policy.yaml config/skills.viam_base.yaml /src/config/
COPY adapters/grpc_interposer /src/adapters/grpc_interposer
WORKDIR /src/adapters/grpc_interposer
# The library directory is given here, not in the source. -mod=readonly: go.mod and go.sum are used as published.
ENV CGO_ENABLED=1 CGO_LDFLAGS=-L/opt/pail_gate/lib LD_LIBRARY_PATH=/opt/pail_gate/lib GOFLAGS=-mod=readonly
RUN go mod download
RUN go vet ./... && go test -count=1 ./...
# The hold on the robot and the proxy are where goroutines meet: their tests run once more under the race detector.
RUN go test -count=1 -race ./internal/hold/ ./internal/proxy/
RUN go build -trimpath -buildvcs=false -o /out/interposer ./cmd/interposer \
    && go build -trimpath -buildvcs=false -o /out/rigcheck ./cmd/rigcheck \
    && go build -trimpath -buildvcs=false -o /out/rigtap ./cmd/rigtap
RUN mkdir -p /licenses/go && go list -m -f '{{if not .Main}}{{.Path}} {{.Dir}}{{end}}' all | \
    while read name dir; do test -z "$name" && continue; test -d "$dir" || continue; mkdir -p "/licenses/go/$name"; \
    find "$dir" -maxdepth 1 -type f \( -iname '*license*' -o -iname 'notice*' -o -iname 'copying*' \) \
    -exec cp {} "/licenses/go/$name/" \;; done

FROM ${RUNTIME_IMAGE} AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    libprotobuf32t64 libsodium23 libyaml-cpp0.8 ca-certificates && rm -rf /var/lib/apt/lists/*
ENV LD_LIBRARY_PATH=/opt/pail/lib
COPY --from=build /opt/pail_gate/lib/ /opt/pail/lib/
COPY --from=build /out/ /usr/local/bin/
COPY --from=build /licenses/ /opt/pail/licenses/
COPY --from=build /usr/local/go/LICENSE /opt/pail/licenses/Go-LICENSE
COPY LICENSE NOTICE /opt/pail/licenses/core/
COPY adapters/grpc_interposer/interposer.yaml /opt/pail/interposer/interposer.yaml
COPY config/skills.viam_base.yaml /opt/pail/interposer/skills.viam_base.yaml
RUN groupadd -g 10001 pail && useradd -u 10001 -g pail -M pail
USER 10001:10001
LABEL org.pail.component=viam-interposer-local
CMD ["interposer", "--help"]
