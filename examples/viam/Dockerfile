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
ARG GO_IMAGE=golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c
ARG RUNTIME_IMAGE=python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
FROM ${GO_IMAGE} AS gate
ENV CMAKE_BUILD_PARALLEL_LEVEL=2
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake pkg-config libprotobuf-dev protobuf-compiler libsodium-dev libyaml-cpp-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY sdk/proto /src/sdk/proto
COPY libpail_gate /src/libpail_gate
RUN cmake -S libpail_gate -B /build -DBUILD_TESTING=OFF -DCMAKE_INSTALL_PREFIX=/opt/pail_gate \
    && cmake --build /build -j2 && cmake --install /build \
    && mkdir /opt/pail_gate/runtime-lib && cp -a /opt/pail_gate/lib/libpail_gate.so* /opt/pail_gate/runtime-lib/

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

# 0.2.10: this image is built by the user of the Viam example and is not part of the release images; unlike the
# Microduck runtime it does not name the fixed glibc and shadow builds of its base. Add them here when it ships.
FROM ${RUNTIME_IMAGE} AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    libprotobuf32t64 libsodium23 libyaml-cpp0.8 ca-certificates && rm -rf /var/lib/apt/lists/*
ENV LD_LIBRARY_PATH=/opt/pail/lib
# Only the shared library and its two version links. The install also holds static archives for C++ adapters, which
# this image does not use; the build stage set the three entries aside with `cp -a` because a COPY of a wildcard
# would turn the links into copies of the file.
COPY --from=build /opt/pail_gate/runtime-lib/ /opt/pail/lib/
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
