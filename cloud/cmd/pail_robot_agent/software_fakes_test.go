// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Glowfly Identity Systems Co.,Ltd

package main

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	tokenpb "github.com/glowfly/pail/services/proto/tokenv1"
)

// TokenService gained ReportSoftware (1.1.9 supplement). The older fakes do
// not model it; an agent test that reaches it fails loudly instead of passing.

func (c *leaseClient) ReportSoftware(context.Context, *tokenpb.ReportSoftwareRequest, ...grpc.CallOption) (*tokenpb.ReportSoftwareResponse, error) {
	return nil, status.Error(codes.Unimplemented, "leaseClient: ReportSoftware not modelled")
}

func (f *fakeTokenClient) ReportSoftware(context.Context, *tokenpb.ReportSoftwareRequest, ...grpc.CallOption) (*tokenpb.ReportSoftwareResponse, error) {
	return nil, status.Error(codes.Unimplemented, "fakeTokenClient: ReportSoftware not modelled")
}

func (c *leaseClient) ReportActions(context.Context, *tokenpb.ReportActionsRequest, ...grpc.CallOption) (*tokenpb.ReportActionsResponse, error) {
	return nil, status.Error(codes.Unimplemented, "leaseClient: ReportActions not modelled")
}

func (f *fakeTokenClient) ReportActions(context.Context, *tokenpb.ReportActionsRequest, ...grpc.CallOption) (*tokenpb.ReportActionsResponse, error) {
	return nil, status.Error(codes.Unimplemented, "fakeTokenClient: ReportActions not modelled")
}
