package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/kdlbs/kandev/pluginsdk"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type approvalEvent struct {
	Backend string            `json:"backend"`
	Request capabilityRequest `json:"request"`
}
type capabilityRequest struct {
	CapabilityType string  `json:"capability_type"`
	RequestID      string  `json:"request_id"`
	SessionID      string  `json:"session_id"`
	ChildPID       int64   `json:"child_pid"`
	Path           string  `json:"path"`
	Access         string  `json:"access"`
	Reason         *string `json:"reason"`
}

func (*nonoPlugin) NormalizeSandboxApproval(ctx context.Context, req *pluginsdk.NormalizeSandboxApprovalRequest) (*pluginsdk.NormalizeSandboxApprovalResponse, error) {
	reply, err := replyContext(ctx, req.GetContext())
	if err != nil {
		return nil, err
	}
	if req.ServiceBindingV2 != nil {
		return normalizeNetworkApproval(reply, req)
	}
	var event approvalEvent
	if req.Policy == nil || len(req.VerifiedEvent) > 64<<10 || decodeStrictJSON(req.VerifiedEvent, &event) != nil || event.Backend != "kandev" || !validCapabilityRequest(event.Request) {
		return nil, status.Error(codes.InvalidArgument, "invalid sandbox approval event")
	}
	access := "read"
	if event.Request.Access != "Read" {
		access = "write"
	}
	decisions := []string{pluginsdk.SandboxDecisionDeny, pluginsdk.SandboxDecisionAllowOnce}
	if typed := req.Policy.GetPolicyV2(); typed != nil {
		if reply.SchemaVersion != 2 || typed.SchemaVersion != 2 || req.Policy.GetGrants() != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid sandbox filesystem approval schema")
		}
		return &pluginsdk.NormalizeSandboxApprovalResponse{Context: reply, ApprovalV2: typedFilesystemApproval(event.Request, access, decisions)}, nil
	}
	return &pluginsdk.NormalizeSandboxApprovalResponse{Context: reply, Operation: &pluginsdk.SandboxApprovalOperation{
		RequestId: event.Request.RequestID, ProviderSessionId: event.Request.SessionID, ChildPid: event.Request.ChildPID,
		Kind: pluginsdk.SandboxOperationFilesystem, Target: event.Request.Path, Access: access,
		SupportedDecisions: decisions,
	}}, nil
}

func typedFilesystemApproval(request capabilityRequest, access string, decisions []string) *pluginsdk.SandboxApprovalV2 {
	file := &pluginsdk.SandboxFilesystemOperationV2{Path: request.Path, Access: access}
	child := &pluginsdk.SandboxChildActorV2{Pid: request.ChildPID, ProviderSessionId: request.SessionID}
	return &pluginsdk.SandboxApprovalV2{
		RequestId:          request.RequestID,
		Operation:          &pluginsdk.SandboxOperationV2{Value: &pluginsdk.SandboxOperationV2_Filesystem{Filesystem: file}},
		Actor:              &pluginsdk.SandboxApprovalActorV2{Value: &pluginsdk.SandboxApprovalActorV2_ChildProcess{ChildProcess: child}},
		SupportedDecisions: decisions,
	}
}

func validCapabilityRequest(req capabilityRequest) bool {
	return req.CapabilityType == "capability" && boundedIdentity(req.RequestID) && boundedIdentity(req.SessionID) && req.ChildPID > 0 && req.ChildPID < 1<<31 &&
		filepath.IsAbs(req.Path) && filepath.Clean(req.Path) == req.Path && len(req.Path) <= 4096 && !strings.ContainsFunc(req.Path, unicode.IsControl) &&
		(req.Access == "Read" || req.Access == "Write" || req.Access == "ReadWrite")
}
func boundedIdentity(value string) bool {
	return value != "" && len(value) <= 256 && !strings.ContainsFunc(value, unicode.IsControl)
}
func decodeStrictJSON(data []byte, value any) error {
	if !uniqueJSONFields(data) {
		return status.Error(codes.InvalidArgument, "invalid JSON framing")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return status.Error(codes.InvalidArgument, "invalid JSON framing")
	}
	return nil
}
