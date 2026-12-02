package main

import (
	"encoding/json"
	"net/netip"
	"strings"

	"github.com/kdlbs/kandev/pluginsdk"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	networkApprovalService = "network-proxy"
	networkApprovalRoute   = "connect"
)

func normalizeNetworkApproval(reply *pluginsdk.SandboxResponseContext, req *pluginsdk.NormalizeSandboxApprovalRequest) (*pluginsdk.NormalizeSandboxApprovalResponse, error) {
	binding := req.ServiceBindingV2
	if reply.SchemaVersion != 2 || req.Policy.GetPolicyV2().GetSchemaVersion() != 2 || req.Policy.GetGrants() != nil ||
		!boundedIdentity(binding.ChannelId) || binding.ServiceKey != networkApprovalService || binding.RouteId != networkApprovalRoute {
		return nil, status.Error(codes.InvalidArgument, "invalid sandbox network approval channel")
	}
	requestID, destination, ok := readNetworkApproval(req.VerifiedEvent)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid sandbox network approval event")
	}
	// Core supplies caller identity from the authenticated channel.
	actor := &pluginsdk.SandboxApprovalActorV2{Value: &pluginsdk.SandboxApprovalActorV2_RuntimeService{RuntimeService: proto.CloneOf(binding)}}
	approval := &pluginsdk.SandboxApprovalV2{RequestId: requestID, Actor: actor,
		Operation:          &pluginsdk.SandboxOperationV2{Value: &pluginsdk.SandboxOperationV2_Tcp{Tcp: destination}},
		SupportedDecisions: []string{pluginsdk.SandboxDecisionDeny, pluginsdk.SandboxDecisionAllowOnce}}
	return &pluginsdk.NormalizeSandboxApprovalResponse{Context: reply, ApprovalV2: approval}, nil
}

func readNetworkApproval(body []byte) (string, *pluginsdk.SandboxTCPDestinationV2, bool) {
	var backend string
	var raw json.RawMessage
	if len(body) > 64<<10 || !uniqueJSONFields(body) || !decodeRequiredFields(body, map[string]any{"backend": &backend, "request": &raw}) || backend != "kandev" {
		return "", nil, false
	}
	var kind, requestID, sessionID, host, transport string
	var port uint32
	var childPID *int64
	var resolvedIPs []string
	if !decodeRequiredFields(raw, map[string]any{"capability_type": &kind, "request_id": &requestID, "session_id": &sessionID, "child_pid": &childPID,
		"host": &host, "port": &port, "protocol": &transport, "resolved_ips": &resolvedIPs}) || kind != "network" || !boundedIdentity(requestID) || !boundedIdentity(sessionID) ||
		childPID == nil || *childPID != 0 || transport != "tcp" || resolvedIPs == nil || len(resolvedIPs) != 0 {
		return "", nil, false
	}
	host = strings.ToLower(host)
	if address, err := netip.ParseAddr(host); err == nil {
		host = address.Unmap().String()
	}
	if !validDestination(host, port) {
		return "", nil, false
	}
	return requestID, &pluginsdk.SandboxTCPDestinationV2{Host: host, Port: port, Transport: transport}, true
}

// Read exact field names and leave additive fields to the pinned webhook producer.
func decodeRequiredFields(raw []byte, fields map[string]any) bool {
	var values map[string]json.RawMessage
	if json.Unmarshal(raw, &values) != nil {
		return false
	}
	for name, target := range fields {
		value, exists := values[name]
		if !exists || json.Unmarshal(value, target) != nil {
			return false
		}
	}
	return true
}
