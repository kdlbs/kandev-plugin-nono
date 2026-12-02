package main

import (
	"strings"
	"testing"

	"github.com/kdlbs/kandev/pluginsdk"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

const networkApproval = `{"backend":"kandev","request":{"capability_type":"network","request_id":"connect-1","host":"example.test","port":443,"protocol":"tcp","resolved_ips":[],"reason":null,"child_pid":0,"session_id":"proxy"}}`

func TestNormalizeNetworkApprovalBindsTheOwnedService(t *testing.T) {
	req := networkApprovalFixture(t)
	replaceNetworkApproval(`"reason":null`, `"new_hint":"ignored","reason":null`)(req)
	response, err := (&nonoPlugin{}).NormalizeSandboxApproval(t.Context(), req)
	require.NoError(t, err)
	require.Nil(t, response.Operation)
	approval := response.GetApprovalV2()
	require.NotNil(t, approval)
	require.Equal(t, "connect-1", approval.RequestId)
	require.True(t, proto.Equal(req.ServiceBindingV2, approval.Actor.GetRuntimeService()))
	require.Nil(t, approval.Actor.GetChildProcess())
	require.Equal(t, "example.test", approval.Operation.GetTcp().GetHost())
	require.Equal(t, uint32(443), approval.Operation.GetTcp().GetPort())
	require.Equal(t, "tcp", approval.Operation.GetTcp().GetTransport())
	require.ElementsMatch(t, []string{pluginsdk.SandboxDecisionDeny, pluginsdk.SandboxDecisionAllowOnce}, approval.SupportedDecisions)
}

func TestNormalizeNetworkApprovalRejectsUnboundOrAmbiguousRequests(t *testing.T) {
	for name, mutate := range map[string]func(*pluginsdk.NormalizeSandboxApprovalRequest){
		"missing binding": func(req *pluginsdk.NormalizeSandboxApprovalRequest) { req.ServiceBindingV2 = nil },
		"foreign route":   func(req *pluginsdk.NormalizeSandboxApprovalRequest) { req.ServiceBindingV2.RouteId = "other" },
		"wrong schema":    func(req *pluginsdk.NormalizeSandboxApprovalRequest) { req.Policy.PolicyV2 = nil },
		"child PID":       replaceNetworkApproval(`"child_pid":0`, `"child_pid":42`),
		"missing PID":     replaceNetworkApproval(`"child_pid":0,`, ``),
		"supplied IPs":    replaceNetworkApproval(`"resolved_ips":[]`, `"resolved_ips":["192.0.2.1"]`),
		"wildcard":        replaceNetworkApproval(`"example.test"`, `"*.example.test"`),
		"zero port":       replaceNetworkApproval(`"port":443`, `"port":0`),
		"duplicate port":  replaceNetworkApproval(`"port":443`, `"port":445,"port":443`),
		"wrong protocol":  replaceNetworkApproval(`"protocol":"tcp"`, `"protocol":"https"`),
	} {
		t.Run(name, func(t *testing.T) {
			req := networkApprovalFixture(t)
			mutate(req)
			response, err := (&nonoPlugin{}).NormalizeSandboxApproval(t.Context(), req)
			require.Error(t, err)
			require.Nil(t, response)
		})
	}
}

func networkApprovalFixture(t *testing.T) *pluginsdk.NormalizeSandboxApprovalRequest {
	t.Helper()
	request := compileRequest(t)
	request.Context.ProtocolMajor = 2
	request.Policy.Grants = nil
	request.Policy.PolicyV2 = &pluginsdk.SandboxPolicyV2{SchemaVersion: 2}
	return &pluginsdk.NormalizeSandboxApprovalRequest{Context: request.Context, Policy: request.Policy, VerifiedEvent: []byte(networkApproval),
		ServiceBindingV2: &pluginsdk.SandboxServiceBindingV2{ChannelId: "owned-channel", ServiceKey: "network-proxy", RouteId: "connect"}}
}

func replaceNetworkApproval(original, replacement string) func(req *pluginsdk.NormalizeSandboxApprovalRequest) {
	return func(req *pluginsdk.NormalizeSandboxApprovalRequest) {
		req.VerifiedEvent = []byte(strings.Replace(string(req.VerifiedEvent), original, replacement, 1))
	}
}
