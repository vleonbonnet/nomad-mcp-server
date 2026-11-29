// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

// Package permission answers Adun's POST /permission check.
//
// Adun's warden asks each MCP server, before every tool call, what the call
// does. This server answers from the Nomad cluster's own state: the namespace a
// job, allocation or deployment is really in, and the repositories of the
// images a job would run. The protocol is in Adun's doc/protocol.org, and its
// JSON Schemas are in schema/.
//
// The answers follow rule 11 of Adun's design:
//
//   - A read is allowed, with access "read".
//   - A write reports access "write", and never claims Adun's workspace.
//   - A write in one of Val's namespaces, "default" unless configured, asks
//     at the ordinary tier.
//   - A write asks at the high tier, with the risk "infrastructure", when it
//     is in the namespace of Adun's own controls ("adun"), in any other
//     namespace, or to the cluster itself, or when it submits a job with an
//     image from a repository that no known job uses.
//
// The check never decides alone. The warden combines its answer with Val's
// policy.
package permission

// Protocol version this server speaks.
const protocolVersion = 1

// Decisions, tiers, accesses and risks, as the protocol names them.
const (
	decisionNone  = "none"
	decisionAllow = "allow"
	decisionAsk   = "ask"
	decisionDeny  = "deny"

	tierOrdinary = "ordinary"
	tierHigh     = "high"

	accessRead  = "read"
	accessWrite = "write"

	riskDelete         = "delete"
	riskRevokeAccess   = "revoke-access"
	riskInfrastructure = "infrastructure"
)

// checkRequest is PermissionCheckRequest. Only the fields the check uses are
// decoded; the schema has already accepted the request, unknown fields included.
type checkRequest struct {
	V     int            `json:"v"`
	Op    string         `json:"op"`
	Tool  string         `json:"tool"`
	Input map[string]any `json:"input"`
}

// effects is the protocol's Effects. This server never reports spend or egress:
// it moves no money, and it reaches only the Nomad API.
type effects struct {
	Access    string   `json:"access,omitempty"`
	Workspace *bool    `json:"workspace,omitempty"`
	Risks     []string `json:"risks,omitempty"`
}

// checkResponse is PermissionCheckResponse.
type checkResponse struct {
	V         int      `json:"v"`
	Decision  string   `json:"decision"`
	Reason    string   `json:"reason,omitempty"`
	Resources []string `json:"resources,omitempty"`
	Tier      string   `json:"tier,omitempty"`
	Effects   *effects `json:"effects,omitempty"`
}

// errorBody is the body of every non-200 answer. The warden treats any of them
// as a failed check, so the text is for the operator's logs.
type errorBody struct {
	Error string `json:"error"`
}
