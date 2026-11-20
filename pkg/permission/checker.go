// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package permission

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/hashicorp/nomad/api"
	"github.com/mark3labs/mcp-go/server"
	log "github.com/sirupsen/logrus"

	"github.com/suyash1603/nomad-mcp-server/pkg/client"
	"github.com/suyash1603/nomad-mcp-server/pkg/workspace"
)

// Budget is how long the check may spend on Nomad. Adun's warden waits 5
// seconds for an answer (CHECK_TIMEOUT_MS), so the check stops looking well
// before that and answers with what it knows.
const Budget = 3500 * time.Millisecond

// Protocol limits from the response schema.
const (
	maxReason   = 2000
	maxResource = 500
)

// Checker answers checks for one server.
type Checker struct {
	p      *client.Provider
	gate   *client.Gate
	nomad  *api.Client
	logger *log.Logger

	// offered holds the tools this server registered. A tool it does not
	// offer cannot be called, so the check denies it.
	offered map[string]bool
}

// NewChecker builds a Checker for the tools a server registered. The gate must
// be the one that classified those tools.
func NewChecker(p *client.Provider, gate *client.Gate, registered []server.ServerTool) (*Checker, error) {
	nomad, err := p.NewReadClient(Budget)
	if err != nil {
		return nil, err
	}
	offered := make(map[string]bool, len(registered))
	for _, t := range registered {
		offered[t.Tool.Name] = true
	}
	return &Checker{p: p, gate: gate, nomad: nomad, logger: p.Logger(), offered: offered}, nil
}

// Check answers one permission check.
func (c *Checker) Check(ctx context.Context, tool string, args map[string]any) checkResponse {
	ctx, cancel := context.WithTimeout(ctx, Budget)
	defer cancel()

	if !c.offered[tool] {
		return deny(fmt.Sprintf("This Nomad MCP server does not offer a tool named %q.", tool), nil)
	}

	mutating := c.gate.IsMutating(tool)
	if mutating && c.gate.ReadOnly() {
		return deny("This Nomad MCP server is read-only, so it refuses "+tool+".", writeEffects(nil))
	}
	if mutating && !c.gate.AllowsDestructive() && c.gate.IsDestructive(tool) {
		return deny("This Nomad MCP server refuses destructive tools such as "+tool+".", writeEffects(nil))
	}

	in := newInput(tool, args)
	var a assessment
	switch assess, ok := assessors[tool]; {
	case ok:
		a = assess(ctx, c, in)
	case mutating:
		// Fail closed: a write tool nobody has classified yet is not allowed
		// to look like a read.
		return deny("The permission check does not know what "+tool+" changes yet, so it refuses it.",
			writeEffects(nil))
	default:
		a = assessment{access: accessRead}
	}
	return c.verdict(a)
}

// verdict turns an assessment into the protocol's answer.
func (c *Checker) verdict(a assessment) checkResponse {
	var risks []string
	if a.deletes {
		risks = append(risks, riskDelete)
	}
	if a.revokes {
		risks = append(risks, riskRevokeAccess)
	}

	if a.access == accessRead {
		if a.deny != "" {
			return deny(a.deny, &effects{Access: accessRead})
		}
		return checkResponse{V: protocolVersion, Decision: decisionAllow, Effects: &effects{Access: accessRead}}
	}

	if a.deny != "" {
		if a.cluster {
			risks = append(risks, riskInfrastructure)
		}
		return deny(a.deny, writeEffects(risks))
	}

	switch {
	case a.host:
		return ask(tierOrdinary, a.action+".", a.resource, writeEffects(risks))

	case a.cluster:
		return ask(tierHigh, a.action+". This changes the Nomad cluster itself.", a.resource,
			writeEffects(append(risks, riskInfrastructure)))

	case !a.known:
		return ask(tierHigh, fmt.Sprintf("%s. The check treats it as infrastructure, because %s.",
			a.action, a.why), a.resource, writeEffects(append(risks, riskInfrastructure)))

	case !c.p.InWorkspace(a.namespace):
		reason := fmt.Sprintf("%s in namespace %q. This changes infrastructure outside Adun's namespace", a.action, a.namespace)
		if ws := c.p.WorkspaceNamespace(); ws != "" {
			reason += fmt.Sprintf(" %q", ws)
		}
		return ask(tierHigh, reason+".", a.resource, writeEffects(append(risks, riskInfrastructure)))
	}

	// The target is Adun's namespace.
	if a.inspect {
		if a.jobErr != nil {
			return ask(tierOrdinary, fmt.Sprintf("%s in namespace %q. The check could not read the job "+
				"to confirm it fits the workspace's rules: %s. The tool checks again before it runs.",
				a.action, a.namespace, c.p.Redactor().Error(a.jobErr)), a.resource, writeEffects(risks))
		}
		report := workspace.Inspect(a.job)
		if !report.Allowed() {
			return deny(workspace.RefusalMessage(a.namespace, report), writeEffects(risks))
		}
		if !report.OK() {
			return ask(tierOrdinary, fmt.Sprintf("%s in namespace %q. It reaches beyond Adun's namespace: %s.",
				a.action, a.namespace, workspace.Summary(report.Concerns)), a.resource, writeEffects(risks))
		}
	}

	in := true
	return checkResponse{
		V:        protocolVersion,
		Decision: decisionAllow,
		Reason:   clip(fmt.Sprintf("%s in namespace %q, Adun's workspace.", a.action, a.namespace), maxReason),
		Effects:  &effects{Access: accessWrite, Workspace: &in, Risks: risks},
	}
}

func deny(reason string, e *effects) checkResponse {
	return checkResponse{V: protocolVersion, Decision: decisionDeny, Reason: clip(reason, maxReason), Effects: e}
}

func ask(tier, reason, res string, e *effects) checkResponse {
	r := checkResponse{V: protocolVersion, Decision: decisionAsk, Tier: tier,
		Reason: clip(reason, maxReason), Effects: e}
	if res != "" {
		r.Resources = []string{clip(res, maxResource)}
	}
	return r
}

func writeEffects(risks []string) *effects {
	out := false
	return &effects{Access: accessWrite, Workspace: &out, Risks: risks}
}

// clip shortens s to at most n characters. The limit counts UTF-16 code units,
// as Adun's zod schemas do, which is never fewer than the code points JSON
// Schema counts.
func clip(s string, n int) string {
	if len(utf16.Encode([]rune(s))) <= n {
		return s
	}
	var b strings.Builder
	used := 3
	for _, r := range s {
		w := utf16.RuneLen(r)
		if w < 0 {
			w = 1
		}
		if used+w > n {
			break
		}
		used += w
		b.WriteRune(r)
	}
	return b.String() + "..."
}
