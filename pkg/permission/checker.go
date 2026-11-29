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
	"github.com/suyash1603/nomad-mcp-server/pkg/images"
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

	// known holds the image repositories Val's jobs already use (rule 11).
	known *images.Known

	ordinary map[string]bool
	// protected holds the IDs of the jobs that are Adun's own controls.
	protected []string
}

// NewChecker builds a Checker for the tools a server registered. The gate must
// be the one that classified those tools. known is the list of image
// repositories that stay at the ordinary tier.
func NewChecker(p *client.Provider, gate *client.Gate, registered []server.ServerTool, known *images.Known) (*Checker, error) {
	nomad, err := p.NewReadClient(Budget)
	if err != nil {
		return nil, err
	}
	offered := make(map[string]bool, len(registered))
	for _, t := range registered {
		offered[t.Tool.Name] = true
	}
	ordinary := map[string]bool{}
	for _, ns := range p.Config().OrdinaryNamespaces {
		ordinary[ns] = true
	}
	return &Checker{p: p, gate: gate, nomad: nomad, logger: p.Logger(), offered: offered,
		known: known, ordinary: ordinary, protected: p.Config().ProtectedJobs}, nil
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

// verdict turns an assessment into the protocol's answer, by rule 11 of Adun's
// design: a write in Val's namespaces asks at the ordinary tier, and a write
// to a job that holds Adun's own controls, to the cluster itself, outside
// Val's namespaces, or with a job image from an unknown repository asks at the
// high tier.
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

	// A call that submits a job says what it changes, at either tier.
	say := func(reason string) string {
		if a.changes == "" {
			return reason
		}
		return reason + " " + a.changes
	}
	high := func(reason string) checkResponse {
		return ask(tierHigh, say(reason), a.resource, writeEffects(append(risks, riskInfrastructure)))
	}

	switch {
	case a.host:
		return ask(tierFor(risks), a.action+".", a.resource, writeEffects(risks))

	case a.cluster:
		return high(a.action + ". This changes the Nomad cluster itself.")

	case c.protectedJob(a.jobID) != "":
		return high(fmt.Sprintf("%s in namespace %q. Job %q holds Adun's own controls, so a change to it "+
			"needs your fingerprint.", a.action, a.namespace, c.protectedJob(a.jobID)))

	case a.everyJob:
		return high(fmt.Sprintf("%s in namespace %q. Every job in the namespace reads this variable, "+
			"the jobs that hold Adun's own controls (%s) among them, so a change needs your fingerprint.",
			a.action, a.namespace, strings.Join(c.protected, ", ")))

	case !a.known:
		return high(fmt.Sprintf("%s. The check cannot tell which job or namespace this changes, because %s, "+
			"so it asks as for Adun's own controls.", a.action, a.why))

	case !c.ordinary[a.namespace]:
		return high(fmt.Sprintf("%s in namespace %q, outside the namespaces where Adun's changes are "+
			"ordinary (%s).", a.action, a.namespace, c.ordinaryList()))
	}

	// A namespace of Val's own jobs. The job's images decide the tier.
	if a.inspect {
		if a.jobErr != nil {
			return high(fmt.Sprintf("%s in namespace %q. The check could not read the job to check where "+
				"its images come from: %s.", a.action, a.namespace, c.p.Redactor().Error(a.jobErr)))
		}
		if a.unstable != "" {
			return high(fmt.Sprintf("%s in namespace %q. The specification calls %s, so the job the tool "+
				"submits can differ from the job this check read.", a.action, a.namespace, a.unstable))
		}
		if report := images.Inspect(a.job, c.known); !report.OK() {
			return high(fmt.Sprintf("%s in namespace %q, with an image from a repository that no known "+
				"job uses: %s.", a.action, a.namespace, report.Summary()))
		}
	}

	return ask(tierFor(risks), say(fmt.Sprintf("%s in namespace %q.", a.action, a.namespace)), a.resource,
		writeEffects(risks))
}

// tierFor is the tier of a write with these risks. The warden makes every
// risk high tier, so the check says so too.
func tierFor(risks []string) string {
	if len(risks) > 0 {
		return tierHigh
	}
	return tierOrdinary
}

// protectedJob returns the protected job that id is, or is a child of, or ""
// for none. Nomad names the child jobs of a dispatch or a periodic launch
// "<parent>/dispatch-..." and "<parent>/periodic-...". IDs are compared
// exactly, since Nomad's are case sensitive.
func (c *Checker) protectedJob(id string) string {
	if id == "" {
		return ""
	}
	for _, p := range c.protected {
		if id == p || strings.HasPrefix(id, p+"/") {
			return p
		}
	}
	return ""
}

func (c *Checker) ordinaryList() string {
	names := c.p.Config().OrdinaryNamespaces
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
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
