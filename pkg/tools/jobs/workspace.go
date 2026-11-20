// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package jobs

import (
	"github.com/hashicorp/nomad/api"

	"github.com/suyash1603/nomad-mcp-server/pkg/client"
	"github.com/suyash1603/nomad-mcp-server/pkg/workspace"
)

// workspaceRefusal returns the tool error for a job that breaks rule 2 in
// Adun's namespace, or "" when the job may run.
//
// This is the enforcement. Adun's permission check reports the same findings
// before the call, but it parses the specification separately, and an HCL2
// function such as timestamp() can make two parses differ. The job checked here
// is the one about to be submitted.
func workspaceRefusal(p *client.Provider, namespace string, job *api.Job) string {
	if !p.InWorkspace(namespace) {
		return ""
	}
	report := workspace.Inspect(job)
	if report.Allowed() {
		return ""
	}
	return workspace.RefusalMessage(namespace, report)
}

// storedJobRefusal applies rule 2 to a job Nomad already holds, before a call
// that runs more of it: a scale, a dispatch, a forced periodic run or a revert.
// version selects a stored version; nil means the current one.
func storedJobRefusal(p *client.Provider, nomad *api.Client, namespace, region, jobID string, version *uint64) string {
	if !p.InWorkspace(namespace) {
		return ""
	}
	q := &api.QueryOptions{Namespace: namespace, Region: region}
	var job *api.Job
	var err error
	if version != nil {
		job, err = workspace.JobVersion(nomad, jobID, *version, q)
	} else {
		job, err = workspace.CurrentJob(nomad, jobID, q)
	}
	if err != nil {
		return "Refused: namespace " + namespace + " is Adun's workspace, and the job could not be " +
			"read to check that it fits the workspace's rules: " + p.Redactor().Error(err)
	}
	return workspaceRefusal(p, namespace, job)
}
