// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package tools

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/require"

	"github.com/suyash1603/nomad-mcp-server/internal/nomadtest"
	"github.com/suyash1603/nomad-mcp-server/pkg/config"
)

// These tests cover rule 2 where it is enforced: in the tool handlers, on the
// job they are about to submit or run more of. Adun's permission check reports
// the same findings earlier; see pkg/permission.

func adunHarness(t *testing.T, mutate ...func(*config.Config)) *harness {
	t.Helper()
	h := newHarness(t, append([]func(*config.Config){func(c *config.Config) {
		c.ReadOnly = false
		c.AllowDestructive = true
		c.WorkspaceNamespace = config.DefaultWorkspaceNamespace
	}}, mutate...)...)

	ok := agentJob("tidy", nil)
	bad := agentJob("rogue", map[string]any{"privileged": true})
	for _, j := range []*api.Job{ok, bad} {
		h.nomad.JSON("/v1/job/"+*j.ID, j)
	}
	old := agentJob("tidy", map[string]any{"privileged": true})
	old.Version = ptrTo(uint64(1))
	h.nomad.JSON("/v1/job/tidy/versions", &api.JobVersionsResponse{Versions: []*api.Job{ok, old}})
	h.nomad.JSON("/v1/job/rogue/versions", &api.JobVersionsResponse{Versions: []*api.Job{bad}})

	accepted := func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"EvalID": nomadtest.EvalID, "JobModifyIndex": 7})
	}
	for _, route := range []string{"/v1/jobs", "/v1/job/tidy/scale", "/v1/job/rogue/scale",
		"/v1/job/tidy/revert", "/v1/job/tidy/dispatch", "/v1/job/rogue/dispatch",
		"/v1/job/rogue/periodic/force", "/v1/job/tidy/periodic/force", "/v1/job/rogue",
		"/v1/job/web/scale"} {
		h.nomad.Handle("PUT "+route, accepted)
		h.nomad.Handle("POST "+route, accepted)
	}

	agentAlloc := &api.Allocation{ID: "aaaaaaaa-0000-0000-0000-000000000001", Namespace: "agent", JobID: "tidy", ClientStatus: "running"}
	h.nomad.JSON("/v1/allocation/"+agentAlloc.ID, agentAlloc)
	h.nomad.JSON("/v1/deployment/dddddddd-0000-0000-0000-000000000001",
		&api.Deployment{ID: "dddddddd-0000-0000-0000-000000000001", Namespace: "agent", JobID: "rogue", JobVersion: 3})
	return h
}

func agentJob(id string, config map[string]any) *api.Job {
	cfg := map[string]any{"image": "busybox:1.36"}
	for k, v := range config {
		cfg[k] = v
	}
	ns := "agent"
	return &api.Job{
		ID: &id, Name: &id, Namespace: &ns, Version: ptrTo(uint64(3)),
		TaskGroups: []*api.TaskGroup{{
			Name:     ptrTo("g"),
			Networks: []*api.NetworkResource{{Mode: "bridge"}},
			Tasks:    []*api.Task{{Name: "t", Driver: "docker", Config: cfg}},
		}},
	}
}

func specOf(t *testing.T, j *api.Job) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"Job": j})
	require.NoError(t, err)
	return string(b)
}

func (h *harness) registered() bool {
	for _, r := range h.nomad.Requests() {
		if (r.Method == http.MethodPut || r.Method == http.MethodPost) && r.Path == "/v1/jobs" {
			return true
		}
	}
	return false
}

func TestRunJobEnforcesRule2InTheWorkspace(t *testing.T) {
	h := adunHarness(t)
	msg := h.fails("run_job", map[string]any{"namespace": "agent",
		"jobspec": specOf(t, agentJob("new", map[string]any{"privileged": true, "volumes": []any{"/:/host"}}))})
	require.Contains(t, msg, "Adun's workspace")
	require.Contains(t, msg, "config.privileged")
	require.Contains(t, msg, "config.volumes")
	require.False(t, h.registered(), "a refused job must never reach Nomad")
}

func TestRunJobSubmitsACleanJobToTheWorkspace(t *testing.T) {
	h := adunHarness(t)
	h.ok("run_job", map[string]any{"namespace": "agent", "jobspec": specOf(t, agentJob("new", nil))})
	require.True(t, h.registered())
	require.Equal(t, "agent", h.nomad.Last("/v1/jobs").Namespace())
}

func TestRunJobOutsideTheWorkspaceIsNotInspected(t *testing.T) {
	h := adunHarness(t)
	j := agentJob("traefik", map[string]any{"network_mode": "host"})
	j.Namespace = ptrTo("default")
	h.ok("run_job", map[string]any{"jobspec": specOf(t, j)})
	require.True(t, h.registered())
}

func TestRunJobRefusesANamespaceMismatch(t *testing.T) {
	h := adunHarness(t)
	j := agentJob("new", nil)
	msg := h.fails("run_job", map[string]any{"jobspec": specOf(t, j)})
	require.Contains(t, msg, `names namespace "agent"`)
	require.False(t, h.registered())

	j.Namespace = ptrTo("default")
	msg = h.fails("run_job", map[string]any{"namespace": "agent", "jobspec": specOf(t, j)})
	require.Contains(t, msg, `names namespace "default"`)
	require.False(t, h.registered())
}

func TestStoredJobWritesEnforceRule2(t *testing.T) {
	h := adunHarness(t)
	cases := []struct {
		tool string
		args map[string]any
	}{
		{"scale_task_group", map[string]any{"job_id": "rogue", "task_group": "g", "count": 3}},
		{"revert_job_version", map[string]any{"job_id": "tidy", "version": 1}},
		{"dispatch_parameterized_job", map[string]any{"job_id": "rogue"}},
		{"force_periodic_job", map[string]any{"job_id": "rogue"}},
		{"edit_job", map[string]any{"job_id": "rogue", "image": "busybox:1.37"}},
		{"scale_task_group", map[string]any{"job_id": "ghost", "task_group": "g", "count": 3}},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			h.nomad.Reset()
			tc.args["namespace"] = "agent"
			msg := h.fails(tc.tool, tc.args)
			require.Contains(t, msg, "Adun's workspace")
			for _, r := range h.nomad.Requests() {
				require.Equal(t, http.MethodGet, r.Method, "%s must not write after a refusal: %s %s", tc.tool, r.Method, r.Path)
			}
		})
	}

	h.ok("scale_task_group", map[string]any{"job_id": "tidy", "task_group": "g", "count": 3, "namespace": "agent"})
	h.ok("revert_job_version", map[string]any{"job_id": "tidy", "version": 3, "namespace": "agent"})
}

func TestWorkspaceRuleCanBeTurnedOff(t *testing.T) {
	h := adunHarness(t, func(c *config.Config) { c.WorkspaceNamespace = "" })
	h.ok("run_job", map[string]any{"namespace": "agent",
		"jobspec": specOf(t, agentJob("new", map[string]any{"privileged": true}))})
}

func TestAllocationWritesRefuseANamespaceMismatch(t *testing.T) {
	h := adunHarness(t)
	msg := h.fails("stop_allocation", map[string]any{"alloc_id": "aaaaaaaa-0000-0000-0000-000000000001"})
	require.Contains(t, msg, "namespace agent, not default")
}

func TestDeploymentWritesEnforceRule2(t *testing.T) {
	h := adunHarness(t)
	msg := h.fails("promote_deployment", map[string]any{"deployment_id": "dddddddd-0000-0000-0000-000000000001", "namespace": "agent"})
	require.Contains(t, msg, "config.privileged")
	msg = h.fails("fail_deployment", map[string]any{"deployment_id": "dddddddd-0000-0000-0000-000000000001"})
	require.Contains(t, msg, "namespace agent, not default")
}

func TestSecretFilesAreNotRead(t *testing.T) {
	h := adunHarness(t)
	for _, p := range []string{"/t/secrets/vault_token", "t/private/x", "/t/local/../secrets/x"} {
		h.nomad.Reset()
		msg := h.fails("read_allocation_file", map[string]any{"alloc_id": "aaaaaaaa-0000-0000-0000-000000000001", "path": p})
		require.Contains(t, msg, "secrets or private directory")
		require.False(t, h.nomad.Called("/v1/client/fs"), "the file must not be fetched")
	}
}

func ptrTo[T any](v T) *T { return &v }
