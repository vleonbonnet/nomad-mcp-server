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

// Under rule 11 of Adun's design, the tools enforce no rule of their own on the
// jobs Adun changes: Adun's permission check reports the tier, and Val approves
// each change before the tool runs. These tests pin what the tools still refuse,
// and that they no longer refuse what Val's own jobs do.

func adunHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, func(c *config.Config) {
		c.ReadOnly = false
		c.AllowDestructive = true
	})

	web := valJob("web", map[string]any{"privileged": true})
	h.nomad.JSON("/v1/job/web", web)
	h.nomad.JSON("/v1/job/web/versions", &api.JobVersionsResponse{Versions: []*api.Job{web}})

	accepted := func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"EvalID": nomadtest.EvalID, "JobModifyIndex": 7})
	}
	for _, route := range []string{"/v1/jobs", "/v1/job/web/scale", "/v1/job/web/revert",
		"/v1/job/web/dispatch", "/v1/job/web/periodic/force", "/v1/job/web"} {
		h.nomad.Handle("PUT "+route, accepted)
		h.nomad.Handle("POST "+route, accepted)
	}

	alloc := &api.Allocation{ID: "aaaaaaaa-0000-0000-0000-000000000001", Namespace: "adun", JobID: "adun-host", ClientStatus: "running"}
	h.nomad.JSON("/v1/allocation/"+alloc.ID, alloc)
	return h
}

// valJob is a job like Val's own: Docker with host options, which the removed
// agent namespace refused.
func valJob(id string, config map[string]any) *api.Job {
	cfg := map[string]any{"image": "busybox:1.36", "network_mode": "host", "volumes": []any{"/srv/data:/data"}}
	for k, v := range config {
		cfg[k] = v
	}
	ns := "default"
	return &api.Job{
		ID: &id, Name: &id, Namespace: &ns, Version: ptrTo(uint64(3)),
		TaskGroups: []*api.TaskGroup{{
			Name:    ptrTo("g"),
			Volumes: map[string]*api.VolumeRequest{"data": {Name: "data", Type: "host", Source: "data"}},
			Tasks:   []*api.Task{{Name: "t", Driver: "docker", Config: cfg}},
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

func TestRunJobSubmitsValsKindOfJob(t *testing.T) {
	h := adunHarness(t)
	h.ok("run_job", map[string]any{"jobspec": specOf(t, valJob("new", nil))})
	require.True(t, h.registered())
	require.Equal(t, "default", h.nomad.Last("/v1/jobs").Namespace())
}

func TestRunJobRefusesANamespaceMismatch(t *testing.T) {
	h := adunHarness(t)
	j := valJob("new", nil)
	j.Namespace = ptrTo("adun")
	msg := h.fails("run_job", map[string]any{"jobspec": specOf(t, j)})
	require.Contains(t, msg, `names namespace "adun"`)
	require.False(t, h.registered())

	j.Namespace = ptrTo("default")
	msg = h.fails("run_job", map[string]any{"namespace": "adun", "jobspec": specOf(t, j)})
	require.Contains(t, msg, `names namespace "default"`)
	require.False(t, h.registered())
}

func TestStoredJobWritesRun(t *testing.T) {
	h := adunHarness(t)
	h.ok("scale_task_group", map[string]any{"job_id": "web", "task_group": "g", "count": 3})
	h.ok("revert_job_version", map[string]any{"job_id": "web", "version": 3})
	h.ok("dispatch_parameterized_job", map[string]any{"job_id": "web"})
	h.ok("force_periodic_job", map[string]any{"job_id": "web"})
	h.ok("edit_job", map[string]any{"job_id": "web", "image": "busybox:1.37"})
}

func TestAllocationWritesFollowTheAllocation(t *testing.T) {
	h := adunHarness(t)
	h.nomad.Handle("POST /v1/allocation/aaaaaaaa-0000-0000-0000-000000000001/stop", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"EvalID": nomadtest.EvalID})
	})
	h.nomad.Handle("PUT /v1/allocation/aaaaaaaa-0000-0000-0000-000000000001/stop", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"EvalID": nomadtest.EvalID})
	})
	// The permission check judged this allocation by its own namespace, adun,
	// whatever the call names, and the tool stops that same allocation.
	h.ok("stop_allocation", map[string]any{"alloc_id": "aaaaaaaa-0000-0000-0000-000000000001"})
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
