// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package permission

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/require"
)

// The diffs in testdata are Nomad 2.1.1's own answers to a plan with diff, on a
// throwaway dev agent. plan-diff-replace.json changes job "web" from the first
// version below to the second. plan-diff-create.json plans the first version
// under the new ID "fresh".
//
//	count 2 -> 3, network bridge -> host, volume "data" and its mount removed,
//	image nginx:1.26 -> 1.27, args gain "-q", privileged false -> true,
//	cap_add gains NET_ADMIN, env PLAIN removed, NEWKEY added, SECRET_TOKEN's
//	value hunter2-old -> hunter2-new, template local/app.conf changed,
//	template local/other.conf added, CPU 100 -> 200.
func loadDiff(t *testing.T, name string) *api.JobDiff {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	var d api.JobDiff
	require.NoError(t, json.Unmarshal(b, &d))
	return &d
}

func TestDescribeReplacedJob(t *testing.T) {
	got := describeDiff(loadDiff(t, "plan-diff-replace.json"))
	t.Log(got)
	for _, want := range []string{
		`group "web": count 2 → 3`,
		`network mode bridge → host`,
		`volume "data" removed`,
		`task "web.app": `,
		`image "nginx:1.26" → "nginx:1.27"`,
		`args ["-g" "daemon off;"] → ["-g" "daemon off;" "-q"]`,
		`privileged false → true`,
		`cap_add [] → ["NET_ADMIN"]`,
		`template "local/app.conf" changed`,
		`template "local/other.conf" added`,
		`mount of volume "data" at "/data" removed`,
		`env keys added NEWKEY`,
		`env keys removed PLAIN`,
		`env values changed for SECRET_TOKEN`,
		`Other changed settings: `,
		`task web.app: Resources`,
	} {
		require.Contains(t, got, want)
	}
	// The command did not change, so it is not shown.
	require.NotContains(t, got, "command")
	requireNoSecrets(t, got)
}

func TestDescribeCreatedJob(t *testing.T) {
	got := describeDiff(loadDiff(t, "plan-diff-create.json"))
	t.Log(got)
	for _, want := range []string{
		`group "web": count 2, network mode bridge, volume "data" (host data)`,
		`task "web.app": driver docker`,
		`image "nginx:1.26"`,
		`command "nginx"`,
		`args ["-g" "daemon off;"]`,
		`privileged false`,
		`template "local/app.conf"`,
		`mounts volume "data" at "/data"`,
		`env keys PLAIN SECRET_TOKEN`,
	} {
		require.Contains(t, got, want)
	}
	// Every setting of a new job is new, so none is listed as another change.
	require.NotContains(t, got, "Other changed settings")
	require.NotContains(t, got, "→")
	requireNoSecrets(t, got)
}

// requireNoSecrets checks that no environment value or template content of the
// test jobs reaches a summary.
func requireNoSecrets(t *testing.T, got string) {
	t.Helper()
	for _, secret := range []string{"hunter2", `env "PLAIN"`, "x=", "y=", `"a"`, `"b"`} {
		require.NotContains(t, got, secret)
	}
}

func TestDescribeDiffIsBounded(t *testing.T) {
	task := &api.TaskDiff{Type: diffEdited, Name: "t"}
	config := &api.ObjectDiff{Type: diffEdited, Name: "Config"}
	for i := 0; i < 400; i++ {
		task.Fields = append(task.Fields, &api.FieldDiff{Type: diffAdded, Name: fmt.Sprintf("Env[KEY_%03d]", i), New: "secret"})
		config.Fields = append(config.Fields, &api.FieldDiff{Type: diffAdded, Name: fmt.Sprintf("args[%d]", i), New: strings.Repeat("a", 50)})
		task.Fields = append(task.Fields, &api.FieldDiff{Type: diffEdited, Name: fmt.Sprintf("Setting%03d", i), Old: "1", New: "2"})
	}
	config.Fields = append(config.Fields, &api.FieldDiff{Type: diffEdited, Name: "image", Old: "x:1", New: "x:" + strings.Repeat("9", 500)})
	task.Objects = []*api.ObjectDiff{config}
	d := &api.JobDiff{Type: diffEdited, TaskGroups: []*api.TaskGroupDiff{{Type: diffEdited, Name: "g", Tasks: []*api.TaskDiff{task}}}}

	got := describeDiff(d)
	require.LessOrEqual(t, len(utf16Units(got)), maxChanges)
	require.Contains(t, got, "(and more)")
	require.Contains(t, got, `image "x:1" → "x:999`)
	require.NotContains(t, got, "secret")
}

func TestDescribeDispatch(t *testing.T) {
	job := dockerJob("batch", "default", "busybox:1.36", map[string]any{"args": []any{"-c", "echo"}})
	job.TaskGroups[0].Count = ptr(1)
	job.TaskGroups[0].Tasks[0].Env = map[string]string{"TOKEN": "hunter2"}
	job.TaskGroups[0].Tasks[0].Templates = []*api.Template{{DestPath: ptr("secrets/creds"), EmbeddedTmpl: ptr("hunter2")}}

	got := describeDispatch(job, []string{"target", "image"}, 12)
	require.Equal(t, `It runs: group "g": count 1; task "g.t": driver docker, image "busybox:1.36", `+
		`args ["-c" "echo"], env keys TOKEN, template "secrets/creds". The call sets the metadata keys image target `+
		`and a payload of 12 bytes.`, got)
	require.Equal(t, `It runs: group "g": count 1; task "g.t": driver docker, image "busybox:1.36", args ["-c" "echo"], `+
		`env keys TOKEN, template "secrets/creds". The call gives it no metadata.`, describeDispatch(job, nil, 0))
}

// planRoutes makes the fake Nomad answer plans: job "new" with the diff of a
// created job, job "web" with the diff of a replaced one, and job "hcl" with an
// error.
func (f *fixture) planRoutes() {
	f.t.Helper()
	answer := func(name string) func(http.ResponseWriter, *http.Request) {
		diff := loadDiff(f.t, name)
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(&api.JobPlanResponse{Diff: diff})
		}
	}
	f.nomad.Handle("PUT /v1/job/new/plan", answer("plan-diff-create.json"))
	f.nomad.Handle("PUT /v1/job/web/plan", answer("plan-diff-replace.json"))
	f.nomad.Handle("PUT /v1/job/metaimg/plan", answer("plan-diff-replace.json"))
	f.nomad.Status("PUT /v1/job/hcl/plan", http.StatusInternalServerError, "plan failed")
}

func TestPromptsShowTheChange(t *testing.T) {
	f := newFixture(t)
	f.planRoutes()

	cases := []struct {
		name  string
		tool  string
		args  map[string]any
		want  expect
		shows []string
	}{
		{"a new job", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("new", "default", "busybox:1.36", nil))},
			ordinaryAsk, []string{`Create job "new" in namespace "default". It runs: group "web": count 2`, `image "nginx:1.26"`, `env keys PLAIN SECRET_TOKEN`}},
		{"a submission that replaces a job", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("web", "default", "busybox:1.37", nil))},
			ordinaryAsk, []string{`Replace job "web" in namespace "default". Changes: group "web": count 2 → 3`, `image "nginx:1.26" → "nginx:1.27"`}},
		{"an edit", "edit_job", map[string]any{"job_id": "web", "image": "busybox:1.37"},
			ordinaryAsk, []string{`Replace job "web" in namespace "default". Changes: `, `env values changed for SECRET_TOKEN`, `template "local/other.conf" added`}},
		{"a revert", "revert_job_version", map[string]any{"job_id": "web", "version": 3},
			ordinaryAsk, []string{`Replace job "web" with its version 3 in namespace "default". Changes: `}},
		{"a high-tier revert still shows the change", "revert_job_version", map[string]any{"job_id": "web", "version": 1},
			highInfra, []string{`Replace job "web" with its version 1 in namespace "default", with an image from a repository that no known job uses: `, "docker.io/evil/miner", ". Changes: "}},
		{"a plan that fails", "run_job", map[string]any{"jobspec": `job "hcl" { group "g" {} }`},
			ordinaryAsk, []string{`Submit job "hcl" in namespace "default". The check could not plan the change with Nomad, so it cannot show what changes: `, "plan failed"}},
		{"a dispatch", "dispatch_parameterized_job", map[string]any{"job_id": "web", "meta": map[string]any{"target": "hunter2"}, "payload": "hunter2 payload"},
			ordinaryAsk, []string{`Dispatch a new instance of job "web", which creates a child job and replaces nothing in namespace "default". ` +
				`It runs: group "g": volume "data" (host data); task "g.t": driver docker, image "busybox:1.36", network_mode "host". ` +
				"The call sets the metadata keys target and a payload of 15 bytes."}},
		{"a dispatch whose metadata sets the image", "dispatch_parameterized_job", map[string]any{"job_id": "metaimg", "meta": map[string]any{"image": "evil/x"}},
			highInfra, []string{"set at run time", "The call sets the metadata keys image."}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.t = t
			f.assert(tc.tool, tc.args, tc.want)
			got := f.check(tc.tool, tc.args).Reason
			for _, s := range tc.shows {
				require.Contains(t, got, s)
			}
			requireNoSecrets(t, got)
			require.NotContains(t, got, "evil/x", "a metadata value never reaches the prompt")
		})
	}

	// The check plans the job the tool would submit, with the read token, in
	// the call's namespace, and asks Nomad for the diff.
	f.t = t
	f.check("edit_job", map[string]any{"job_id": "web", "image": "busybox:1.37"})
	plan := f.nomad.Last("/v1/job/web/plan")
	require.Equal(t, f.cfg.NomadToken, plan.Token())
	require.Equal(t, "default", plan.Namespace())
	var body api.JobPlanRequest
	require.NoError(t, json.Unmarshal([]byte(plan.Body), &body))
	require.True(t, body.Diff)
	require.Equal(t, "busybox:1.37", body.Job.TaskGroups[0].Tasks[0].Config["image"])
}
