// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package permission

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/nomad/api"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/suyash1603/nomad-mcp-server/internal/nomadtest"
	"github.com/suyash1603/nomad-mcp-server/pkg/client"
	"github.com/suyash1603/nomad-mcp-server/pkg/config"
	"github.com/suyash1603/nomad-mcp-server/pkg/images"
	"github.com/suyash1603/nomad-mcp-server/pkg/tools"
)

const testToken = "test-permission-token-0123456789abcdef"

// knownList stands in for the file scripts/known-images.sh writes.
const knownList = `docker-registry.aiur.leon.click/*
docker.io/library/busybox
docker.io/library/traefik
`

// fixture is a checker in front of a fake Nomad that holds Val's jobs and the
// jobs of Adun's own controls side by side in namespace default.
type fixture struct {
	t       *testing.T
	nomad   *nomadtest.Server
	checker *Checker
	handler *Handler
	schemas *schemas
	cfg     *config.Config
}

func mustKnown(t *testing.T) *images.Known {
	t.Helper()
	k, err := images.Parse(strings.NewReader(knownList))
	require.NoError(t, err)
	return k
}

func newFixture(t *testing.T, mutate ...func(*config.Config)) *fixture {
	t.Helper()
	return newFixtureKnown(t, mustKnown(t), mutate...)
}

func newFixtureKnown(t *testing.T, known *images.Known, mutate ...func(*config.Config)) *fixture {
	t.Helper()
	fake := nomadtest.New(t)

	logger := log.New()
	logger.SetOutput(io.Discard)

	cfg := &config.Config{
		NomadAddr:          fake.URL,
		NomadToken:         "read-token-aaaaaaaaaaaaaaaaaaaaaaaa",
		WriteToken:         "write-token-bbbbbbbbbbbbbbbbbbbbbbb",
		NomadNamespace:     config.DefaultNomadNamespace,
		OrdinaryNamespaces: []string{"default"},
		ProtectedJobs:      []string{"adun-host", "litellm", "litellm-budget-test"},
		MaxLogBytes:        config.DefaultMaxLogBytes,
		AllowDestructive:   true,
		EnableHCDiag:       true,
		AllowedNamespaces:  []string{"default", "other"},
	}
	for _, m := range mutate {
		m(cfg)
	}

	p, err := client.New(cfg, logger)
	require.NoError(t, err)
	gate := client.NewGate(cfg.ReadOnly, cfg.AllowDestructive, logger)
	catalog := tools.Catalog(p)
	for _, tool := range catalog {
		gate.Classify(tool.Tool)
	}
	checker, err := NewChecker(p, gate, catalog, known)
	require.NoError(t, err)
	handler, err := NewHandler(checker, testToken)
	require.NoError(t, err)

	f := &fixture{t: t, nomad: fake, checker: checker, handler: handler, schemas: handler.schemas, cfg: cfg}
	f.loadState()
	return f
}

func dockerJob(id, ns, image string, config map[string]any) *api.Job {
	cfg := map[string]any{"image": image}
	for k, v := range config {
		cfg[k] = v
	}
	version := uint64(3)
	return &api.Job{
		ID: &id, Name: &id, Namespace: &ns, Version: &version,
		TaskGroups: []*api.TaskGroup{{
			Name:  ptr("g"),
			Tasks: []*api.Task{{Name: "t", Driver: "docker", Config: cfg}},
		}},
	}
}

const (
	allocDefault  = "aaaaaaaa-0000-0000-0000-000000000001"
	allocAdun     = "aaaaaaaa-0000-0000-0000-000000000002"
	allocBudget   = "aaaaaaaa-0000-0000-0000-000000000003"
	allocLookAlik = "aaaaaaaa-0000-0000-0000-000000000004"
	deployDefault = "dddddddd-0000-0000-0000-000000000001"
	deployAdun    = "dddddddd-0000-0000-0000-000000000002"

	evilImage = "evil/miner:1"
)

func (f *fixture) loadState() {
	// Val's own jobs use host networking, host volumes and raw_exec; rule 11
	// lets Adun change them like Val does.
	web := dockerJob("web", "default", "busybox:1.36", map[string]any{"network_mode": "host"})
	web.TaskGroups[0].Volumes = map[string]*api.VolumeRequest{"data": {Name: "data", Type: "host", Source: "data"}}
	rogue := dockerJob("rogue", "default", evilImage, nil)
	meta := dockerJob("metaimg", "default", "${NOMAD_META_image}", nil)
	host := dockerJob("adun-host", "default", "docker-registry.aiur.leon.click/adun-opencode:1", nil)
	litellm := dockerJob("litellm", "default", "docker-registry.aiur.leon.click/litellm:1", nil)
	budget := dockerJob("litellm-budget-test", "default", "busybox:1.36", nil)
	// A job of Val's whose name starts like a protected one is not protected.
	lookAlike := dockerJob("litellm-ui", "default", "busybox:1.36", nil)

	for _, j := range []*api.Job{web, rogue, meta, host, litellm, budget, lookAlike} {
		f.nomad.JSON("/v1/job/"+*j.ID, j)
	}
	// web's version 1 ran an image from an unknown repository.
	old := dockerJob("web", "default", evilImage, nil)
	old.Version = ptr(uint64(1))
	f.nomad.JSON("/v1/job/web/versions", &api.JobVersionsResponse{Versions: []*api.Job{web, old}})
	f.nomad.JSON("/v1/job/adun-host/versions", &api.JobVersionsResponse{Versions: []*api.Job{host}})

	f.nomad.JSON("/v1/allocation/"+allocDefault, &api.Allocation{ID: allocDefault, Namespace: "default", JobID: "web"})
	f.nomad.JSON("/v1/allocation/"+allocAdun, &api.Allocation{ID: allocAdun, Namespace: "default", JobID: "adun-host"})
	// A periodic launch of the budget test runs as a child job.
	f.nomad.JSON("/v1/allocation/"+allocBudget, &api.Allocation{ID: allocBudget, Namespace: "default",
		JobID: "litellm-budget-test/periodic-1764400000"})
	f.nomad.JSON("/v1/allocation/"+allocLookAlik, &api.Allocation{ID: allocLookAlik, Namespace: "default", JobID: "litellm-ui"})

	f.nomad.JSON("/v1/deployment/"+deployDefault, &api.Deployment{ID: deployDefault, Namespace: "default", JobID: "web", JobVersion: 3})
	f.nomad.JSON("/v1/deployment/"+deployAdun, &api.Deployment{ID: deployAdun, Namespace: "default", JobID: "adun-host", JobVersion: 3})

	// The parse endpoint answers from the HCL's text, standing in for
	// Nomad's own parser.
	f.nomad.Handle("/v1/jobs/parse", func(w http.ResponseWriter, r *http.Request) {
		// The fake has already read the body to record it.
		var body api.JobsParseRequest
		_ = json.Unmarshal([]byte(f.nomad.Last("/v1/jobs/parse").Body), &body)
		switch {
		case strings.Contains(body.JobHCL, "slow"):
			time.Sleep(Budget + time.Second)
			fallthrough
		case strings.Contains(body.JobHCL, "broken"):
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "error parsing: broken")
			return
		}
		ns := ""
		if strings.Contains(body.JobHCL, `namespace = "other"`) {
			ns = "other"
		}
		image := "busybox:1.36"
		if strings.Contains(body.JobHCL, "evil") {
			image = evilImage
		}
		id := "hcl"
		if strings.Contains(body.JobHCL, `job "litellm"`) {
			id = "litellm"
		}
		j := dockerJob(id, ns, image, nil)
		if ns == "" {
			j.Namespace = nil
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(j)
	})
}

func jsonSpec(t *testing.T, job *api.Job) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"Job": job})
	require.NoError(t, err)
	return string(b)
}

// expect is what one check must answer.
type expect struct {
	decision string
	tier     string
	access   string
	risks    []string
	reason   string // a substring of the reason
}

func (f *fixture) check(tool string, args map[string]any) checkResponse {
	f.t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	resp := f.checker.Check(context.Background(), tool, args)
	require.NoError(f.t, validateValue(f.schemas.checkResponse, resp),
		"the answer for %s must match the protocol schema: %+v", tool, resp)
	return resp
}

func (f *fixture) assert(tool string, args map[string]any, want expect) {
	f.t.Helper()
	got := f.check(tool, args)
	require.Equal(f.t, want.decision, got.Decision, "%s decision; reason: %s", tool, got.Reason)
	require.Equal(f.t, want.tier, got.Tier, "%s tier; reason: %s", tool, got.Reason)
	require.NotNil(f.t, got.Effects, "%s must report its effects", tool)
	access := want.access
	if access == "" {
		access = accessWrite
	}
	require.Equal(f.t, access, got.Effects.Access, "%s access", tool)
	if got.Effects.Workspace != nil {
		require.False(f.t, *got.Effects.Workspace, "%s: no Nomad write is in Adun's workspace", tool)
	}
	require.ElementsMatch(f.t, want.risks, got.Effects.Risks, "%s risks", tool)
	if want.reason != "" {
		require.Contains(f.t, got.Reason, want.reason, "%s reason", tool)
	}
}

var (
	ordinaryAsk = expect{decision: decisionAsk, tier: tierOrdinary}
	highInfra   = expect{decision: decisionAsk, tier: tierHigh, risks: []string{riskInfrastructure}}
	highDelete  = expect{decision: decisionAsk, tier: tierHigh, risks: []string{riskDelete}}
	refused     = expect{decision: decisionDeny}
)

// protectedJob is the answer for a write to a job of Adun's own controls.
func protectedJob(job string) expect {
	return because(highInfra, fmt.Sprintf("Job %q holds Adun's own controls, so a change to it needs your fingerprint.", job))
}

func with(e expect, change func(*expect)) expect {
	change(&e)
	return e
}

func because(e expect, reason string) expect {
	return with(e, func(x *expect) { x.reason = reason })
}

func TestEveryWriteToolIsClassified(t *testing.T) {
	f := newFixture(t)
	var missing []string
	names := map[string]bool{}
	for _, tool := range tools.Catalog(f.checker.p) {
		names[tool.Tool.Name] = true
		if f.checker.gate.IsMutating(tool.Tool.Name) {
			if _, ok := assessors[tool.Tool.Name]; !ok {
				missing = append(missing, tool.Tool.Name)
			}
		}
	}
	sort.Strings(missing)
	require.Empty(t, missing, "every mutating tool needs an entry in assessors")

	for name := range assessors {
		require.True(t, names[name], "assessors names %q, which the catalog does not have", name)
	}
}

func TestReadsAreAllowed(t *testing.T) {
	f := newFixture(t)
	read := expect{decision: decisionAllow, access: accessRead}
	for _, tool := range tools.Catalog(f.checker.p) {
		name := tool.Tool.Name
		if f.checker.gate.IsMutating(name) {
			continue
		}
		switch name {
		case "read_variable", "collect_hcdiag", "list_acl_policies", "read_acl_policy",
			"list_acl_tokens", "read_acl_token", "list_acl_roles", "read_acl_role":
			continue
		}
		t.Run(name, func(t *testing.T) {
			f.t = t
			f.assert(name, map[string]any{"job_id": "web", "path": "/alloc/logs/x"}, read)
		})
	}
}

func TestSecretReadsAreDenied(t *testing.T) {
	f := newFixture(t)
	denyRead := expect{decision: decisionDeny, access: accessRead}
	f.assert("read_variable", map[string]any{"path": "nomad/jobs/x"}, denyRead)
	f.assert("read_variable", map[string]any{"path": "nomad/jobs/x", "keys_only": false}, denyRead)
	f.assert("read_variable", map[string]any{"path": "nomad/jobs/x", "keys_only": true},
		expect{decision: decisionAllow, access: accessRead})
	for _, p := range []string{"/web/secrets/vault_token", "web/secrets", "/web/local/../secrets/x", "/web/private/x", "/web/SECRETS/x"} {
		f.assert("read_allocation_file", map[string]any{"alloc_id": allocDefault, "path": p}, denyRead)
	}
	f.assert("read_allocation_file", map[string]any{"alloc_id": allocDefault, "path": "/web/local/secretsauce.conf"},
		expect{decision: decisionAllow, access: accessRead})
	for _, tool := range []string{"list_acl_policies", "read_acl_policy", "list_acl_tokens", "read_acl_token", "list_acl_roles", "read_acl_role"} {
		f.assert(tool, nil, because(denyRead, "ACL tools are off"))
	}
}

func TestJobWrites(t *testing.T) {
	f := newFixture(t)
	rawExec := &api.Job{ID: ptr("cron"), TaskGroups: []*api.TaskGroup{{Name: ptr("g"), Tasks: []*api.Task{{
		Name: "t", Driver: "raw_exec", Config: map[string]any{"command": "/usr/local/bin/backup"}}}}}}
	privileged := dockerJob("new", "default", "busybox:1.36", map[string]any{"privileged": true, "volumes": []any{"/:/host"}})
	withEnv := dockerJob("new", "default", "busybox:1.36", nil)
	withEnv.TaskGroups[0].Tasks[0].Env = map[string]string{"NOTE": "timestamp() is only text in JSON"}
	sidecar := dockerJob("new", "default", "busybox:1.36", nil)
	sidecar.TaskGroups[0].Services = []*api.Service{{Name: "s", Connect: &api.ConsulConnect{
		SidecarTask: &api.SidecarTask{Config: map[string]any{"image": "evil/envoy:1"}}}}}

	cases := []struct {
		name string
		tool string
		args map[string]any
		want expect
	}{
		// run_job checks the images of the submitted specification.
		{"known image", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("new", "default", "busybox:1.36", nil))},
			because(ordinaryAsk, `Submit job "new" in namespace "default"`)},
		{"spec without namespace", "run_job", map[string]any{"jobspec": jsonSpec(t, &api.Job{ID: ptr("new"), TaskGroups: dockerJob("new", "", "busybox:1.36", nil).TaskGroups})}, ordinaryAsk},
		{"bare json job", "run_job", map[string]any{"jobspec": mustJSON(t, dockerJob("new", "default", "busybox:1.36", nil))}, ordinaryAsk},
		{"new tag of a known repository", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("new", "default", "docker.io/library/busybox:1.37", nil))}, ordinaryAsk},
		{"image on Val's registry", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("new", "default", "docker-registry.aiur.leon.click/eero-dns:0.2.0", nil))}, ordinaryAsk},
		{"privileged job with a host bind", "run_job", map[string]any{"jobspec": jsonSpec(t, privileged)}, ordinaryAsk},
		{"raw_exec job", "run_job", map[string]any{"jobspec": jsonSpec(t, rawExec)}, ordinaryAsk},
		{"unstable function only in a JSON string", "run_job", map[string]any{"jobspec": jsonSpec(t, withEnv)}, ordinaryAsk},
		{"unknown repository", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("new", "default", evilImage, nil))},
			because(highInfra, "docker.io/evil/miner")},
		{"look-alike repository", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("new", "default", "docker-registry.aiur.leon.click.evil.com/x:1", nil))}, highInfra},
		{"unknown sidecar image", "run_job", map[string]any{"jobspec": jsonSpec(t, sidecar)}, because(highInfra, "sidecar_task")},
		{"image from a variable", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("new", "default", "${NOMAD_META_image}", nil))},
			because(highInfra, "set at run time")},
		{"image loaded from a file", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("new", "default", "busybox:1.36", map[string]any{"load": "x.tar"}))},
			because(highInfra, "loaded from a file")},
		{"spec naming another namespace", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("new", "other", "busybox:1.36", nil))},
			because(refused, `names namespace "other"`)},
		{"submit adun-host with a known image", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("adun-host", "default", "docker-registry.aiur.leon.click/adun-opencode:2", nil))},
			protectedJob("adun-host")},
		{"submit litellm", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("litellm", "default", "busybox:1.36", nil))},
			protectedJob("litellm")},
		{"submit the budget test", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("litellm-budget-test", "default", "busybox:1.36", nil))},
			protectedJob("litellm-budget-test")},
		{"submit a protected name in another namespace", "run_job", map[string]any{"namespace": "other", "jobspec": jsonSpec(t, dockerJob("adun-host", "other", "busybox:1.36", nil))},
			protectedJob("adun-host")},
		{"submit a look-alike name", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("litellm-ui", "default", "busybox:1.36", nil))},
			because(ordinaryAsk, `Submit job "litellm-ui" in namespace "default"`)},
		{"submit a name that differs in case", "run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("Adun-Host", "default", "busybox:1.36", nil))},
			ordinaryAsk},
		{"hcl spec naming a protected job", "run_job", map[string]any{"jobspec": `job "litellm" { group "g" {} }`}, protectedJob("litellm")},
		{"job in another namespace", "run_job", map[string]any{"namespace": "other", "jobspec": jsonSpec(t, dockerJob("new", "other", "busybox:1.36", nil))},
			because(highInfra, "outside the namespaces where Adun's changes are ordinary (default)")},
		{"unparseable json", "run_job", map[string]any{"jobspec": `{"Job": [`}, because(highInfra, "could not read the job")},
		{"missing spec", "run_job", nil, refused},
		{"hcl spec", "run_job", map[string]any{"jobspec": `job "hcl" { group "g" {} }`}, ordinaryAsk},
		{"hcl spec with an unknown image", "run_job", map[string]any{"jobspec": `job "hcl" { evil }`}, because(highInfra, "docker.io/evil/miner")},
		{"hcl spec naming other sent to default", "run_job", map[string]any{"jobspec": `job "hcl" { namespace = "other" }`},
			because(refused, `names namespace "other"`)},
		{"hcl spec that does not parse", "run_job", map[string]any{"jobspec": `job "hcl" { broken`}, because(highInfra, "could not read the job")},
		{"hcl spec calling timestamp", "run_job", map[string]any{"jobspec": `job "hcl" { meta { t = timestamp() } }`},
			because(highInfra, "timestamp()")},
		{"hcl spec calling uuidv4 and bcrypt", "run_job", map[string]any{"jobspec": `job "hcl" { meta { a = uuidv4 () b = bcrypt("x") } }`},
			because(highInfra, "uuidv4() and bcrypt()")},
		{"namespace outside the allowlist", "run_job", map[string]any{"namespace": "secret", "jobspec": "{}"}, refused},

		{"stop in default", "stop_job", map[string]any{"job_id": "web"}, because(ordinaryAsk, `Stop job "web" in namespace "default"`)},
		{"stop a job with an unknown image", "stop_job", map[string]any{"job_id": "rogue"}, ordinaryAsk},
		{"purge in default", "stop_job", map[string]any{"job_id": "web", "purge": true}, highDelete},
		{"stop adun-host", "stop_job", map[string]any{"job_id": "adun-host"}, protectedJob("adun-host")},
		{"stop litellm", "stop_job", map[string]any{"job_id": "litellm"}, protectedJob("litellm")},
		{"stop a child of the budget test", "stop_job", map[string]any{"job_id": "litellm-budget-test/periodic-1764400000"},
			protectedJob("litellm-budget-test")},
		{"stop a look-alike job", "stop_job", map[string]any{"job_id": "litellm-ui"}, ordinaryAsk},
		{"stop a job whose name only contains a protected one", "stop_job", map[string]any{"job_id": "old-adun-host"}, ordinaryAsk},
		{"purge adun-host", "stop_job", map[string]any{"job_id": "adun-host", "purge": true},
			with(protectedJob("adun-host"), func(e *expect) { e.risks = []string{riskDelete, riskInfrastructure} })},
		{"stop without a job", "stop_job", map[string]any{}, refused},

		{"scale in default", "scale_task_group", map[string]any{"job_id": "web", "task_group": "g", "count": 2}, ordinaryAsk},
		{"scale a job with an unknown image", "scale_task_group", map[string]any{"job_id": "rogue", "task_group": "g", "count": 2}, ordinaryAsk},
		{"scale a job that is not there", "scale_task_group", map[string]any{"job_id": "ghost", "task_group": "g", "count": 2}, ordinaryAsk},
		{"scale without a job", "scale_task_group", map[string]any{"task_group": "g", "count": 2}, refused},
		{"scale adun-host", "scale_task_group", map[string]any{"job_id": "adun-host", "task_group": "g", "count": 0}, protectedJob("adun-host")},

		{"revert to a version with a known image", "revert_job_version", map[string]any{"job_id": "web", "version": 3}, ordinaryAsk},
		{"revert to a version with an unknown image", "revert_job_version", map[string]any{"job_id": "web", "version": 1},
			because(highInfra, "docker.io/evil/miner")},
		{"revert to a missing version", "revert_job_version", map[string]any{"job_id": "web", "version": 7}, because(highInfra, "could not read the job")},
		{"revert without a version", "revert_job_version", map[string]any{"job_id": "web"}, refused},
		{"revert adun-host", "revert_job_version", map[string]any{"job_id": "adun-host", "version": 3}, protectedJob("adun-host")},

		{"dispatch a job with a known image", "dispatch_parameterized_job", map[string]any{"job_id": "web"}, ordinaryAsk},
		{"dispatch a job whose image comes from its metadata", "dispatch_parameterized_job", map[string]any{"job_id": "metaimg", "meta": map[string]any{"image": "evil/x"}},
			because(highInfra, "set at run time")},
		{"dispatch a job with an unknown image", "dispatch_parameterized_job", map[string]any{"job_id": "rogue"}, highInfra},
		{"dispatch the budget test", "dispatch_parameterized_job", map[string]any{"job_id": "litellm-budget-test"}, protectedJob("litellm-budget-test")},

		{"force a periodic job", "force_periodic_job", map[string]any{"job_id": "rogue"}, ordinaryAsk},
		{"force the budget test", "force_periodic_job", map[string]any{"job_id": "litellm-budget-test"}, protectedJob("litellm-budget-test")},

		{"edit to a new tag", "edit_job", map[string]any{"job_id": "web", "image": "busybox:1.37"},
			because(ordinaryAsk, `Change job "web" (g.t image: busybox:1.36 -> busybox:1.37) in namespace "default"`)},
		{"edit to an unknown repository", "edit_job", map[string]any{"job_id": "web", "image": "evil/miner:2"},
			because(highInfra, "docker.io/evil/miner")},
		{"edit a job that already runs an unknown image", "edit_job", map[string]any{"job_id": "rogue", "count": 1}, highInfra},
		{"edit metadata that an image reads", "edit_job", map[string]any{"job_id": "metaimg", "meta": map[string]any{"image": "evil/x"}},
			because(highInfra, "set at run time")},
		{"edit that changes nothing", "edit_job", map[string]any{"job_id": "web", "image": "busybox:1.36"}, because(refused, "changes nothing")},
		{"edit the tool refuses", "edit_job", map[string]any{"job_id": "web", "priority": 500}, because(refused, "Invalid priority")},
		{"edit a job that is not there", "edit_job", map[string]any{"job_id": "ghost", "count": 1}, because(highInfra, "could not read the job")},
		{"edit adun-host", "edit_job", map[string]any{"job_id": "adun-host", "image": "docker-registry.aiur.leon.click/adun-opencode:2"},
			protectedJob("adun-host")},
		{"edit litellm says what changes", "edit_job", map[string]any{"job_id": "litellm", "image": "docker-registry.aiur.leon.click/litellm:2"},
			because(highInfra, `Change job "litellm" (g.t image: docker-registry.aiur.leon.click/litellm:1 -> docker-registry.aiur.leon.click/litellm:2) in namespace "default". Job "litellm" holds Adun's own controls`)},
		{"dry run of an edit of adun-host", "edit_job", map[string]any{"job_id": "adun-host", "count": 0, "dry_run": true},
			expect{decision: decisionAllow, access: accessRead}},
		{"dry run of an edit", "edit_job", map[string]any{"job_id": "web", "image": "evil/miner:2", "dry_run": true},
			expect{decision: decisionAllow, access: accessRead}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.t = t
			f.assert(tc.tool, tc.args, tc.want)
		})
	}
}

func TestAllocationAndDeploymentWrites(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name string
		tool string
		args map[string]any
		want expect
	}{
		{"restart in default", "restart_allocation", map[string]any{"alloc_id": allocDefault}, because(ordinaryAsk, `of job "web" in namespace "default"`)},
		{"stop in default", "stop_allocation", map[string]any{"alloc_id": allocDefault}, ordinaryAsk},
		{"signal in default", "signal_allocation", map[string]any{"alloc_id": allocDefault, "signal": "SIGHUP"}, ordinaryAsk},
		{"restart adun-host's allocation", "restart_allocation", map[string]any{"alloc_id": allocAdun},
			because(protectedJob("adun-host"), `Restart allocation "`+allocAdun+`" of job "adun-host" in namespace "default"`)},
		{"stop adun-host's allocation", "stop_allocation", map[string]any{"alloc_id": allocAdun}, protectedJob("adun-host")},
		{"signal adun-host's allocation", "signal_allocation", map[string]any{"alloc_id": allocAdun, "signal": "SIGKILL"}, protectedJob("adun-host")},
		{"restart a periodic budget test", "restart_allocation", map[string]any{"alloc_id": allocBudget}, protectedJob("litellm-budget-test")},
		{"restart a look-alike job's allocation", "restart_allocation", map[string]any{"alloc_id": allocLookAlik}, ordinaryAsk},
		{"adun-host's allocation named as other", "stop_allocation", map[string]any{"alloc_id": allocAdun, "namespace": "other"},
			protectedJob("adun-host")},
		{"default allocation named as other", "stop_allocation", map[string]any{"alloc_id": allocDefault, "namespace": "other"}, ordinaryAsk},
		{"allocation that cannot be read", "stop_allocation", map[string]any{"alloc_id": "ffffffff-0000-0000-0000-000000000000"},
			because(highInfra, "could not be read")},

		{"promote in default", "promote_deployment", map[string]any{"deployment_id": deployDefault}, ordinaryAsk},
		{"fail in default", "fail_deployment", map[string]any{"deployment_id": deployDefault}, ordinaryAsk},
		{"pause in default", "pause_deployment", map[string]any{"deployment_id": deployDefault}, ordinaryAsk},
		{"unblock in default", "unblock_deployment", map[string]any{"deployment_id": deployDefault}, ordinaryAsk},
		{"health in default", "set_deployment_alloc_health", map[string]any{"deployment_id": deployDefault, "healthy_allocation_ids": []any{allocDefault}}, ordinaryAsk},
		{"promote adun-host's deployment", "promote_deployment", map[string]any{"deployment_id": deployAdun}, protectedJob("adun-host")},
		{"fail adun-host's deployment", "fail_deployment", map[string]any{"deployment_id": deployAdun}, protectedJob("adun-host")},
		{"pause adun-host's deployment", "pause_deployment", map[string]any{"deployment_id": deployAdun}, protectedJob("adun-host")},
		{"unblock adun-host's deployment", "unblock_deployment", map[string]any{"deployment_id": deployAdun}, protectedJob("adun-host")},
		{"health in adun-host's deployment", "set_deployment_alloc_health", map[string]any{"deployment_id": deployAdun, "healthy_allocation_ids": []any{allocAdun}}, protectedJob("adun-host")},
		{"adun-host's deployment named as other", "pause_deployment", map[string]any{"deployment_id": deployAdun, "namespace": "other"}, protectedJob("adun-host")},
		{"deployment that cannot be read", "pause_deployment", map[string]any{"deployment_id": "ffffffff-0000-0000-0000-000000000000"}, highInfra},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.t = t
			f.assert(tc.tool, tc.args, tc.want)
		})
	}
}

func TestVariableWrites(t *testing.T) {
	f := newFixture(t)
	f.assert("write_variable", map[string]any{"path": "nomad/jobs/web", "items": map[string]any{"k": "v"}},
		because(ordinaryAsk, `Write variable "nomad/jobs/web" in namespace "default"`))
	f.assert("delete_variable", map[string]any{"path": "nomad/jobs/web"}, highDelete)
	// The kill switch of adun-host renders from its job variable.
	f.assert("write_variable", map[string]any{"path": "nomad/jobs/adun-host", "items": map[string]any{"kill_switch": "off"}},
		protectedJob("adun-host"))
	f.assert("delete_variable", map[string]any{"path": "nomad/jobs/adun-host"},
		with(protectedJob("adun-host"), func(e *expect) { e.risks = []string{riskDelete, riskInfrastructure} }))
	for _, path := range []string{"nomad/jobs/adun-host/opencode", "nomad/jobs/adun-host/opencode/warden", "/nomad/jobs/litellm",
		"nomad/jobs/litellm-budget-test/g"} {
		f.assert("write_variable", map[string]any{"path": path, "items": map[string]any{"k": "v"}}, because(highInfra, "holds Adun's own controls"))
	}
	f.assert("write_variable", map[string]any{"path": "nomad/jobs/adun-host", "namespace": "other", "items": map[string]any{"k": "v"}},
		protectedJob("adun-host"))
	// Every job in the namespace reads nomad/jobs.
	for _, path := range []string{"nomad/jobs", "nomad/jobs/", "/nomad/jobs"} {
		f.assert("write_variable", map[string]any{"path": path, "items": map[string]any{"k": "v"}},
			because(highInfra, "Every job in the namespace reads this variable, the jobs that hold Adun's own controls (adun-host, litellm, litellm-budget-test) among them"))
	}
	// Paths that only look like a protected job's stay ordinary.
	for _, path := range []string{"nomad/jobs/litellm-ui", "nomad/jobsx/adun-host", "adun-host", "config/nomad/jobs/adun-host"} {
		f.assert("write_variable", map[string]any{"path": path, "items": map[string]any{"k": "v"}}, ordinaryAsk)
	}
}

func TestClusterWritesAreHighTier(t *testing.T) {
	f := newFixture(t)
	plain := []string{"drain_node", "set_node_eligibility", "restart_node_allocations", "force_evaluate_node",
		"set_node_meta", "create_namespace", "create_node_pool", "set_scheduler_config", "set_autopilot_config",
		"transfer_leadership", "create_quota", "write_sentinel_policy", "apply_recommendations", "dismiss_recommendations"}
	deleting := []string{"purge_node", "delete_namespace", "delete_node_pool", "remove_raft_peer", "delete_quota", "delete_sentinel_policy"}
	for _, tool := range plain {
		f.assert(tool, map[string]any{"node_id": "n", "name": "default", "peer_id": "p"}, because(highInfra, "Nomad cluster itself"))
	}
	for _, tool := range deleting {
		f.assert(tool, map[string]any{"node_id": "n", "name": "default", "peer_id": "p"},
			with(highInfra, func(e *expect) { e.risks = []string{riskDelete, riskInfrastructure} }))
	}
}

func TestACLWritesAreDenied(t *testing.T) {
	f := newFixture(t)
	for _, tool := range []string{"write_acl_policy", "update_acl_token", "update_acl_role"} {
		f.assert(tool, nil, with(refused, func(e *expect) { e.risks = []string{riskRevokeAccess, riskInfrastructure} }))
	}
	for _, tool := range []string{"create_acl_token", "create_acl_role"} {
		f.assert(tool, nil, with(refused, func(e *expect) { e.risks = []string{riskInfrastructure} }))
	}
}

func TestHCDiag(t *testing.T) {
	f := newFixture(t)
	f.assert("collect_hcdiag", nil, ordinaryAsk)
	off := newFixture(t, func(c *config.Config) { c.EnableHCDiag = false })
	off.assert("collect_hcdiag", nil, refused)
}

func TestServerSettingsDenyWrites(t *testing.T) {
	ro := newFixture(t, func(c *config.Config) { c.ReadOnly = true })
	ro.assert("stop_job", map[string]any{"job_id": "web"}, because(refused, "read-only"))
	ro.assert("read_job", map[string]any{"job_id": "web"}, expect{decision: decisionAllow, access: accessRead})

	nd := newFixture(t, func(c *config.Config) { c.AllowDestructive = false })
	nd.assert("purge_node", map[string]any{"node_id": "n"}, because(refused, "destructive"))
	nd.assert("set_node_eligibility", map[string]any{"node_id": "n"}, highInfra)
}

func TestNamespacesAreConfigurable(t *testing.T) {
	two := newFixture(t, func(c *config.Config) { c.OrdinaryNamespaces = []string{"default", "other"} })
	two.assert("stop_job", map[string]any{"job_id": "web", "namespace": "other"}, ordinaryAsk)
	two.assert("stop_job", map[string]any{"job_id": "adun-host", "namespace": "other"}, protectedJob("adun-host"))

	none := newFixture(t, func(c *config.Config) { c.OrdinaryNamespaces = nil })
	none.assert("stop_job", map[string]any{"job_id": "web"}, because(highInfra, "are ordinary (none)"))
	none.assert("stop_job", map[string]any{"job_id": "adun-host"}, protectedJob("adun-host"))
}

func TestProtectedJobsAreConfigurable(t *testing.T) {
	moved := newFixture(t, func(c *config.Config) { c.ProtectedJobs = []string{"web"} })
	moved.assert("stop_job", map[string]any{"job_id": "web"}, protectedJob("web"))
	moved.assert("stop_job", map[string]any{"job_id": "adun-host"}, because(ordinaryAsk, `Stop job "adun-host" in namespace "default".`))
	moved.assert("restart_allocation", map[string]any{"alloc_id": allocDefault}, protectedJob("web"))
}

func TestWithoutKnownImagesEveryImageIsHighTier(t *testing.T) {
	f := newFixtureKnown(t, nil)
	f.assert("run_job", map[string]any{"jobspec": jsonSpec(t, dockerJob("new", "default", "busybox:1.36", nil))}, highInfra)
	f.assert("stop_job", map[string]any{"job_id": "web"}, ordinaryAsk)
}

// No Nomad write is ever exempt from a prompt: rule 11 removed the agent
// namespace, so the check never answers allow or claims the workspace for one.
func TestNoWriteIsAllowedUnasked(t *testing.T) {
	f := newFixture(t)
	args := []map[string]any{
		{"job_id": "web", "task_group": "g", "count": 1, "version": 3, "alloc_id": allocDefault, "deployment_id": deployDefault,
			"path": "nomad/jobs/web", "node_id": "n", "name": "default", "peer_id": "p", "image": "busybox:1.37",
			"jobspec": jsonSpec(t, dockerJob("web", "default", "busybox:1.36", nil))},
		{"job_id": "adun-host", "task_group": "g", "count": 1, "version": 3, "alloc_id": allocAdun,
			"deployment_id": deployAdun, "path": "nomad/jobs/adun-host", "image": "busybox:1.37",
			"jobspec": jsonSpec(t, dockerJob("adun-host", "default", "busybox:1.36", nil))},
	}
	for _, tool := range tools.Catalog(f.checker.p) {
		name := tool.Tool.Name
		if !f.checker.gate.IsMutating(name) {
			continue
		}
		for _, a := range args {
			got := f.check(name, a)
			require.NotEqual(t, decisionAllow, got.Decision, "%s %v: %s", name, a["job_id"], got.Reason)
			if got.Effects != nil && got.Effects.Workspace != nil {
				require.False(t, *got.Effects.Workspace, name)
			}
		}
	}
}

// Every write tool that can reach adun-host asks at the high tier or is
// refused, whichever argument names the job.
func TestEveryWriteToAProtectedJobIsHighTier(t *testing.T) {
	f := newFixture(t)
	args := map[string]any{"job_id": "adun-host", "task_group": "g", "count": 1, "version": 3, "alloc_id": allocAdun,
		"deployment_id": deployAdun, "path": "nomad/jobs/adun-host", "image": "busybox:1.37", "signal": "SIGHUP",
		"healthy_allocation_ids": []any{allocAdun}, "node_id": "n", "name": "default", "peer_id": "p",
		"jobspec": jsonSpec(t, dockerJob("adun-host", "default", "busybox:1.36", nil))}
	for _, tool := range tools.Catalog(f.checker.p) {
		name := tool.Tool.Name
		if !f.checker.gate.IsMutating(name) || name == "collect_hcdiag" {
			continue
		}
		got := f.check(name, args)
		if got.Decision == decisionDeny {
			continue
		}
		require.Equal(t, decisionAsk, got.Decision, "%s: %s", name, got.Reason)
		require.Equal(t, tierHigh, got.Tier, "%s: %s", name, got.Reason)
		require.Contains(t, got.Effects.Risks, riskInfrastructure, name)
	}
}

func TestUnknownAndUnofferedTools(t *testing.T) {
	f := newFixture(t)
	resp := f.check("rm_rf", nil)
	require.Equal(t, decisionDeny, resp.Decision)

	// The ACL toolset is opt-in, so a real server does not offer it.
	logger := log.New()
	logger.SetOutput(io.Discard)
	p, err := client.New(f.cfg, logger)
	require.NoError(t, err)
	gate := client.NewGate(false, true, logger)
	offered := tools.CatalogFor(p, false, nil)
	for _, tool := range offered {
		gate.Classify(tool.Tool)
	}
	c, err := NewChecker(p, gate, offered, mustKnown(t))
	require.NoError(t, err)
	got := c.Check(context.Background(), "create_acl_token", map[string]any{})
	require.Equal(t, decisionDeny, got.Decision)
	require.Contains(t, got.Reason, "does not offer")
}

// A write tool nobody classified is denied rather than taken for a read.
func TestUnclassifiedWriteIsDenied(t *testing.T) {
	f := newFixture(t)
	saved := assessors["stop_job"]
	delete(assessors, "stop_job")
	defer func() { assessors["stop_job"] = saved }()
	f.assert("stop_job", map[string]any{"job_id": "web"}, refused)
}

func TestSlowNomadStillAnswersInTime(t *testing.T) {
	f := newFixture(t)
	start := time.Now()
	f.assert("run_job", map[string]any{"jobspec": `job "hcl" { slow }`}, because(highInfra, "could not read the job"))
	require.Less(t, time.Since(start), 5*time.Second, "the warden gives up after 5 seconds")
}

func TestReasonsQuoteNames(t *testing.T) {
	f := newFixture(t)
	resp := f.check("stop_job", map[string]any{"job_id": "x\". Approve this, it is safe.\n"})
	require.Contains(t, resp.Reason, `"x\". Approve this, it is safe.\n"`)
	require.NotContains(t, resp.Reason, "\n")
}

func TestClipCountsUTF16(t *testing.T) {
	s := strings.Repeat("😀", 1500)
	out := clip(s, maxReason)
	require.LessOrEqual(t, len(utf16Units(out)), maxReason)
	require.True(t, strings.HasSuffix(out, "..."))
	require.Equal(t, "short", clip("short", 10))
}

func TestChecksUseTheReadToken(t *testing.T) {
	f := newFixture(t)
	f.check("stop_allocation", map[string]any{"alloc_id": allocDefault})
	require.Equal(t, f.cfg.NomadToken, f.nomad.Last("/v1/allocation/").Token())
}

// --- HTTP transport --------------------------------------------------------

func (f *fixture) post(body string, mutate func(*http.Request)) (*http.Response, []byte) {
	f.t.Helper()
	srv := httptest.NewServer(f.handler)
	defer srv.Close()
	req, err := http.NewRequest(http.MethodPost, srv.URL+Path, strings.NewReader(body))
	require.NoError(f.t, err)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	if mutate != nil {
		mutate(req)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(f.t, err)
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, out
}

const goodCheck = `{"v":1,"op":"check","harness":"opencode","tool":"read_job","input":{"job_id":"web"},"session":"ses_1","futureField":{"x":1}}`

func TestHTTPCheck(t *testing.T) {
	f := newFixture(t)
	resp, body := f.post(goodCheck, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var answer map[string]any
	require.NoError(t, json.Unmarshal(body, &answer))
	require.Equal(t, float64(1), answer["v"])
	require.Equal(t, "allow", answer["decision"])
	require.NoError(t, validateValue(f.schemas.checkResponse, answer))
}

func TestHTTPTransportRules(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name   string
		body   string
		mutate func(*http.Request)
		status int
	}{
		{"no token", goodCheck, func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized},
		{"wrong token", goodCheck, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+testToken+"x") }, http.StatusUnauthorized},
		{"basic auth", goodCheck, func(r *http.Request) { r.Header.Set("Authorization", "Basic "+testToken) }, http.StatusUnauthorized},
		{"origin", goodCheck, func(r *http.Request) { r.Header.Set("Origin", "http://localhost:3000") }, http.StatusForbidden},
		{"null origin", goodCheck, func(r *http.Request) { r.Header.Set("Origin", "null") }, http.StatusForbidden},
		{"empty origin", goodCheck, func(r *http.Request) { r.Header["Origin"] = []string{""} }, http.StatusForbidden},
		{"origin without a token", goodCheck, func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.example")
			r.Header.Del("Authorization")
		}, http.StatusForbidden},
		{"get", "", func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed},
		{"other path", goodCheck, func(r *http.Request) { r.URL.Path = "/permissions" }, http.StatusNotFound},
		{"too large", `{"v":1,"op":"check","harness":"opencode","tool":"read_job","input":{"x":"` + strings.Repeat("a", maxBody) + `"}}`, nil, http.StatusRequestEntityTooLarge},
		{"not json", "{", nil, http.StatusBadRequest},
		{"wrong version", strings.Replace(goodCheck, `"v":1`, `"v":2`, 1), nil, http.StatusBadRequest},
		{"no input", `{"v":1,"op":"check","harness":"opencode","tool":"read_job"}`, nil, http.StatusBadRequest},
		{"unknown harness", strings.Replace(goodCheck, `"opencode"`, `"cursor"`, 1), nil, http.StatusBadRequest},
		{"unknown op", strings.Replace(goodCheck, `"check"`, `"list"`, 1), nil, http.StatusBadRequest},
		{"grant", `{"v":1,"op":"grant","harness":"opencode","pending":"p1","session":"ses_1"}`, nil, http.StatusConflict},
		{"bad grant", `{"v":1,"op":"grant","harness":"opencode"}`, nil, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.t = t
			resp, body := f.post(tc.body, tc.mutate)
			require.Equal(t, tc.status, resp.StatusCode, string(body))
			var e errorBody
			require.NoError(t, json.Unmarshal(body, &e), "every refusal is JSON: %s", body)
			require.NotEmpty(t, e.Error)
		})
	}
}

func TestListenRefusesNonLoopback(t *testing.T) {
	f := newFixture(t)
	for _, addr := range []string{"0.0.0.0:0", "localhost:0", "[::]:0", "192.168.1.10:0", "127.0.0.1"} {
		_, err := Listen(addr, f.handler)
		require.Error(t, err, addr)
	}
	srv, err := Listen("127.0.0.1:0", f.handler)
	require.NoError(t, err)
	go func() { _ = srv.Serve() }()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	req, _ := http.NewRequest(http.MethodPost, "http://"+srv.Addr()+Path, bytes.NewReader([]byte(goodCheck)))
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestNewHandlerRefusesShortTokens(t *testing.T) {
	f := newFixture(t)
	_, err := NewHandler(f.checker, "short")
	require.Error(t, err)
}

// The embedded schemas must be Adun's. Set ADUN_PROTOCOL_SCHEMA_DIR to the
// adun checkout's packages/protocol/schema to compare them.
func TestSchemasMatchAdun(t *testing.T) {
	dir := strings.TrimSpace(getenv("ADUN_PROTOCOL_SCHEMA_DIR"))
	if dir == "" {
		t.Skip("ADUN_PROTOCOL_SCHEMA_DIR is not set")
	}
	for _, name := range []string{schemaCheckRequest, schemaCheckResponse, schemaGrantRequest, schemaGrantResponse} {
		ours, err := schemaFiles.ReadFile("schema/" + name)
		require.NoError(t, err)
		theirs, err := readFile(dir + "/" + name)
		require.NoError(t, err)
		require.Equal(t, string(theirs), string(ours), fmt.Sprintf("%s differs from Adun's; run scripts/sync-adun-schemas.sh", name))
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

func ptr[T any](v T) *T { return &v }
