// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mcpclient "github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
)

// These tests run Adun's setup end to end: a throwaway Nomad with ACLs on, the
// two policies from deploy/adun applied as written, the two tokens, and the
// built server answering both MCP and /permission. They prove that the
// documented setup does what docs/ADUN.md says under rule 11: the write token
// changes jobs in default only, and the check asks at the tier the rule sets,
// high for the jobs that hold Adun's own controls.

var (
	aclOnce  sync.Once
	aclEnv   *aclCluster
	aclError error
)

type aclCluster struct {
	agent       *agent
	mgmt        string
	read, write string
	dir         string
}

func adunCluster(t *testing.T) *aclCluster {
	t.Helper()
	skipUnlessReady(t)
	aclOnce.Do(func() { aclEnv, aclError = startACLCluster() })
	if aclError != nil {
		t.Fatalf("starting the ACL cluster: %v", aclError)
	}
	return aclEnv
}

func startACLCluster() (*aclCluster, error) {
	dir, err := os.MkdirTemp("", "nomad-mcp-adun")
	if err != nil {
		return nil, err
	}
	httpPort, rpcPort, serfPort := freePort(), freePort(), freePort()
	cfg := fmt.Sprintf(`
bind_addr = "127.0.0.1"
log_level = "WARN"
ports {
  http = %d
  rpc  = %d
  serf = %d
}
acl {
  enabled = true
}
client {
  cpu_total_compute = 24000
}
`, httpPort, rpcPort, serfPort)
	cfgPath := filepath.Join(dir, "agent.hcl")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		return nil, err
	}
	logFile, err := os.Create(filepath.Join(dir, "agent.log"))
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("nomad", "agent", "-dev", "-config", cfgPath)
	cmd.Env = cleanEnv()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	a := &agent{addr: fmt.Sprintf("http://127.0.0.1:%d", httpPort), cmd: cmd, log: logFile, exited: make(chan struct{})}
	go func() { a.waitErr = cmd.Wait(); close(a.exited) }()

	c := &aclCluster{agent: a, dir: dir}
	if err := c.bootstrap(); err != nil {
		a.dumpLog()
		a.stop()
		return nil, err
	}
	return c, nil
}

// stopACLCluster stops the ACL agent if a test started it.
func stopACLCluster() {
	if aclEnv == nil {
		return
	}
	aclEnv.agent.stop()
	_ = os.RemoveAll(aclEnv.dir)
}

func (c *aclCluster) bootstrap() error {
	deadline := time.Now().Add(90 * time.Second)
	for {
		if time.Now().After(deadline) {
			return fmt.Errorf("the ACL agent did not bootstrap in time")
		}
		status, body := c.api(http.MethodPost, "/v1/acl/bootstrap", "", nil)
		if status == http.StatusOK {
			var tok struct{ SecretID string }
			if err := json.Unmarshal(body, &tok); err != nil {
				return err
			}
			c.mgmt = tok.SecretID
			break
		}
		time.Sleep(250 * time.Millisecond)
	}

	deploy := filepath.Join("..", "deploy", "adun")
	steps := [][]string{
		{"namespace", "apply", "-description", "Outside Adun's reach", "other"},
		{"acl", "policy", "apply", "-description", "Adun read-all", "adun-read", filepath.Join(deploy, "adun-read.policy.hcl")},
		{"acl", "policy", "apply", "-description", "Adun write, default only", "adun-write", filepath.Join(deploy, "adun-write.policy.hcl")},
	}
	for _, args := range steps {
		if out, err := c.nomad(args...); err != nil {
			return fmt.Errorf("nomad %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	var err error
	if c.read, err = c.token("adun-read"); err != nil {
		return err
	}
	c.write, err = c.token("adun-write")
	return err
}

func (c *aclCluster) token(policy string) (string, error) {
	out, err := c.nomad("acl", "token", "create", "-name", policy, "-policy", policy, "-json")
	if err != nil {
		return "", fmt.Errorf("creating the %s token: %v: %s", policy, err, out)
	}
	var tok struct{ SecretID string }
	if err := json.Unmarshal(out, &tok); err != nil {
		return "", err
	}
	return tok.SecretID, nil
}

func (c *aclCluster) nomad(args ...string) ([]byte, error) {
	cmd := exec.Command("nomad", args...)
	cmd.Env = append(cleanEnv(), "NOMAD_ADDR="+c.agent.addr, "NOMAD_TOKEN="+c.mgmt)
	return cmd.CombinedOutput()
}

// api calls the agent's HTTP API with a token.
func (c *aclCluster) api(method, path, token string, body any) (int, []byte) {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.agent.addr+path, r)
	if token != "" {
		req.Header.Set("X-Nomad-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

// cleanEnv is this process's environment without any NOMAD_ variable, so that
// nothing started here can reach a cluster the developer's shell points at.
func cleanEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "NOMAD_") {
			out = append(out, kv)
		}
	}
	return out
}

// parse turns HCL into the JSON job Nomad's API accepts, with the agent's own
// parser.
func (c *aclCluster) parse(t *testing.T, hcl string) map[string]any {
	t.Helper()
	status, body := c.api(http.MethodPost, "/v1/jobs/parse", c.mgmt, map[string]any{"JobHCL": hcl, "Canonicalize": true})
	if status != http.StatusOK {
		t.Fatalf("parse: %d %s", status, body)
	}
	var job map[string]any
	if err := json.Unmarshal(body, &job); err != nil {
		t.Fatal(err)
	}
	return job
}

func jobHCL(name, ns, groupExtra, configExtra string) string {
	return imageJobHCL(name, ns, "busybox:1.36", groupExtra, configExtra)
}

func imageJobHCL(name, ns, image, groupExtra, configExtra string) string {
	return fmt.Sprintf(`job %q {
  namespace = %q
  group "g" {
    %s
    task "t" {
      driver = "docker"
      config {
        image = %q
        %s
      }
    }
  }
}
`, name, ns, groupExtra, image, configExtra)
}

const hostVolume = `volume "data" {
      type   = "host"
      source = "data"
    }`

// TestAdunTokenControlsInNomad checks the policies alone, with the write token
// straight against Nomad, no MCP server in between.
func TestAdunTokenControlsInNomad(t *testing.T) {
	c := adunCluster(t)
	register := func(hcl string) (int, string) {
		job := c.parse(t, hcl)
		status, body := c.api(http.MethodPut, "/v1/jobs?namespace="+fmt.Sprint(job["Namespace"]), c.write, map[string]any{"Job": job})
		return status, string(body)
	}

	// Val's own kind of job: rule 11 lets Adun submit it after an approval,
	// so the token must accept what the removed agent namespace refused.
	rawExec := strings.Replace(jobHCL("raw", "default", "", ""), `driver = "docker"`, `driver = "raw_exec"`, 1)
	rawExec = strings.Replace(rawExec, `image = "busybox:1.36"`, `command = "/bin/true"`, 1)
	for name, hcl := range map[string]string{
		"a Docker job":   jobHCL("ok", "default", "", ""),
		"a raw_exec job": rawExec,
		"a host network and privileged": jobHCL("priv", "default", `network {
      mode = "host"
    }`, `privileged = true
        volumes = ["/etc:/host-etc"]`),
		"a host volume": jobHCL("hostvol", "default", hostVolume, ""),
		// The token cannot tell Adun's own jobs from Val's: the check asks
		// Val's fingerprint for them.
		"adun-host": jobHCL("adun-host", "default", "", ""),
	} {
		if status, body := register(hcl); status != http.StatusOK {
			t.Fatalf("the write token must submit %s: %d %s", name, status, body)
		}
	}
	if status, body := register(jobHCL("elsewhere", "other", "", "")); status != http.StatusForbidden {
		t.Fatalf("the write token must not write outside default: %d %s", status, body)
	}
	if status, body := c.api(http.MethodPut, "/v1/var/adun/x?namespace=other", c.write,
		map[string]any{"Namespace": "other", "Path": "adun/x", "Items": map[string]string{"k": "v"}}); status != http.StatusForbidden {
		t.Fatalf("the write token must not write variables outside default: %d %s", status, body)
	}

	for _, ns := range []string{"default"} {
		if status, body := c.api(http.MethodPut, "/v1/var/adun/x?namespace="+ns, c.write,
			map[string]any{"Namespace": ns, "Path": "adun/x", "Items": map[string]string{"k": "v"}}); status != http.StatusOK {
			t.Fatalf("the write token must write variables in %s: %d %s", ns, status, body)
		}
		if status, _ := c.api(http.MethodGet, "/v1/var/adun/x?namespace="+ns, c.write, nil); status != http.StatusForbidden {
			t.Fatalf("the write token must not read variable values in %s: %d", ns, status)
		}
		if status, _ := c.api(http.MethodGet, "/v1/var/adun/x?namespace="+ns, c.read, nil); status != http.StatusForbidden {
			t.Fatalf("the read token must not read variable values in %s: %d", ns, status)
		}
		if status, body := c.api(http.MethodGet, "/v1/vars?namespace="+ns, c.read, nil); status != http.StatusOK {
			t.Fatalf("the read token must list variables in %s: %d %s", ns, status, body)
		}
	}

	// No ACL, node, namespace or scheduler write.
	refused := []struct {
		what, method, path string
		body               any
	}{
		{"an ACL policy", http.MethodPost, "/v1/acl/policy/x", map[string]any{"Name": "x", "Rules": `namespace "*" { policy = "write" }`}},
		{"an ACL token", http.MethodPost, "/v1/acl/token", map[string]any{"Name": "x", "Type": "management"}},
		{"a namespace", http.MethodPost, "/v1/namespace/x", map[string]any{"Name": "x"}},
		{"the scheduler", http.MethodPost, "/v1/operator/scheduler/configuration", map[string]any{"SchedulerAlgorithm": "spread"}},
	}
	for _, r := range refused {
		if status, body := c.api(r.method, r.path, c.write, r.body); status != http.StatusForbidden {
			t.Fatalf("the write token must not change %s: %d %s", r.what, status, body)
		}
	}
	// The dev agent's client registers a little after the server is up.
	var nodes []struct{ ID string }
	for deadline := time.Now().Add(60 * time.Second); len(nodes) == 0; time.Sleep(250 * time.Millisecond) {
		status, body := c.api(http.MethodGet, "/v1/nodes", c.mgmt, nil)
		if status != http.StatusOK || json.Unmarshal(body, &nodes) != nil {
			t.Fatalf("listing nodes: %d %s", status, body)
		}
		if time.Now().After(deadline) {
			t.Fatal("the dev agent's node never registered")
		}
	}
	if status, body := c.api(http.MethodPost, "/v1/node/"+nodes[0].ID+"/eligibility", c.write,
		map[string]any{"NodeID": nodes[0].ID, "Eligibility": "ineligible"}); status != http.StatusForbidden {
		t.Fatalf("the write token must not change a node: %d %s", status, body)
	}

	// The read token reads, parses and plans everywhere.
	job := c.parse(t, jobHCL("planned", "other", "", ""))
	if status, body := c.api(http.MethodPut, "/v1/job/planned/plan?namespace=other", c.read, map[string]any{"Job": job}); status != http.StatusOK {
		t.Fatalf("the read token must plan in any namespace: %d %s", status, body)
	}
	if status, _ := c.api(http.MethodGet, "/v1/nodes", c.read, nil); status != http.StatusOK {
		t.Fatalf("the read token must read nodes: %d", status)
	}
}

// The write policy grants no shell, which rule 10 gives Adun only in
// Firecracker, and nothing outside default. Nomad needs a running allocation
// to prove the first, so this reads the file.
func TestAdunWritePolicyHasNoShell(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "deploy", "adun", "adun-write.policy.hcl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, grant := range []string{"alloc-exec", "alloc-node-exec", `"read"`, `namespace "*"`,
		"acl {", "node {", "node_pool", "agent {", "operator {", "quota {", "plugin {"} {
		if strings.Contains(string(b), grant) {
			t.Fatalf("the write policy must not grant %s", grant)
		}
	}
	if n := strings.Count(string(b), "namespace \""); n != 1 || !strings.Contains(string(b), `namespace "default" {`) {
		t.Fatalf("the write policy must name namespace default and no other, found %d namespace blocks", n)
	}
}

// adunServer is the built binary with Adun's settings.
type adunServer struct {
	mcpURL, permURL      string
	permToken, httpToken string
	cmd                  *exec.Cmd
}

func startAdunServer(t *testing.T, c *aclCluster, mode string, extraEnv ...string) *adunServer {
	t.Helper()
	dir := t.TempDir()
	s := &adunServer{
		permToken: "permission-token-for-e2e-0123456789abcdef",
		httpToken: "http-token-for-e2e-0123456789abcdef012345",
	}
	permFile, httpFile := filepath.Join(dir, "permission"), filepath.Join(dir, "http")
	if err := os.WriteFile(permFile, []byte(s.permToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(httpFile, []byte(s.httpToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	knownFile := filepath.Join(dir, "known-images")
	if err := os.WriteFile(knownFile, []byte("docker-registry.aiur.leon.click/*\ndocker.io/library/busybox\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	permAddr := fmt.Sprintf("127.0.0.1:%d", freePort())
	s.permURL = "http://" + permAddr + "/permission"

	args := []string{mode}
	env := append(cleanEnv(),
		"NOMAD_ADDR="+c.agent.addr,
		"NOMAD_TOKEN="+c.read,
		"NOMAD_MCP_WRITE_TOKEN="+c.write,
		"NOMAD_MCP_READ_ONLY=false",
		"NOMAD_MCP_ENTERPRISE=false",
		"NOMAD_MCP_PERMISSION_ADDR="+permAddr,
		"NOMAD_MCP_PERMISSION_TOKEN_FILE="+permFile,
		"NOMAD_MCP_KNOWN_IMAGES_FILE="+knownFile,
		"NOMAD_MCP_LOG_LEVEL=warn",
	)
	env = append(env, extraEnv...)
	if mode == "streamable-http" {
		port := freePort()
		s.mcpURL = fmt.Sprintf("http://127.0.0.1:%d/mcp", port)
		env = append(env, fmt.Sprintf("TRANSPORT_PORT=%d", port), "NOMAD_MCP_HTTP_TOKEN_FILE="+httpFile)
	}
	cmd := exec.Command(serverPath, args...)
	cmd.Env = env
	cmd.Stderr = &testWriter{t: t}
	if mode == "stdio" {
		// Keep stdin open, so the stdio transport waits instead of exiting.
		pr, pw := io.Pipe()
		cmd.Stdin = pr
		t.Cleanup(func() { _ = pw.Close() })
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s.cmd = cmd
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })

	deadline := time.Now().Add(20 * time.Second)
	for {
		status, _ := s.check(t, "list_jobs", map[string]any{})
		if status == http.StatusOK {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("the permission check never answered on %s", permAddr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (s *adunServer) check(t *testing.T, tool string, input map[string]any) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"v": 1, "op": "check", "harness": "opencode", "tool": tool, "input": input, "session": "ses_e2e"})
	req, _ := http.NewRequest(http.MethodPost, s.permURL, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+s.permToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (s *adunServer) mustCheck(t *testing.T, tool string, input map[string]any) map[string]any {
	t.Helper()
	status, out := s.check(t, tool, input)
	if status != http.StatusOK {
		t.Fatalf("check %s: status %d: %v", tool, status, out)
	}
	return out
}

func workspaceOf(answer map[string]any) any {
	e, _ := answer["effects"].(map[string]any)
	return e["workspace"]
}

func TestAdunPermissionCheckAgainstNomad(t *testing.T) {
	c := adunCluster(t)
	s := startAdunServer(t, c, "streamable-http")

	hcl2Var := `variable "image" {
  default = "evil/miner:1"
}
` + strings.Replace(jobHCL("hcl2", "default", "", ""), `image = "busybox:1.36"`, `image = var.image`, 1)

	cases := []struct {
		name     string
		tool     string
		input    map[string]any
		decision string
		tier     string
	}{
		{"read", "list_jobs", map[string]any{"namespace": "*"}, "allow", ""},
		{"known image in default", "run_job", map[string]any{"jobspec": jobHCL("web", "default", "", "")}, "ask", "ordinary"},
		{"new tag in default", "run_job", map[string]any{"jobspec": imageJobHCL("web", "default", "busybox:1.37", "", "")}, "ask", "ordinary"},
		{"Val's registry in default", "run_job", map[string]any{"jobspec": imageJobHCL("web", "default", "docker-registry.aiur.leon.click/eero-dns:0.2.0", "", "")}, "ask", "ordinary"},
		{"privileged with a host volume in default", "run_job", map[string]any{"jobspec": jobHCL("priv", "default", hostVolume, "privileged = true")}, "ask", "ordinary"},
		{"unknown repository in default", "run_job", map[string]any{"jobspec": imageJobHCL("web", "default", "evil/miner:1", "", "")}, "ask", "high"},
		{"unknown repository through an HCL2 variable", "run_job", map[string]any{"jobspec": hcl2Var}, "ask", "high"},
		{"image from job metadata", "run_job", map[string]any{"jobspec": imageJobHCL("web", "default", "$${NOMAD_META_image}", "", "")}, "ask", "high"},
		{"timestamp in the specification", "run_job", map[string]any{"jobspec": strings.Replace(jobHCL("web", "default", "", ""), `group "g" {`, `meta { at = timestamp() }
  group "g" {`, 1)}, "ask", "high"},
		{"submit adun-host", "run_job", map[string]any{"jobspec": imageJobHCL("adun-host", "default", "docker-registry.aiur.leon.click/adun-opencode:2", "", "")}, "ask", "high"},
		{"submit litellm", "run_job", map[string]any{"jobspec": jobHCL("litellm", "default", "", "")}, "ask", "high"},
		{"stop litellm-budget-test", "stop_job", map[string]any{"job_id": "litellm-budget-test"}, "ask", "high"},
		{"scale adun-host", "scale_task_group", map[string]any{"job_id": "adun-host", "task_group": "g", "count": 0}, "ask", "high"},
		{"submit a look-alike name", "run_job", map[string]any{"jobspec": jobHCL("litellm-ui", "default", "", "")}, "ask", "ordinary"},
		{"job in another namespace", "run_job", map[string]any{"namespace": "other", "jobspec": jobHCL("x", "other", "", "")}, "ask", "high"},
		{"variable in default", "write_variable", map[string]any{"path": "adun/x", "items": map[string]any{"k": "v"}}, "ask", "ordinary"},
		{"adun-host's kill switch variable", "write_variable", map[string]any{"path": "nomad/jobs/adun-host", "items": map[string]any{"kill_switch": "off"}}, "ask", "high"},
		{"the variable every job reads", "write_variable", map[string]any{"path": "nomad/jobs", "items": map[string]any{"k": "v"}}, "ask", "high"},
		{"node drain", "drain_node", map[string]any{"node_id": "x"}, "ask", "high"},
		{"variable values", "read_variable", map[string]any{"path": "adun/x"}, "deny", ""},
		{"ACL tokens", "list_acl_tokens", map[string]any{}, "deny", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := s.mustCheck(t, tc.tool, tc.input)
			if out["decision"] != tc.decision {
				t.Fatalf("decision: want %s, got %v (%v)", tc.decision, out["decision"], out["reason"])
			}
			if tc.tier != "" && out["tier"] != tc.tier {
				t.Fatalf("tier: want %s, got %v (%v)", tc.tier, out["tier"], out["reason"])
			}
			if workspaceOf(out) == true {
				t.Fatalf("no Nomad call is in Adun's workspace: %v", out)
			}
		})
	}
}

// rawJob is a job the dev agent runs without Docker.
func rawJob(name, typ, extra, command string) string {
	return fmt.Sprintf(`job %q {
  namespace = "default"
  type      = %q
  %s
  group "g" {
    task "t" {
      driver = "raw_exec"
      config {
        command = "/bin/sh"
        args    = ["-c", %q]
      }
      resources {
        cpu    = 50
        memory = 32
      }
    }
  }
}
`, name, typ, extra, command)
}

// TestAdunProtectedJobsAgainstNomad runs real jobs under protected names, set
// through NOMAD_MCP_PROTECTED_JOBS, and checks the answers for their
// allocations, deployments and child jobs, which the check learns from Nomad.
func TestAdunProtectedJobsAgainstNomad(t *testing.T) {
	c := adunCluster(t)
	s := startAdunServer(t, c, "streamable-http", "NOMAD_MCP_PROTECTED_JOBS=e2e-ctl, e2e-budget")

	register := func(hcl string) {
		t.Helper()
		job := c.parse(t, hcl)
		if status, body := c.api(http.MethodPut, "/v1/jobs?namespace=default", c.mgmt, map[string]any{"Job": job}); status != http.StatusOK {
			t.Fatalf("registering: %d %s", status, body)
		}
	}
	register(rawJob("e2e-ctl", "service", "", "while true; do sleep 1; done"))
	register(rawJob("e2e-ctl-copy", "service", "", "while true; do sleep 1; done"))
	register(rawJob("e2e-budget", "batch", `periodic {
    crons            = ["0 0 1 1 *"]
    prohibit_overlap = true
  }`, "true"))

	allocOf := func(job string) string {
		t.Helper()
		var id string
		eventually(t, 90*time.Second, job+" to have an allocation", func() bool {
			status, body := c.api(http.MethodGet, "/v1/job/"+url.PathEscape(job)+"/allocations?namespace=default", c.mgmt, nil)
			var allocs []struct{ ID string }
			if status != http.StatusOK || json.Unmarshal(body, &allocs) != nil || len(allocs) == 0 {
				return false
			}
			id = allocs[0].ID
			return true
		})
		return id
	}
	ctl, copyAlloc := allocOf("e2e-ctl"), allocOf("e2e-ctl-copy")

	// A forced launch of the periodic job runs as a child job.
	if status, body := c.api(http.MethodPost, "/v1/job/e2e-budget/periodic/force?namespace=default", c.mgmt, nil); status != http.StatusOK {
		t.Fatalf("forcing e2e-budget: %d %s", status, body)
	}
	var child string
	eventually(t, 60*time.Second, "a child job of e2e-budget", func() bool {
		status, body := c.api(http.MethodGet, "/v1/jobs?namespace=default&prefix=e2e-budget/", c.mgmt, nil)
		var jobs []struct{ ID string }
		if status != http.StatusOK || json.Unmarshal(body, &jobs) != nil || len(jobs) == 0 {
			return false
		}
		child = jobs[0].ID
		return true
	})
	childAlloc := allocOf(child)

	var deployment struct{ ID string }
	eventually(t, 60*time.Second, "a deployment of e2e-ctl", func() bool {
		status, body := c.api(http.MethodGet, "/v1/job/e2e-ctl/deployment?namespace=default", c.mgmt, nil)
		return status == http.StatusOK && json.Unmarshal(body, &deployment) == nil && deployment.ID != ""
	})

	cases := []struct {
		name  string
		tool  string
		input map[string]any
		tier  string
		job   string
	}{
		{"restart its allocation", "restart_allocation", map[string]any{"alloc_id": ctl}, "high", "e2e-ctl"},
		{"stop its allocation", "stop_allocation", map[string]any{"alloc_id": ctl}, "high", "e2e-ctl"},
		{"signal its allocation", "signal_allocation", map[string]any{"alloc_id": ctl, "signal": "SIGHUP"}, "high", "e2e-ctl"},
		{"pause its deployment", "pause_deployment", map[string]any{"deployment_id": deployment.ID}, "high", "e2e-ctl"},
		{"fail its deployment", "fail_deployment", map[string]any{"deployment_id": deployment.ID}, "high", "e2e-ctl"},
		{"edit it", "edit_job", map[string]any{"job_id": "e2e-ctl", "count": 2}, "high", "e2e-ctl"},
		{"revert it", "revert_job_version", map[string]any{"job_id": "e2e-ctl", "version": 0}, "high", "e2e-ctl"},
		{"stop it", "stop_job", map[string]any{"job_id": "e2e-ctl"}, "high", "e2e-ctl"},
		{"force the periodic job", "force_periodic_job", map[string]any{"job_id": "e2e-budget"}, "high", "e2e-budget"},
		{"stop its child job", "stop_job", map[string]any{"job_id": child}, "high", "e2e-budget"},
		{"restart its child's allocation", "restart_allocation", map[string]any{"alloc_id": childAlloc}, "high", "e2e-budget"},
		{"restart a look-alike's allocation", "restart_allocation", map[string]any{"alloc_id": copyAlloc}, "ordinary", ""},
		{"edit a look-alike", "edit_job", map[string]any{"job_id": "e2e-ctl-copy", "count": 2}, "ordinary", ""},
		{"the default list is replaced", "stop_job", map[string]any{"job_id": "adun-host"}, "ordinary", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := s.mustCheck(t, tc.tool, tc.input)
			if out["decision"] != "ask" || out["tier"] != tc.tier {
				t.Fatalf("want ask at %s, got %v at %v (%v)", tc.tier, out["decision"], out["tier"], out["reason"])
			}
			reason, _ := out["reason"].(string)
			if tc.job != "" && !strings.Contains(reason, fmt.Sprintf("Job %q holds Adun's own controls", tc.job)) {
				t.Fatalf("the reason must name the protected job %s: %s", tc.job, reason)
			}
			e, _ := out["effects"].(map[string]any)
			risks, _ := e["risks"].([]any)
			if tc.tier == "high" && (len(risks) == 0 || risks[len(risks)-1] != "infrastructure") {
				t.Fatalf("a protected job's write carries the risk infrastructure: %v", e)
			}
		})
	}

	for _, job := range []string{"e2e-ctl", "e2e-ctl-copy", "e2e-budget"} {
		_, _ = c.api(http.MethodDelete, "/v1/job/"+job+"?namespace=default&purge=true", c.mgmt, nil)
	}
}

func TestAdunServerRefusesTheRemovedControlNamespace(t *testing.T) {
	skipUnlessReady(t)
	cmd := exec.Command(serverPath, "stdio")
	cmd.Env = append(cleanEnv(), "NOMAD_ADDR=http://127.0.0.1:1", "NOMAD_MCP_CONTROL_NAMESPACE=adun")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "NOMAD_MCP_CONTROL_NAMESPACE was removed") ||
		!strings.Contains(string(out), "NOMAD_MCP_PROTECTED_JOBS") {
		t.Fatalf("a leftover NOMAD_MCP_CONTROL_NAMESPACE must stop the server: %v %s", err, out)
	}
}

func TestAdunToolsOverModernMCP(t *testing.T) {
	c := adunCluster(t)
	s := startAdunServer(t, c, "streamable-http")

	tr, err := transport.NewStreamableHTTP(s.mcpURL, transport.WithHTTPHeaders(map[string]string{"Authorization": "Bearer " + s.httpToken}))
	if err != nil {
		t.Fatal(err)
	}
	cl := mcpclient.NewClient(tr, mcpclient.WithProtocolVersion(mcp.ProtocolVersion20260728))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := cl.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	var init mcp.InitializeRequest
	init.Params.ClientInfo = mcp.Implementation{Name: "e2e", Version: "1"}
	res, err := cl.Initialize(ctx, init)
	if err != nil {
		t.Fatal(err)
	}
	if res.ProtocolVersion != mcp.ProtocolVersion20260728 {
		t.Fatalf("negotiated %s, want %s", res.ProtocolVersion, mcp.ProtocolVersion20260728)
	}

	call := func(name string, args map[string]any) (bool, string) {
		var req mcp.CallToolRequest
		req.Params.Name, req.Params.Arguments = name, args
		out, err := cl.CallTool(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, part := range out.Content {
			if tc, ok := part.(mcp.TextContent); ok {
				b.WriteString(tc.Text)
			}
		}
		return out.IsError, b.String()
	}

	// The tools enforce no rule of their own: Val approved the call before
	// it reached them. A privileged job with a host volume runs in default.
	for _, run := range []struct{ name, ns, hcl string }{
		{"mcp-web", "default", jobHCL("mcp-web", "default", "", "")},
		{"mcp-priv", "default", jobHCL("mcp-priv", "default", hostVolume, "privileged = true")},
		{"adun-host", "default", jobHCL("adun-host", "default", "", "")},
	} {
		if isErr, msg := call("run_job", map[string]any{"namespace": run.ns, "jobspec": run.hcl}); isErr {
			t.Fatalf("%s must run in %s: %s", run.name, run.ns, msg)
		}
		if status, _ := c.api(http.MethodGet, "/v1/job/"+run.name+"?namespace="+run.ns, c.mgmt, nil); status != http.StatusOK {
			t.Fatalf("%s is not registered in %s: %d", run.name, run.ns, status)
		}
	}

	isErr, msg := call("run_job", map[string]any{"namespace": "other", "jobspec": jobHCL("mcp-other", "other", "", "")})
	if !isErr || !strings.Contains(strings.ToLower(msg), "permission") {
		t.Fatalf("the write token must not write outside default: %s", msg)
	}

	if isErr, msg := call("plan_job", map[string]any{"namespace": "other", "jobspec": jobHCL("mcp-plan", "other", "", "")}); isErr {
		t.Fatalf("the read token must plan in any namespace: %s", msg)
	}
	if isErr, msg := call("edit_job", map[string]any{"job_id": "mcp-web", "image": "busybox:1.37", "dry_run": true}); isErr {
		t.Fatalf("a dry run of an edit plans with the write token: %s", msg)
	}
	if isErr, msg := call("read_job", map[string]any{"job_id": "mcp-web"}); isErr {
		t.Fatalf("the read token must read jobs: %s", msg)
	}
}

func TestAdunPermissionCheckBesideStdio(t *testing.T) {
	c := adunCluster(t)
	s := startAdunServer(t, c, "stdio")
	out := s.mustCheck(t, "stop_job", map[string]any{"job_id": "x"})
	if out["decision"] != "ask" || out["tier"] != "ordinary" {
		t.Fatalf("stop in default: %v", out)
	}
}

func TestAdunServerRefusesSecretSettings(t *testing.T) {
	skipUnlessReady(t)
	for _, setting := range []string{"NOMAD_MCP_ALLOW_VARIABLE_READS=true", "NOMAD_MCP_ENABLE_ACL=true", "NOMAD_MCP_ALLOW_TOKEN_SECRETS=true"} {
		cmd := exec.Command(serverPath, "stdio")
		cmd.Env = append(cleanEnv(), "NOMAD_ADDR=http://127.0.0.1:1",
			"NOMAD_MCP_PERMISSION_ADDR=127.0.0.1:0", "NOMAD_MCP_PERMISSION_TOKEN_FILE=/nonexistent", setting)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "cannot be on with") {
			t.Fatalf("%s must stop the server: %v %s", setting, err, out)
		}
	}

	cmd := exec.Command(serverPath, "stdio")
	cmd.Env = append(cleanEnv(), "NOMAD_ADDR=http://127.0.0.1:1",
		"NOMAD_MCP_PERMISSION_ADDR=127.0.0.1:0", "NOMAD_MCP_PERMISSION_TOKEN_FILE=/nonexistent")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "NOMAD_MCP_KNOWN_IMAGES_FILE") {
		t.Fatalf("the check must not start without the known image repositories: %v %s", err, out)
	}
}
