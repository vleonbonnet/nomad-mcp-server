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
// namespace and the two policies from deploy/adun applied as written, the two
// tokens, and the built server answering both MCP and /permission. They prove
// that the documented setup does what docs/ADUN.md says, and where Nomad's own
// controls stop and this server's begin.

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
		{"namespace", "apply", filepath.Join(deploy, "agent-namespace.hcl")},
		{"acl", "policy", "apply", "-description", "Adun read-all", "adun-read", filepath.Join(deploy, "adun-read.policy.hcl")},
		{"acl", "policy", "apply", "-description", "Adun write, agent only", "adun-write", filepath.Join(deploy, "adun-write.policy.hcl")},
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
	return fmt.Sprintf(`job %q {
  namespace = %q
  group "g" {
    %s
    task "t" {
      driver = "docker"
      config {
        image = "busybox:1.36"
        %s
      }
    }
  }
}
`, name, ns, groupExtra, configExtra)
}

const bridge = `network {
      mode = "bridge"
    }`

// TestAdunNamespaceControlsInNomad checks the namespace and policies alone,
// with the write token straight against Nomad, no MCP server in between.
func TestAdunNamespaceControlsInNomad(t *testing.T) {
	c := adunCluster(t)
	register := func(hcl string) (int, string) {
		job := c.parse(t, hcl)
		status, body := c.api(http.MethodPut, "/v1/jobs?namespace="+fmt.Sprint(job["Namespace"]), c.write, map[string]any{"Job": job})
		return status, string(body)
	}

	if status, body := register(jobHCL("ok", "agent", bridge, "")); status != http.StatusOK {
		t.Fatalf("a Docker job on a bridge network must register in agent: %d %s", status, body)
	}
	rawExec := strings.Replace(jobHCL("raw", "agent", bridge, ""), `driver = "docker"`, `driver = "raw_exec"`, 1)
	rawExec = strings.Replace(rawExec, `image = "busybox:1.36"`, `command = "/bin/true"`, 1)
	if status, body := register(rawExec); status == http.StatusOK || !strings.Contains(body, "raw_exec") {
		t.Fatalf("the namespace must refuse raw_exec: %d %s", status, body)
	}
	if status, body := register(jobHCL("hostnet", "agent", `network {
      mode = "host"
    }`, "")); status == http.StatusOK || !strings.Contains(body, "host") {
		t.Fatalf("the namespace must refuse a host network: %d %s", status, body)
	}
	if status, body := register(jobHCL("nomode", "agent", `network {
      port "http" {}
    }`, "")); status == http.StatusOK {
		t.Fatalf("the namespace must refuse a network block without a mode: %d %s", status, body)
	}
	if status, body := register(jobHCL("hostvol", "agent", bridge+`
    volume "data" {
      type   = "host"
      source = "data"
    }`, "")); status != http.StatusForbidden {
		t.Fatalf("the write policy must refuse host volumes: %d %s", status, body)
	}
	if status, body := register(jobHCL("elsewhere", "default", "", "")); status != http.StatusForbidden {
		t.Fatalf("the write token must not write outside agent: %d %s", status, body)
	}

	// What Nomad does not stop: Docker's own options. This is why the
	// server inspects every job submitted to agent.
	if status, body := register(jobHCL("priv", "agent", bridge, `privileged = true
        network_mode = "host"
        volumes = ["/etc:/host-etc"]`)); status != http.StatusOK {
		t.Fatalf("Nomad itself accepts Docker host options in agent (expected on Nomad 2.1.1): %d %s", status, body)
	}

	// The read token reads, parses and plans everywhere, and lists but
	// never reads variables.
	if status, body := c.api(http.MethodPut, "/v1/var/adun/x?namespace=agent", c.write,
		map[string]any{"Namespace": "agent", "Path": "adun/x", "Items": map[string]string{"k": "v"}}); status != http.StatusOK {
		t.Fatalf("the write token must write variables in agent: %d %s", status, body)
	}
	if status, _ := c.api(http.MethodGet, "/v1/var/adun/x?namespace=agent", c.read, nil); status != http.StatusForbidden {
		t.Fatalf("the read token must not read variable values: %d", status)
	}
	if status, _ := c.api(http.MethodGet, "/v1/var/adun/x?namespace=agent", c.write, nil); status != http.StatusForbidden {
		t.Fatalf("the write token must not read variable values either: %d", status)
	}
	if status, body := c.api(http.MethodGet, "/v1/vars?namespace=agent", c.read, nil); status != http.StatusOK {
		t.Fatalf("the read token must list variables: %d %s", status, body)
	}
	job := c.parse(t, jobHCL("planned", "default", "", ""))
	if status, body := c.api(http.MethodPut, "/v1/job/planned/plan?namespace=default", c.read, map[string]any{"Job": job}); status != http.StatusOK {
		t.Fatalf("the read token must plan in any namespace: %d %s", status, body)
	}
	if status, _ := c.api(http.MethodGet, "/v1/nodes", c.read, nil); status != http.StatusOK {
		t.Fatalf("the read token must read nodes: %d", status)
	}
}

// adunServer is the built binary with Adun's settings.
type adunServer struct {
	mcpURL, permURL      string
	permToken, httpToken string
	cmd                  *exec.Cmd
}

func startAdunServer(t *testing.T, c *aclCluster, mode string) *adunServer {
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
		"NOMAD_MCP_LOG_LEVEL=warn",
	)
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

	cases := []struct {
		name      string
		tool      string
		input     map[string]any
		decision  string
		tier      string
		workspace any
	}{
		{"read", "list_jobs", map[string]any{"namespace": "*"}, "allow", "", nil},
		{"clean hcl in agent", "run_job", map[string]any{"namespace": "agent", "jobspec": jobHCL("clean", "agent", bridge, "")}, "allow", "", true},
		{"privileged hcl in agent", "run_job", map[string]any{"namespace": "agent", "jobspec": jobHCL("priv", "agent", bridge, "privileged = true")}, "deny", "", false},
		{"host volume through docker in agent", "run_job", map[string]any{"namespace": "agent", "jobspec": jobHCL("bind", "agent", bridge, `volumes = ["/:/host"]`)}, "deny", "", false},
		{"hcl in default", "run_job", map[string]any{"jobspec": jobHCL("web", "default", "", "")}, "ask", "high", false},
		{"variable in agent", "write_variable", map[string]any{"namespace": "agent", "path": "adun/x", "items": map[string]any{"k": "v"}}, "allow", "", true},
		{"node drain", "drain_node", map[string]any{"node_id": "x"}, "ask", "high", false},
		{"variable values", "read_variable", map[string]any{"namespace": "agent", "path": "adun/x"}, "deny", "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := s.mustCheck(t, tc.tool, tc.input)
			if out["decision"] != tc.decision {
				t.Fatalf("decision: want %s, got %v (%v)", tc.decision, out["decision"], out["reason"])
			}
			if tc.tier != "" && out["tier"] != tc.tier {
				t.Fatalf("tier: want %s, got %v", tc.tier, out["tier"])
			}
			if tc.workspace != nil && workspaceOf(out) != tc.workspace {
				t.Fatalf("workspace: want %v, got %v (%v)", tc.workspace, workspaceOf(out), out["reason"])
			}
		})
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

	if isErr, msg := call("run_job", map[string]any{"namespace": "agent", "jobspec": jobHCL("adun-clean", "agent", bridge, "")}); isErr {
		t.Fatalf("a clean job in agent must run: %s", msg)
	}
	if status, _ := c.api(http.MethodGet, "/v1/job/adun-clean?namespace=agent", c.mgmt, nil); status != http.StatusOK {
		t.Fatalf("the job is not registered in agent: %d", status)
	}

	isErr, msg := call("run_job", map[string]any{"namespace": "agent", "jobspec": jobHCL("adun-priv", "agent", bridge, "privileged = true")})
	if !isErr || !strings.Contains(msg, "Adun's workspace") {
		t.Fatalf("a privileged job in agent must be refused by the tool: %s", msg)
	}
	if status, _ := c.api(http.MethodGet, "/v1/job/adun-priv?namespace=agent", c.mgmt, nil); status != http.StatusNotFound {
		t.Fatalf("the refused job reached Nomad: %d", status)
	}

	isErr, msg = call("run_job", map[string]any{"jobspec": jobHCL("adun-default", "default", "", "")})
	if !isErr || !strings.Contains(strings.ToLower(msg), "permission") {
		t.Fatalf("the write token must not write outside agent: %s", msg)
	}

	if isErr, msg := call("plan_job", map[string]any{"jobspec": jobHCL("adun-plan", "default", "", "")}); isErr {
		t.Fatalf("the read token must plan outside agent: %s", msg)
	}
	if isErr, msg := call("read_job", map[string]any{"namespace": "agent", "job_id": "adun-clean"}); isErr {
		t.Fatalf("the read token must read jobs: %s", msg)
	}
}

func TestAdunPermissionCheckBesideStdio(t *testing.T) {
	c := adunCluster(t)
	s := startAdunServer(t, c, "stdio")
	out := s.mustCheck(t, "stop_job", map[string]any{"namespace": "agent", "job_id": "x"})
	if out["decision"] != "allow" || workspaceOf(out) != true {
		t.Fatalf("stop in agent: %v", out)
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
}
