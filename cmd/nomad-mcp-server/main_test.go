// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	mcpclient "github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/suyash1603/nomad-mcp-server/internal/nomadtest"
	"github.com/suyash1603/nomad-mcp-server/pkg/client"
	"github.com/suyash1603/nomad-mcp-server/pkg/config"
)

const (
	readToken  = "read-token-aaaaaaaaaaaaaaaaaaaaaaaa"
	writeToken = "write-token-bbbbbbbbbbbbbbbbbbbbbbb"
	httpToken  = "http-token-cccccccccccccccccccccccccccc"
)

func testConfig(nomadURL string) *config.Config {
	return &config.Config{
		NomadAddr:          nomadURL,
		NomadToken:         readToken,
		WriteToken:         writeToken,
		NomadNamespace:     config.DefaultNomadNamespace,
		OrdinaryNamespaces: []string{config.DefaultOrdinaryNamespaces},
		ProtectedJobs:      []string{"adun-host", "litellm", "litellm-budget-test"},
		MaxLogBytes:        config.DefaultMaxLogBytes,
		AllowDestructive:   true,
		Enterprise:         "false",
		TransportMode:      "streamable-http",
		MCPCORSMode:        config.DefaultCORSMode,
		RateLimitGlobal:    "100:200",
		RateLimitSession:   "100:200",
		PermissionAddr:     "127.0.0.1:0",
	}
}

func quietLogger() *log.Logger {
	l := log.New()
	l.SetOutput(io.Discard)
	return l
}

// startHTTP serves the real HTTP routes in front of a fake Nomad.
func startHTTP(t *testing.T, cfg *config.Config, token string) *httptest.Server {
	t.Helper()
	mcpServer, _, err := buildServer(cfg, quietLogger())
	require.NoError(t, err)
	mux := httpMux(cfg, quietLogger(), mcpServer, "/mcp", token, client.LoadCORSConfig(cfg))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func connect(t *testing.T, url string, headers map[string]string, opts ...mcpclient.ClientOption) *mcpclient.Client {
	t.Helper()
	tr, err := transport.NewStreamableHTTP(url, transport.WithHTTPHeaders(headers))
	require.NoError(t, err)
	c := mcpclient.NewClient(tr, opts...)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, c.Start(ctx))
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func initialize(t *testing.T, c *mcpclient.Client) *mcp.InitializeResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var req mcp.InitializeRequest
	req.Params.ClientInfo = mcp.Implementation{Name: "test", Version: "1"}
	res, err := c.Initialize(ctx, req)
	require.NoError(t, err)
	return res
}

func callTool(t *testing.T, c *mcpclient.Client, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var req mcp.CallToolRequest
	req.Params.Name = name
	req.Params.Arguments = args
	res, err := c.CallTool(ctx, req)
	require.NoError(t, err)
	return res
}

func text(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

// OpenCode shares one connection to a server between its sessions only when
// the server speaks 2026-07-28, the revision without protocol sessions.
func TestStreamableHTTPServesProtocol20260728(t *testing.T) {
	fake := nomadtest.New(t)
	srv := startHTTP(t, testConfig(fake.URL), httpToken)

	c := connect(t, srv.URL+"/mcp", map[string]string{"Authorization": "Bearer " + httpToken},
		mcpclient.WithProtocolVersion(mcp.ProtocolVersion20260728))
	res := initialize(t, c)
	require.Equal(t, mcp.ProtocolVersion20260728, res.ProtocolVersion)

	out := callTool(t, c, "read_job", map[string]any{"job_id": nomadtest.HealthyJob})
	require.False(t, out.IsError, text(out))
	require.Equal(t, readToken, fake.Last("/v1/job/"+nomadtest.HealthyJob).Token(), "reads use the read token")
}

func TestStreamableHTTPStillServesTheLegacyHandshake(t *testing.T) {
	fake := nomadtest.New(t)
	srv := startHTTP(t, testConfig(fake.URL), httpToken)

	c := connect(t, srv.URL+"/mcp", map[string]string{"Authorization": "Bearer " + httpToken},
		mcpclient.WithProtocolVersion(mcp.ProtocolVersion20251125))
	res := initialize(t, c)
	require.Equal(t, mcp.ProtocolVersion20251125, res.ProtocolVersion)
	out := callTool(t, c, "list_jobs", nil)
	require.False(t, out.IsError, text(out))
}

func TestStreamableHTTPWritesUseTheWriteToken(t *testing.T) {
	fake := nomadtest.New(t)
	cfg := testConfig(fake.URL)
	srv := startHTTP(t, cfg, httpToken)
	c := connect(t, srv.URL+"/mcp", map[string]string{"Authorization": "Bearer " + httpToken},
		mcpclient.WithProtocolVersion(mcp.ProtocolVersion20260728))
	initialize(t, c)

	fake.Handle("PUT /v1/job/"+nomadtest.HealthyJob+"/scale", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"EvalID": nomadtest.EvalID})
	})
	fake.Handle("POST /v1/job/"+nomadtest.HealthyJob+"/scale", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"EvalID": nomadtest.EvalID})
	})
	out := callTool(t, c, "scale_task_group", map[string]any{"job_id": nomadtest.HealthyJob, "task_group": "app", "count": 2})
	require.False(t, out.IsError, text(out))
	require.Equal(t, writeToken, fake.Last("/scale").Token(), "writes use the write token")
}

func TestStreamableHTTPRequiresTheBearerToken(t *testing.T) {
	fake := nomadtest.New(t)
	srv := startHTTP(t, testConfig(fake.URL), httpToken)

	for _, auth := range []string{"", "Bearer wrong", "Bearer " + httpToken + "x"} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"server/discover"}`))
		req.Header.Set("Content-Type", "application/json")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, auth)
	}

	resp, err := http.Get(srv.URL + "/health")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.Contains(t, string(body), `"permission_check":true`)
}

func TestStreamableHTTPRefusesScopeHeadersWithThePermissionCheck(t *testing.T) {
	fake := nomadtest.New(t)
	srv := startHTTP(t, testConfig(fake.URL), "")

	for _, h := range []string{client.NomadNamespaceHeader, client.NomadRegionHeader} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{}`))
		req.Header.Set(h, "default")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, h)
	}
}

func TestStdioServesProtocol20260728(t *testing.T) {
	fake := nomadtest.New(t)
	cfg := testConfig(fake.URL)
	cfg.TransportMode = "stdio"
	mcpServer, _, err := buildServer(cfg, quietLogger())
	require.NoError(t, err)

	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = server.NewStdioServer(mcpServer).Listen(ctx, serverR, serverW) }()

	c := mcpclient.NewClient(transport.NewIO(clientR, clientW, io.NopCloser(strings.NewReader(""))),
		mcpclient.WithProtocolVersion(mcp.ProtocolVersion20260728))
	require.NoError(t, c.Start(ctx))
	t.Cleanup(func() { _ = c.Close() })

	res := initialize(t, c)
	require.Equal(t, mcp.ProtocolVersion20260728, res.ProtocolVersion)
	out := callTool(t, c, "read_job", map[string]any{"job_id": nomadtest.HealthyJob})
	require.False(t, out.IsError, text(out))
}

func TestStartPermissionServesTheCheck(t *testing.T) {
	fake := nomadtest.New(t)
	cfg := testConfig(fake.URL)
	tokenFile := t.TempDir() + "/token"
	token := "permission-token-dddddddddddddddddddddd"
	require.NoError(t, writeFile(tokenFile, token+"\n"))
	cfg.PermissionTokenFile = tokenFile
	knownFile := t.TempDir() + "/known-images"
	require.NoError(t, writeFile(knownFile, "docker-registry.aiur.leon.click/*\ndocker.io/library/mongo\n"))
	cfg.KnownImagesFile = knownFile

	_, rt, err := buildServer(cfg, quietLogger())
	require.NoError(t, err)
	stop, err := startPermission(cfg, rt, quietLogger())
	require.NoError(t, err)
	stop()

	cfg.KnownImagesFile = t.TempDir() + "/missing"
	_, err = startPermission(cfg, rt, quietLogger())
	require.ErrorContains(t, err, config.EnvKnownImagesFile)

	require.NoError(t, writeFile(knownFile, "docker.io/*\n"))
	cfg.KnownImagesFile = knownFile
	_, err = startPermission(cfg, rt, quietLogger())
	require.ErrorContains(t, err, "Docker Hub", "a malformed list stops the server")

	cfg.PermissionTokenFile = t.TempDir() + "/missing"
	_, err = startPermission(cfg, rt, quietLogger())
	require.Error(t, err)
}

func writeFile(path, content string) error { return os.WriteFile(path, []byte(content), 0o600) }
