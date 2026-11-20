// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/suyash1603/nomad-mcp-server/pkg/config"
)

func TestReadTokenFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	require.NoError(t, os.WriteFile(good, []byte("  0123456789abcdef0123456789abcdef\n"), 0o600))
	tok, err := ReadTokenFile(good)
	require.NoError(t, err)
	require.Equal(t, "0123456789abcdef0123456789abcdef", tok)

	short := filepath.Join(dir, "short")
	require.NoError(t, os.WriteFile(short, []byte("abc\n"), 0o600))
	_, err = ReadTokenFile(short)
	require.Error(t, err)

	spaced := filepath.Join(dir, "spaced")
	require.NoError(t, os.WriteFile(spaced, []byte("0123456789abcdef 0123456789abcdef"), 0o600))
	_, err = ReadTokenFile(spaced)
	require.Error(t, err)

	_, err = ReadTokenFile(filepath.Join(dir, "missing"))
	require.Error(t, err)
}

func TestBearerAuthAndScopeHeaders(t *testing.T) {
	logger := log.New()
	logger.SetOutput(io.Discard)
	token := "0123456789abcdef0123456789abcdef"
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	h := RejectScopeHeaders(logger)(BearerAuth(token, logger)(ok))

	do := func(set func(*http.Request)) int {
		r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		set(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	require.Equal(t, http.StatusUnauthorized, do(func(*http.Request) {}))
	require.Equal(t, http.StatusUnauthorized, do(func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope") }))
	require.Equal(t, http.StatusUnauthorized, do(func(r *http.Request) { r.Header.Set("Authorization", "bearer "+token) }))
	require.Equal(t, http.StatusTeapot, do(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }))
	require.Equal(t, http.StatusBadRequest, do(func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set(NomadNamespaceHeader, "default")
	}))
	require.Equal(t, http.StatusBadRequest, do(func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("x-nomad-region", "west")
	}))
}

func TestWriteCredentialPicksTheWriteToken(t *testing.T) {
	logger := log.New()
	logger.SetOutput(io.Discard)
	cfg := &config.Config{NomadAddr: "http://127.0.0.1:1", NomadToken: "read-aaaaaaaaaaaa", WriteToken: "write-bbbbbbbbbbbb"}
	p, err := New(cfg, logger)
	require.NoError(t, err)

	ctx := context.Background()
	require.Equal(t, "read-aaaaaaaaaaaa", p.resolveToken(ctx))
	require.Equal(t, "write-bbbbbbbbbbbb", p.resolveToken(WithWriteCredential(ctx)))
	require.Equal(t, "header-cccccccccc", p.resolveToken(WithWriteCredential(WithToken(ctx, "header-cccccccccc"))),
		"a caller's own token still wins")

	read, err := p.FromContext(ctx)
	require.NoError(t, err)
	write, err := p.FromContext(WithWriteCredential(ctx))
	require.NoError(t, err)
	require.NotSame(t, read, write)
	again, err := p.FromContext(WithWriteCredential(ctx))
	require.NoError(t, err)
	require.Same(t, write, again, "the write client is cached")

	require.NotContains(t, p.Redactor().String("token write-bbbbbbbbbbbb leaked"), "write-bbbbbbbbbbbb")

	noWrite, err := New(&config.Config{NomadAddr: "http://127.0.0.1:1", NomadToken: "read-aaaaaaaaaaaa"}, logger)
	require.NoError(t, err)
	require.Equal(t, "read-aaaaaaaaaaaa", noWrite.resolveToken(WithWriteCredential(ctx)), "without a write token, writes keep the read token")
}
