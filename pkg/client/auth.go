// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"os"
	"strings"

	log "github.com/sirupsen/logrus"
)

// MinBearerTokenLength is the shortest bearer token the server accepts. A
// token is compared in full, so a short one is only as strong as its length.
const MinBearerTokenLength = 32

// ReadTokenFile reads a bearer token from a file, as Nomad renders one from
// Vault. Surrounding white space is dropped, since a template usually ends the
// file with a newline.
func ReadTokenFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading the token file: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if len(token) < MinBearerTokenLength {
		return "", fmt.Errorf("the token in %s is shorter than %d characters", path, MinBearerTokenLength)
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return "", fmt.Errorf("the token in %s contains white space", path)
	}
	return token, nil
}

// BearerMatches compares the request's bearer token with want in constant
// time. Both sides are hashed first, so the comparison does not reveal the
// token's length either.
func BearerMatches(r *http.Request, want string) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || got == "" || want == "" {
		return false
	}
	a := sha256.Sum256([]byte(got))
	b := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// BearerAuth refuses a request to the MCP endpoint that does not carry the
// token. The server holds Nomad credentials, so on a shared host any process
// that can reach the port could otherwise use them.
func BearerAuth(token string, logger *log.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !BearerMatches(r, token) {
				logger.WithField("remote_ip", r.RemoteAddr).Warn("rejected MCP request without a valid bearer token")
				w.Header().Set("WWW-Authenticate", `Bearer realm="nomad-mcp-server"`)
				http.Error(w, "A valid bearer token is required.", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RejectScopeHeaders refuses the per-request namespace and region headers.
//
// Adun's permission check decides a call from its arguments and the server's
// configuration. A header the check never sees could send the call to another
// namespace than the one the check approved, so with the check on, the
// headers are refused rather than honored.
func RejectScopeHeaders(logger *log.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, name := range []string{NomadNamespaceHeader, NomadRegionHeader} {
				if header(r, name) != "" {
					logger.WithField("header", name).Warn("rejected request carrying a scope header while the permission check is on")
					http.Error(w, "The "+name+" header is not accepted while Adun's permission check "+
						"is on. Name the namespace or region in the tool's arguments instead.",
						http.StatusBadRequest)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
