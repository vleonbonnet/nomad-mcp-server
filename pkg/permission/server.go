// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package permission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	log "github.com/sirupsen/logrus"

	"github.com/suyash1603/nomad-mcp-server/pkg/client"
	"github.com/suyash1603/nomad-mcp-server/pkg/config"
)

// Path is where the check is served.
const Path = "/permission"

// maxBody is the largest request the check reads. Adun's protocol refuses a
// body over 1 MiB with 413.
const maxBody = 1 << 20

// Handler serves POST /permission.
type Handler struct {
	checker *Checker
	token   string
	schemas *schemas
	logger  *log.Logger
}

// NewHandler builds the HTTP handler. token is the bearer token callers must
// present.
func NewHandler(checker *Checker, token string) (*Handler, error) {
	if len(token) < client.MinBearerTokenLength {
		return nil, fmt.Errorf("the permission token must be at least %d characters", client.MinBearerTokenLength)
	}
	s, err := loadSchemas()
	if err != nil {
		return nil, fmt.Errorf("loading the protocol schemas: %w", err)
	}
	return &Handler{checker: checker, token: token, schemas: s, logger: checker.logger}, nil
}

// ServeHTTP applies the transport rules of Adun's protocol, in its order: a
// browser's request is refused before anything else, then a caller without
// the token, then an oversized body.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Only a web page sends Origin. Its mere presence is refused, whatever
	// the value, so no page can drive the check through the user's browser.
	if _, present := r.Header["Origin"]; present {
		h.fail(w, http.StatusForbidden, "requests with an Origin header are refused")
		return
	}
	if r.URL.Path != Path {
		h.fail(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		h.fail(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	if !client.BearerMatches(r, h.token) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="permission"`)
		h.fail(w, http.StatusUnauthorized, "a valid bearer token is required")
		return
	}
	if r.ContentLength > maxBody {
		h.fail(w, http.StatusRequestEntityTooLarge, "the body is larger than 1 MiB")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			h.fail(w, http.StatusRequestEntityTooLarge, "the body is larger than 1 MiB")
			return
		}
		h.fail(w, http.StatusBadRequest, "the body could not be read")
		return
	}

	status, answer := h.answer(r.Context(), body)
	if status != http.StatusOK {
		h.fail(w, status, answer.(string))
		return
	}
	out, err := json.Marshal(answer)
	if err != nil {
		h.fail(w, http.StatusInternalServerError, "the answer could not be encoded")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out)
}

// answer decodes one request and returns the status and either the answer or
// an error text.
func (h *Handler) answer(ctx context.Context, body []byte) (int, any) {
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return http.StatusBadRequest, "the body is not JSON"
	}
	op := ""
	if m, ok := inst.(map[string]any); ok {
		op, _ = m["op"].(string)
	}

	switch op {
	case "grant":
		if err := h.schemas.grantRequest.Validate(inst); err != nil {
			return http.StatusBadRequest, "the grant does not match the protocol: " + firstLine(err)
		}
		// The check never holds an approval for the warden to grant, so a
		// grant names nothing this server knows.
		return http.StatusConflict, "this server holds no pending approvals"

	case "check":
		if err := h.schemas.checkRequest.Validate(inst); err != nil {
			return http.StatusBadRequest, "the check does not match the protocol: " + firstLine(err)
		}
		var req checkRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return http.StatusBadRequest, "the check could not be decoded"
		}
		start := time.Now()
		resp := h.checker.Check(ctx, req.Tool, req.Input)
		// The response schema is strict, and a response the warden cannot
		// read fails its check. Failing here instead names the bug in this
		// server's log.
		if err := validateValue(h.schemas.checkResponse, resp); err != nil {
			h.logger.WithError(err).WithField("tool", req.Tool).Error("permission answer does not match the protocol schema")
			return http.StatusInternalServerError, "the answer does not match the protocol"
		}
		// Never log the input: a variable write carries secret values.
		fields := log.Fields{"tool": req.Tool, "decision": resp.Decision, "ms": time.Since(start).Milliseconds()}
		if resp.Tier != "" {
			fields["tier"] = resp.Tier
		}
		if resp.Effects != nil && resp.Effects.Workspace != nil {
			fields["workspace"] = *resp.Effects.Workspace
		}
		h.logger.WithFields(fields).Info("permission check")
		return http.StatusOK, resp
	}
	return http.StatusBadRequest, `"op" must be "check" or "grant"`
}

func (h *Handler) fail(w http.ResponseWriter, status int, msg string) {
	if status >= 500 || status == http.StatusUnauthorized || status == http.StatusForbidden {
		h.logger.WithField("status", status).Warn("permission check refused: " + msg)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorBody{Error: msg})
}

func firstLine(err error) string {
	msg := err.Error()
	if i := bytes.IndexByte([]byte(msg), '\n'); i >= 0 {
		msg = msg[:i]
	}
	return msg
}

// Server is the permission check's own HTTP listener. It is separate from the
// MCP transport, so it binds loopback even when the MCP endpoint does not, and
// it runs beside the stdio transport too.
type Server struct {
	srv    *http.Server
	ln     net.Listener
	logger *log.Logger
}

// Listen binds the check's listener. The address must be a loopback IP.
func Listen(addr string, h *Handler) (*Server, error) {
	if err := config.ValidateLoopbackAddr(addr); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &Server{
		ln:     ln,
		logger: h.logger,
		srv: &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       5 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    16 << 10,
		},
	}, nil
}

// Addr returns the address the listener is bound to.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Serve answers checks until Shutdown.
func (s *Server) Serve() error {
	s.logger.WithField("addr", s.Addr()).Info("serving Adun's permission check")
	if err := s.srv.Serve(s.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Shutdown stops the listener, letting checks in flight finish.
func (s *Server) Shutdown(ctx context.Context) error { return s.srv.Shutdown(ctx) }
