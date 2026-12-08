package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	cloudevents "github.com/cloudevents/sdk-go/v2"
)

const maxEventBodyBytes = 256 * 1024

// EventStore persists accepted CloudEvents into NATS JetStream.
type EventStore interface {
	Publish(ctx context.Context, subject, msgID string, payload []byte) error
	Healthy() bool
}

// GatewayOption configures optional behavior on Gateway.
type GatewayOption func(*Gateway)

// WithAuthenticator attaches an Authenticator for POST /events.
func WithAuthenticator(auth Authenticator) GatewayOption {
	return func(g *Gateway) {
		g.auth = auth
	}
}

// Gateway accepts CloudEvents v1.0 over HTTP and writes them to EventStore.
type Gateway struct {
	store         EventStore
	subjectPrefix string
	logger        *slog.Logger
	auth          Authenticator
}

// NewGateway constructs a CloudEvents HTTP gateway.
func NewGateway(store EventStore, subjectPrefix string, logger *slog.Logger, opts ...GatewayOption) *Gateway {
	if strings.TrimSpace(subjectPrefix) == "" {
		subjectPrefix = defaultStreamPrefix
	}
	gw := &Gateway{
		store:         store,
		subjectPrefix: subjectPrefix,
		logger:        logger,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(gw)
		}
	}
	return gw
}

// Handler returns the HTTP mux exposing GET /health and POST /events.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", g.handleHealth)
	mux.HandleFunc("POST /events", g.handleIngest)
	return mux
}

func (g *Gateway) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if g.store == nil || !g.store.Healthy() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "degraded"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (g *Gateway) handleIngest(w http.ResponseWriter, r *http.Request) {
	var clientID string
	if g.auth != nil {
		principal, err := g.auth.Authenticate(r)
		if err != nil {
			g.writeAuthError(w, r, err)
			return
		}
		clientID = strings.TrimSpace(principal.ClientID)
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxEventBodyBytes)
	ev, err := cloudevents.NewEventFromHTTPRequest(r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "event payload exceeds size limit"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid CloudEvent request"})
		return
	}
	if err := bindEventSource(ev, clientID); err != nil {
		g.writeAuthError(w, r, err)
		return
	}
	if err := validateCloudEvent(ev); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	subject, err := SubjectForEvent(g.subjectPrefix, ev.Source(), ev.Type())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	raw, err := json.Marshal(ev)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "marshal CloudEvent failed"})
		return
	}

	if err := g.store.Publish(r.Context(), subject, strings.TrimSpace(ev.ID()), raw); err != nil {
		if g.logger != nil {
			g.logger.ErrorContext(r.Context(), "persist cloud event failed",
				"event_id", ev.ID(),
				"event_type", ev.Type(),
				"source", ev.Source(),
				"subject", subject,
				"error", err,
			)
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "event store unavailable"})
		return
	}

	if g.logger != nil {
		g.logger.InfoContext(r.Context(), "cloud event accepted",
			"client_id", clientID,
			"event_id", ev.ID(),
			"event_type", ev.Type(),
			"source", ev.Source(),
			"subject", subject,
		)
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":      true,
		"id":      ev.ID(),
		"source":  ev.Source(),
		"subject": subject,
	})
}

func (g *Gateway) writeAuthError(w http.ResponseWriter, r *http.Request, err error) {
	authErr := authErrorFrom(err)
	if authErr.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="keryx"`)
	}
	if g.logger != nil {
		g.logger.WarnContext(r.Context(), "cloud event request rejected",
			"status", authErr.Status,
			"code", authErr.Code,
			"error", err,
		)
	}
	writeJSON(w, authErr.Status, map[string]any{
		"error":   authErr.Code,
		"message": authErr.Message,
	})
}

func bindEventSource(ev *cloudevents.Event, clientID string) error {
	if ev == nil || clientID == "" {
		return nil
	}
	existing := strings.TrimSpace(ev.Source())
	if existing == "" {
		ev.SetSource(clientID)
		return nil
	}
	if existing != clientID {
		return &AuthError{
			Status:  http.StatusForbidden,
			Code:    "source_mismatch",
			Message: "event source must match authenticated client_id",
		}
	}
	return nil
}

func validateCloudEvent(ev *cloudevents.Event) error {
	if ev == nil {
		return errors.New("event is required")
	}
	if ev.SpecVersion() != cloudevents.VersionV1 {
		return errors.New("specversion must be 1.0")
	}
	return ev.Validate()
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		return
	}
}
