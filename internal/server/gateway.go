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

// Store is the durable event persistence boundary (NATS JetStream in production).
type Store interface {
	Publish(ctx context.Context, subject, msgID string, payload []byte) error
	Healthy() bool
}

// Gateway serves CloudEvents v1.0 HTTP ingress (both structured and binary modes) and health checks.
type Gateway struct {
	store         Store
	subjectPrefix string
	logger        *slog.Logger
}

// NewGateway creates a CloudEvents HTTP gateway.
func NewGateway(store Store, subjectPrefix string, logger *slog.Logger) *Gateway {
	return &Gateway{
		store:         store,
		subjectPrefix: subjectPrefix,
		logger:        logger,
	}
}

// Handler returns the HTTP mux exposing /health, /v1/events, and /.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", g.handleHealth)
	mux.HandleFunc("POST /v1/events", g.handleIngest)
	mux.HandleFunc("POST /", g.handleIngest)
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
	if err := validateCloudEvent(ev); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	subject, err := SubjectForType(g.subjectPrefix, ev.Type())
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
				"subject", subject,
				"error", err,
			)
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "event store unavailable"})
		return
	}

	if g.logger != nil {
		g.logger.InfoContext(r.Context(), "cloud event accepted",
			"event_id", ev.ID(),
			"event_type", ev.Type(),
			"source", ev.Source(),
			"subject", subject,
		)
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":      true,
		"id":      ev.ID(),
		"subject": subject,
	})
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
