package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"

	commoneventing "github.com/heliantheons/common/eventing"
)

type stubStore struct {
	healthy    bool
	publishErr error
	lastSubj   string
	lastMsgID  string
	lastBody   []byte
}

func (s *stubStore) Publish(_ context.Context, subject, msgID string, payload []byte) error {
	s.lastSubj = subject
	s.lastMsgID = msgID
	s.lastBody = append([]byte(nil), payload...)
	return s.publishErr
}

func (s *stubStore) Healthy() bool {
	return s.healthy
}

func TestConfigLoadAndSubjectValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "routes.yaml")
	yamlContent := `
routes:
  - name: chaos-mail-delivery
    event_type: com.heliantheon.chaos.mail.delivery.requested.v1
    source: urn:heliantheon:chaos:mail
    target: http://chaos.heliantheon-system.svc.cluster.local:18000/internal/events/mail-delivery
`
	if err := os.WriteFile(path, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if cfg.Stream.Name != defaultStreamName || cfg.Stream.SubjectPrefix != defaultStreamPrefix {
		t.Fatalf("unexpected stream defaults: %#v", cfg.Stream)
	}
	if len(cfg.Routes) != 1 || cfg.Routes[0].Concurrency != defaultRouteConcurrency || cfg.Routes[0].MaxDeliver != defaultRouteMaxDeliver {
		t.Fatalf("unexpected route defaults: %#v", cfg.Routes)
	}

	subj, err := SubjectForType("ce", "com.heliantheon.aegis.challenge.initiated.v1")
	if err != nil || subj != "ce.com.heliantheon.aegis.challenge.initiated.v1" {
		t.Fatalf("SubjectForType() = (%q, %v)", subj, err)
	}
	for _, bad := range []string{"", "a.*.b", "a.>", "a..b", "a.b.", "a b"} {
		if _, err := SubjectForType("ce", bad); err == nil {
			t.Fatalf("SubjectForType(%q) expected error, got nil", bad)
		}
	}
}

func TestGatewayIngestStructuredBinaryAndHealth(t *testing.T) {
	store := &stubStore{healthy: true}
	gw := NewGateway(store, "ce", slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	healthReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/health", nil)
	if err != nil {
		t.Fatalf("build /health request error = %v", err)
	}
	resp, err := http.DefaultClient.Do(healthReq)
	if err != nil {
		t.Fatalf("GET /health error = %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health status = %d, want 200", resp.StatusCode)
	}

	// Structured mode CloudEvent
	ev, err := commoneventing.NewEvent("com.heliantheon.aegis.challenge.initiated.v1", "ch-1", map[string]any{
		"channel": "user@example.com",
	})
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	ev.SetSource("urn:heliantheon:aegis:challenge")

	structuredReq, err := cloudevents.NewHTTPRequestFromEvent(cloudevents.WithEncodingStructured(t.Context()), srv.URL+"/v1/events", ev)
	if err != nil {
		t.Fatalf("NewHTTPRequestFromEvent(structured) error = %v", err)
	}
	postResp, err := http.DefaultClient.Do(structuredReq)
	if err != nil {
		t.Fatalf("POST structured /v1/events error = %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST structured status = %d, want 202", postResp.StatusCode)
	}
	if store.lastSubj != "ce.com.heliantheon.aegis.challenge.initiated.v1" || store.lastMsgID != ev.ID() {
		t.Fatalf("unexpected structured store publish: subject=%q msgID=%q", store.lastSubj, store.lastMsgID)
	}

	// Binary mode CloudEvent
	binEv, err := commoneventing.NewEvent("com.heliantheon.aegis.challenge.verified.v1", "ch-2", map[string]any{
		"channel": "user2@example.com",
	})
	if err != nil {
		t.Fatalf("NewEvent(binary) error = %v", err)
	}
	binEv.SetSource("urn:heliantheon:aegis:challenge")

	binaryReq, err := cloudevents.NewHTTPRequestFromEvent(cloudevents.WithEncodingBinary(t.Context()), srv.URL+"/v1/events", binEv)
	if err != nil {
		t.Fatalf("NewHTTPRequestFromEvent(binary) error = %v", err)
	}
	binResp, err := http.DefaultClient.Do(binaryReq)
	if err != nil {
		t.Fatalf("POST binary /v1/events error = %v", err)
	}
	binResp.Body.Close()
	if binResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST binary status = %d, want 202", binResp.StatusCode)
	}
	if store.lastSubj != "ce.com.heliantheon.aegis.challenge.verified.v1" || store.lastMsgID != binEv.ID() {
		t.Fatalf("unexpected binary store publish: subject=%q msgID=%q", store.lastSubj, store.lastMsgID)
	}

	// Invalid CloudEvent
	badReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/v1/events", strings.NewReader(`{"specversion":"1.0"}`))
	if err != nil {
		t.Fatalf("build bad request: %v", err)
	}
	badReq.Header.Set("Content-Type", commoneventing.ContentTypeCloudEvents)
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("POST invalid event error = %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid event status = %d, want 400", badResp.StatusCode)
	}

	// Store failure -> 503
	store.publishErr = errors.New("nats down")
	store.healthy = false
	failReq, err := cloudevents.NewHTTPRequestFromEvent(cloudevents.WithEncodingStructured(t.Context()), srv.URL+"/v1/events", ev)
	if err != nil {
		t.Fatalf("build fail request: %v", err)
	}
	failResp, err := http.DefaultClient.Do(failReq)
	if err != nil {
		t.Fatalf("POST store error = %v", err)
	}
	failResp.Body.Close()
	if failResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("store error status = %d, want 503", failResp.StatusCode)
	}
}

func TestDispatcherDeliverFilterAndBackoff(t *testing.T) {
	var gotCT string
	var gotEvent *cloudevents.Event
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		var err error
		gotEvent, err = cloudevents.NewEventFromHTTPRequest(r)
		if err != nil {
			t.Errorf("decode delivered event: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer subSrv.Close()

	dispatcher, err := NewDispatcher(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewDispatcher() error = %v", err)
	}

	route := RouteConfig{
		Name:           "chaos-mail-delivery",
		EventType:      "com.heliantheon.chaos.mail.delivery.requested.v1",
		Source:         "urn:heliantheon:chaos:mail",
		Target:         subSrv.URL,
		BackoffSeconds: []int{10, 30, 60},
		Timeout:        2 * time.Second,
	}

	ev := cloudevents.NewEvent(cloudevents.VersionV1)
	ev.SetID("evt-1")
	ev.SetType("com.heliantheon.chaos.mail.delivery.requested.v1")
	ev.SetSource("urn:heliantheon:chaos:mail")

	if !ShouldDeliver(route, ev) {
		t.Fatal("ShouldDeliver() = false, want true")
	}

	otherEv := ev.Clone()
	otherEv.SetSource("urn:other")
	if ShouldDeliver(route, otherEv) {
		t.Fatal("ShouldDeliver(other) = true, want false")
	}

	if err := dispatcher.Deliver(t.Context(), route, ev); err != nil {
		t.Fatalf("Deliver() error = %v", err)
	}
	if gotCT != commoneventing.ContentTypeCloudEvents || gotEvent == nil || gotEvent.ID() != "evt-1" {
		t.Fatalf("unexpected delivery: ct=%q event=%v", gotCT, gotEvent)
	}

	if got := BackoffForAttempt(route, 1); got != 10*time.Second {
		t.Fatalf("BackoffForAttempt(1) = %v, want 10s", got)
	}
	if got := BackoffForAttempt(route, 2); got != 30*time.Second {
		t.Fatalf("BackoffForAttempt(2) = %v, want 30s", got)
	}
	if got := BackoffForAttempt(route, 99); got != 60*time.Second {
		t.Fatalf("BackoffForAttempt(99) = %v, want 60s", got)
	}
}
