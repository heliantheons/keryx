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

	cryptoutil "github.com/heliantheons/common/crypto"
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

func TestConfigLoadWildcardsAndDeliveryPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "routes.yaml")
	yamlContent := `
delivery:
  allow_cluster_svc: true
  allowed_hosts:
    - hooks.lan.example:8443
routes:
  - name: chaos-mail-challenge
    source: aegis
    event_type: com.heliantheons.challenge.email-code.initiated
    target: http://chaos.heliantheon-system.svc.cluster.local:18000/events/mail
  - name: audit-challenges
    event_type: com.heliantheons.challenge.*.initiated
    target: https://hooks.lan.example:8443/events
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
	if len(cfg.Routes) != 2 || cfg.Routes[0].Concurrency != defaultRouteConcurrency || cfg.Routes[0].MaxDeliver != defaultRouteMaxDeliver {
		t.Fatalf("unexpected route defaults: %#v", cfg.Routes)
	}

	filter0, err := FilterSubjectForRoute("ce", cfg.Routes[0])
	if err != nil || filter0 != "ce.aegis.com.heliantheons.challenge.email-code.initiated" {
		t.Fatalf("FilterSubjectForRoute(0) = (%q, %v)", filter0, err)
	}
	filter1, err := FilterSubjectForRoute("ce", cfg.Routes[1])
	if err != nil || filter1 != "ce.*.com.heliantheons.challenge.*.initiated" {
		t.Fatalf("FilterSubjectForRoute(1) = (%q, %v)", filter1, err)
	}

	subj, err := SubjectForEvent("ce", "aegis", "com.heliantheons.challenge.email-code.initiated")
	if err != nil || subj != "ce.aegis.com.heliantheons.challenge.email-code.initiated" {
		t.Fatalf("SubjectForEvent() = (%q, %v)", subj, err)
	}
	for _, bad := range []string{"", "a.*.b", "a.>", "a..b", "a.b.", "a b", "Com.Upper"} {
		if _, err := SubjectForEvent("ce", "aegis", bad); err == nil {
			t.Fatalf("SubjectForEvent(type=%q) expected error, got nil", bad)
		}
	}
	for _, badSource := range []string{"", "urn:aegis:challenge", "aegis.svc", "aegis*", "Aegis"} {
		if _, err := SubjectForEvent("ce", badSource, "com.heliantheons.challenge.email-code.initiated"); err == nil {
			t.Fatalf("SubjectForEvent(source=%q) expected error, got nil", badSource)
		}
	}

	// Delivery policy checks: external non-allowlisted target and non-HTTPS allowlisted target must be rejected.
	if err := ValidateDeliveryTarget("https://unlisted.example.com/events", cfg.Delivery); err == nil {
		t.Fatal("expected unlisted external host to be rejected")
	}
	if err := ValidateDeliveryTarget("http://hooks.lan.example:8443/events", cfg.Delivery); err == nil {
		t.Fatal("expected non-HTTPS external allowlisted host to be rejected")
	}
	if err := ValidateDeliveryTarget("http://chaos.heliantheon-system.svc.cluster.local:18000/events/mail", cfg.Delivery); err != nil {
		t.Fatalf("expected cluster svc target to pass, got %v", err)
	}
}

func TestGatewayIngestStructuredBinaryHealthAndLegacyRouteRemoved(t *testing.T) {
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

	// Structured mode CloudEvent on POST /events
	ev, err := commoneventing.NewEvent("com.heliantheons.challenge.email-code.initiated", "ch-1", map[string]any{
		"channel": "user@example.com",
	})
	if err != nil {
		t.Fatalf("NewEvent() error = %v", err)
	}
	ev.SetSource("aegis")

	structuredReq, err := cloudevents.NewHTTPRequestFromEvent(cloudevents.WithEncodingStructured(t.Context()), srv.URL+"/events", ev)
	if err != nil {
		t.Fatalf("NewHTTPRequestFromEvent(structured) error = %v", err)
	}
	postResp, err := http.DefaultClient.Do(structuredReq)
	if err != nil {
		t.Fatalf("POST structured /events error = %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST structured status = %d, want 202", postResp.StatusCode)
	}
	if store.lastSubj != "ce.aegis.com.heliantheons.challenge.email-code.initiated" || store.lastMsgID != ev.ID() {
		t.Fatalf("unexpected structured store publish: subject=%q msgID=%q", store.lastSubj, store.lastMsgID)
	}

	// Legacy /v1/events must return 404
	legacyReq, err := cloudevents.NewHTTPRequestFromEvent(cloudevents.WithEncodingStructured(t.Context()), srv.URL+"/v1/events", ev)
	if err != nil {
		t.Fatalf("NewHTTPRequestFromEvent(legacy) error = %v", err)
	}
	legacyResp, err := http.DefaultClient.Do(legacyReq)
	if err != nil {
		t.Fatalf("POST /v1/events error = %v", err)
	}
	legacyResp.Body.Close()
	if legacyResp.StatusCode != http.StatusNotFound {
		t.Fatalf("POST /v1/events status = %d, want 404", legacyResp.StatusCode)
	}

	// Binary mode CloudEvent
	binEv, err := commoneventing.NewEvent("com.heliantheons.challenge.email-code.verified", "ch-2", map[string]any{
		"channel": "user2@example.com",
	})
	if err != nil {
		t.Fatalf("NewEvent(binary) error = %v", err)
	}
	binEv.SetSource("aegis")

	binaryReq, err := cloudevents.NewHTTPRequestFromEvent(cloudevents.WithEncodingBinary(t.Context()), srv.URL+"/events", binEv)
	if err != nil {
		t.Fatalf("NewHTTPRequestFromEvent(binary) error = %v", err)
	}
	binResp, err := http.DefaultClient.Do(binaryReq)
	if err != nil {
		t.Fatalf("POST binary /events error = %v", err)
	}
	binResp.Body.Close()
	if binResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST binary status = %d, want 202", binResp.StatusCode)
	}
	if store.lastSubj != "ce.aegis.com.heliantheons.challenge.email-code.verified" || store.lastMsgID != binEv.ID() {
		t.Fatalf("unexpected binary store publish: subject=%q msgID=%q", store.lastSubj, store.lastMsgID)
	}

	// Invalid CloudEvent
	badReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/events", strings.NewReader(`{"specversion":"1.0"}`))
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
	failReq, err := cloudevents.NewHTTPRequestFromEvent(cloudevents.WithEncodingStructured(t.Context()), srv.URL+"/events", ev)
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

func TestDispatcherDeliverSignsRequestAndVerifiesOnSubscriber(t *testing.T) {
	pub, priv, err := cryptoutil.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair() error = %v", err)
	}
	signer, err := cryptoutil.NewEd25519Signer("keryx-2026-01", priv)
	if err != nil {
		t.Fatalf("NewEd25519Signer() error = %v", err)
	}
	verifier, err := cryptoutil.NewEd25519VerifierFromSpec("keryx-2026-01:" + cryptoutil.EncodeKey(pub))
	if err != nil {
		t.Fatalf("NewEd25519VerifierFromSpec() error = %v", err)
	}

	var gotCT string
	var gotEvent *cloudevents.Event
	subHandler := commoneventing.VerifyHTTPMiddleware(verifier, commoneventing.VerifyOptions{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		var parseErr error
		gotEvent, parseErr = cloudevents.NewEventFromHTTPRequest(r)
		if parseErr != nil {
			t.Errorf("decode delivered event: %v", parseErr)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	subSrv := httptest.NewServer(subHandler)
	defer subSrv.Close()

	dispatcher, err := NewDispatcher(slog.New(slog.NewTextHandler(io.Discard, nil)), WithDeliverySigner(signer))
	if err != nil {
		t.Fatalf("NewDispatcher() error = %v", err)
	}

	route := RouteConfig{
		Name:           "chaos-mail-challenge",
		Source:         "aegis",
		EventType:      "com.heliantheons.challenge.email-code.initiated",
		Target:         subSrv.URL + "/events/mail",
		BackoffSeconds: []int{10, 30, 60},
		Timeout:        2 * time.Second,
	}

	ev := cloudevents.NewEvent(cloudevents.VersionV1)
	ev.SetID("evt-1")
	ev.SetType("com.heliantheons.challenge.email-code.initiated")
	ev.SetSource("aegis")
	ev.SetSubject("ch-1")

	if !ShouldDeliver(route, ev) {
		t.Fatal("ShouldDeliver() = false, want true")
	}

	otherEv := ev.Clone()
	otherEv.SetSource("other")
	if ShouldDeliver(route, otherEv) {
		t.Fatal("ShouldDeliver(other) = true, want false")
	}

	if err := dispatcher.Deliver(t.Context(), route, ev); err != nil {
		t.Fatalf("Deliver() error = %v", err)
	}
	if !strings.HasPrefix(gotCT, cloudevents.ApplicationCloudEventsJSON) {
		t.Fatalf("Content-Type = %q, want %q", gotCT, cloudevents.ApplicationCloudEventsJSON)
	}
	if gotEvent == nil || gotEvent.ID() != "evt-1" || gotEvent.Source() != "aegis" {
		t.Fatalf("unexpected delivered event: %+v", gotEvent)
	}

	if got := BackoffForAttempt(route, 1); got != 10*time.Second {
		t.Fatalf("BackoffForAttempt(1) = %v, want 10s", got)
	}
	if got := BackoffForAttempt(route, 2); got != 30*time.Second {
		t.Fatalf("BackoffForAttempt(2) = %v, want 30s", got)
	}
	if got := BackoffForAttempt(route, 9); got != 60*time.Second {
		t.Fatalf("BackoffForAttempt(9) = %v, want 60s", got)
	}
}
