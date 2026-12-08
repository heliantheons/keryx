package server

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"aidanwoods.dev/go-paseto"
	cloudevents "github.com/cloudevents/sdk-go/v2"

	aegiskey "github.com/heliantheons/aegis-go/utilities/key"
	pasetokit "github.com/heliantheons/aegis-go/utilities/paseto"
	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	commoneventing "github.com/heliantheons/common/eventing"
)

func testSignKeyPair(t *testing.T) (paseto.V4AsymmetricSecretKey, []byte) {
	t.Helper()
	sk := paseto.NewV4AsymmetricSecretKey()
	return sk, sk.Public().ExportBytes()
}

func signTestToken(t *testing.T, sk paseto.V4AsymmetricSecretKey, tok tokendef.Token) string {
	t.Helper()
	pt, err := tokendef.Build(tok)
	if err != nil {
		t.Fatalf("token.Build() error = %v", err)
	}
	pid, err := pasetokit.ComputePID(sk.Public())
	if err != nil {
		t.Fatalf("ComputePID() error = %v", err)
	}
	footer, err := pasetokit.NewFooter(pid).Marshal()
	if err != nil {
		t.Fatalf("NewFooter().Marshal() error = %v", err)
	}
	pt.SetFooter(footer)
	return pt.V4Sign(sk, nil)
}

func TestGatewaySATAuthenticationAndSourceBinding(t *testing.T) {
	sk, pubBytes := testSignKeyPair(t)
	pubProvider := aegiskey.SingleOf(func(_ context.Context, clientID string) ([]byte, error) {
		if clientID != "aegis" && clientID != "other" {
			return nil, aegiskey.ErrNotFound
		}
		return pubBytes, nil
	})

	auth, err := NewSATAuthenticator(SATAuthenticatorConfig{
		Audience:          "keryx",
		AllowedClients:    []string{"aegis"},
		PublicKeyProvider: pubProvider,
	})
	if err != nil {
		t.Fatalf("NewSATAuthenticator() error = %v", err)
	}

	store := &stubStore{healthy: true}
	gw := NewGateway(store, "ce", slog.New(slog.NewTextHandler(io.Discard, nil)), WithAuthenticator(auth))
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	validSAT := signTestToken(t, sk, tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("aegis").
		Audience("keryx").
		ExpiresIn(5*time.Minute).
		Build(tokendef.NewServiceAccessTokenBuilder()))

	wrongAudSAT := signTestToken(t, sk, tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("aegis").
		Audience("other").
		ExpiresIn(5*time.Minute).
		Build(tokendef.NewServiceAccessTokenBuilder()))

	disallowedClientSAT := signTestToken(t, sk, tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("other").
		Audience("keryx").
		ExpiresIn(5*time.Minute).
		Build(tokendef.NewServiceAccessTokenBuilder()))

	uatToken := signTestToken(t, sk, tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("aegis").
		Audience("keryx").
		Subject("v4.local.encrypted-user").
		ExpiresIn(5*time.Minute).
		Build(tokendef.NewUserAccessTokenBuilder()))

	tests := []struct {
		name       string
		authHeader string
		source     string
		wantStatus int
		wantSubj   string
	}{
		{name: "missing header", authHeader: "", source: "aegis", wantStatus: http.StatusUnauthorized},
		{name: "malformed token", authHeader: "Bearer not-a-paseto", source: "aegis", wantStatus: http.StatusUnauthorized},
		{name: "wrong audience", authHeader: "Bearer " + wrongAudSAT, source: "aegis", wantStatus: http.StatusUnauthorized},
		{name: "uat rejected", authHeader: "Bearer " + uatToken, source: "aegis", wantStatus: http.StatusUnauthorized},
		{name: "client not in allowlist", authHeader: "Bearer " + disallowedClientSAT, source: "other", wantStatus: http.StatusForbidden},
		{name: "spoofed source rejected", authHeader: "Bearer " + validSAT, source: "chaos", wantStatus: http.StatusForbidden},
		{name: "valid sat with matching source", authHeader: "Bearer " + validSAT, source: "aegis", wantStatus: http.StatusAccepted, wantSubj: "ce.aegis.com.heliantheons.challenge.email-code.initiated"},
		{name: "valid sat with omitted source auto-populated", authHeader: "Bearer " + validSAT, source: "", wantStatus: http.StatusAccepted, wantSubj: "ce.aegis.com.heliantheons.challenge.email-code.initiated"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store.lastSubj = ""
			var req *http.Request
			var reqErr error
			if tt.source == "" {
				raw := []byte(`{"specversion":"1.0","id":"evt-nosrc","type":"com.heliantheons.challenge.email-code.initiated","subject":"ch-1","data":{"ok":"1"}}`)
				req, reqErr = http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/events", bytes.NewReader(raw))
				if reqErr == nil {
					req.Header.Set("Content-Type", commoneventing.ContentTypeCloudEvents)
				}
			} else {
				ev, evErr := commoneventing.NewEvent("com.heliantheons.challenge.email-code.initiated", "ch-1", map[string]string{"ok": "1"})
				if evErr != nil {
					t.Fatalf("NewEvent() error = %v", evErr)
				}
				ev.SetSource(tt.source)
				req, reqErr = cloudevents.NewHTTPRequestFromEvent(cloudevents.WithEncodingStructured(t.Context()), srv.URL+"/events", ev)
			}
			if reqErr != nil {
				t.Fatalf("build request error = %v", reqErr)
			}
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}
			resp, doErr := http.DefaultClient.Do(req)
			if doErr != nil {
				t.Fatalf("Do() error = %v", doErr)
			}
			resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			if tt.wantSubj != "" && store.lastSubj != tt.wantSubj {
				t.Fatalf("store.lastSubj = %q, want %q", store.lastSubj, tt.wantSubj)
			}
		})
	}
}
