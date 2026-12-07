package server

import (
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

func TestGatewaySATAuthentication(t *testing.T) {
	sk, pubBytes := testSignKeyPair(t)
	pubProvider := aegiskey.SingleOf(func(_ context.Context, clientID string) ([]byte, error) {
		if clientID != "chaos" && clientID != "aegis" {
			return nil, aegiskey.ErrNotFound
		}
		return pubBytes, nil
	})

	auth, err := NewSATAuthenticator(SATAuthenticatorConfig{
		Audience:          "keryx",
		RequiredScope:     "events:publish",
		AllowedClients:    []string{"chaos"},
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
		ClientID("chaos").
		Audience("keryx").
		ExpiresIn(5*time.Minute).
		Build(tokendef.NewServiceAccessTokenBuilder().Scope("events:publish")))

	wrongAudSAT := signTestToken(t, sk, tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("chaos").
		Audience("other").
		ExpiresIn(5*time.Minute).
		Build(tokendef.NewServiceAccessTokenBuilder().Scope("events:publish")))

	wrongScopeSAT := signTestToken(t, sk, tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("chaos").
		Audience("keryx").
		ExpiresIn(5*time.Minute).
		Build(tokendef.NewServiceAccessTokenBuilder().Scope("mail:send")))

	disallowedClientSAT := signTestToken(t, sk, tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("aegis").
		Audience("keryx").
		ExpiresIn(5*time.Minute).
		Build(tokendef.NewServiceAccessTokenBuilder().Scope("events:publish")))

	uatToken := signTestToken(t, sk, tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("chaos").
		Audience("keryx").
		ExpiresIn(5*time.Minute).
		Build(tokendef.NewUserAccessTokenBuilder().Scope("events:publish")))

	tests := []struct {
		name       string
		authHeader string
		wantStatus int
	}{
		{name: "missing header", authHeader: "", wantStatus: http.StatusUnauthorized},
		{name: "malformed token", authHeader: "Bearer not-a-paseto", wantStatus: http.StatusUnauthorized},
		{name: "wrong audience", authHeader: "Bearer " + wrongAudSAT, wantStatus: http.StatusUnauthorized},
		{name: "uat rejected", authHeader: "Bearer " + uatToken, wantStatus: http.StatusForbidden},
		{name: "wrong scope", authHeader: "Bearer " + wrongScopeSAT, wantStatus: http.StatusForbidden},
		{name: "client not in allowlist", authHeader: "Bearer " + disallowedClientSAT, wantStatus: http.StatusForbidden},
		{name: "valid sat", authHeader: "Bearer " + validSAT, wantStatus: http.StatusAccepted},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, evErr := commoneventing.NewEvent("com.heliantheon.keryx.auth.v1", "sub-1", map[string]string{"ok": "1"})
			if evErr != nil {
				t.Fatalf("NewEvent() error = %v", evErr)
			}
			ev.SetSource("urn:heliantheon:chaos:mail")

			req, reqErr := cloudevents.NewHTTPRequestFromEvent(cloudevents.WithEncodingStructured(t.Context()), srv.URL+"/v1/events", ev)
			if reqErr != nil {
				t.Fatalf("NewHTTPRequestFromEvent() error = %v", reqErr)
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
		})
	}
}
