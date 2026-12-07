package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	aegisservice "github.com/heliantheons/aegis-go/service"
	aegisclient "github.com/heliantheons/aegis-go/utilities/client"
	aegiskey "github.com/heliantheons/aegis-go/utilities/key"
	tokendef "github.com/heliantheons/aegis-go/utilities/token"
	commoneventing "github.com/heliantheons/common/eventing"
)

const (
	defaultAegisAudience = "keryx"
	defaultRequiredScope = "events:publish"
)

// AuthPrincipal represents the authenticated service identity extracted from an Aegis SAT.
type AuthPrincipal struct {
	ClientID string
	Scopes   map[string]struct{}
}

// Authenticator validates incoming event ingest HTTP requests.
type Authenticator interface {
	Authenticate(r *http.Request) (*AuthPrincipal, error)
}

// AuthError carries an HTTP status code and machine-readable reason for auth failures.
type AuthError struct {
	Status  int
	Code    string
	Message string
	Cause   error
}

// Error implements error.
func (e *AuthError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap exposes the underlying authentication error.
func (e *AuthError) Unwrap() error {
	return e.Cause
}

// SATAuthenticatorConfig configures Aegis Service Access Token verification.
type SATAuthenticatorConfig struct {
	AegisEndpoint     string
	Audience          string
	RequiredScope     string
	AllowedClients    []string
	PublicKeyProvider aegiskey.Provider
}

// SATAuthenticator verifies Aegis PASETO v4.public Service Access Tokens (SAT).
type SATAuthenticator struct {
	decryptor      *aegisservice.Decryptor
	audience       string
	requiredScope  string
	allowedClients map[string]struct{}
}

// NewSATAuthenticator builds a SAT authenticator backed by Aegis public keys.
func NewSATAuthenticator(cfg SATAuthenticatorConfig) (*SATAuthenticator, error) {
	audience := strings.TrimSpace(cfg.Audience)
	if audience == "" {
		audience = defaultAegisAudience
	}

	pubProvider := cfg.PublicKeyProvider
	if pubProvider == nil {
		endpoint := strings.TrimRight(strings.TrimSpace(cfg.AegisEndpoint), "/")
		if err := commoneventing.ValidateEndpoint(endpoint); err != nil {
			return nil, fmt.Errorf("keryx: invalid aegis endpoint: %w", err)
		}
		pubProvider = aegiskey.NewPublicKeyFetcher(endpoint)
	}

	var allowed map[string]struct{}
	for _, raw := range cfg.AllowedClients {
		if id := strings.TrimSpace(raw); id != "" {
			if allowed == nil {
				allowed = make(map[string]struct{})
			}
			allowed[id] = struct{}{}
		}
	}

	return &SATAuthenticator{
		decryptor:      aegisservice.NewDecryptor(audience, nil, pubProvider),
		audience:       audience,
		requiredScope:  strings.TrimSpace(cfg.RequiredScope),
		allowedClients: allowed,
	}, nil
}

// Authenticate extracts and verifies the Bearer SAT from an HTTP request.
func (a *SATAuthenticator) Authenticate(r *http.Request) (*AuthPrincipal, error) {
	tokenStr := strings.TrimSpace(aegisclient.TrimBearer(r.Header.Get(aegisclient.AuthorizationHeader)))
	if tokenStr == "" {
		return nil, &AuthError{
			Status:  http.StatusUnauthorized,
			Code:    "missing_token",
			Message: "bearer service access token is required",
		}
	}

	parsed, err := a.decryptor.Interpret(r.Context(), tokenStr)
	if err != nil {
		return nil, &AuthError{
			Status:  http.StatusUnauthorized,
			Code:    "invalid_token",
			Message: "invalid or expired service access token",
			Cause:   err,
		}
	}

	sat, ok := parsed.(*tokendef.ServiceAccessToken)
	if !ok || sat.Type() != tokendef.TokenTypeSAT {
		return nil, &AuthError{
			Status:  http.StatusForbidden,
			Code:    "service_access_required",
			Message: "service access token (SAT) is required",
		}
	}

	if err := a.authorizeSAT(sat); err != nil {
		return nil, err
	}

	return &AuthPrincipal{
		ClientID: sat.ClientID(),
		Scopes:   sat.Scopes(),
	}, nil
}

func (a *SATAuthenticator) authorizeSAT(sat *tokendef.ServiceAccessToken) error {
	if len(a.allowedClients) > 0 {
		if _, ok := a.allowedClients[sat.ClientID()]; !ok {
			return &AuthError{
				Status:  http.StatusForbidden,
				Code:    "client_not_allowed",
				Message: "client is not allowed to publish events",
			}
		}
	}
	if a.requiredScope != "" && !hasScope(sat.Scopes(), a.requiredScope) {
		return &AuthError{
			Status:  http.StatusForbidden,
			Code:    "insufficient_scope",
			Message: "missing required scope: " + a.requiredScope,
		}
	}
	return nil
}

func hasScope(scopes map[string]struct{}, required string) bool {
	if _, ok := scopes["*"]; ok {
		return true
	}
	_, ok := scopes[required]
	return ok
}

func authErrorFrom(err error) *AuthError {
	var authErr *AuthError
	if errors.As(err, &authErr) {
		return authErr
	}
	return &AuthError{
		Status:  http.StatusUnauthorized,
		Code:    "unauthorized",
		Message: "authentication failed",
		Cause:   err,
	}
}
