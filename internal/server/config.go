// Package server implements the Keryx CloudEvents v1.0 HTTP gateway and NATS JetStream dispatcher.
package server

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	commoneventing "github.com/heliantheons/common/eventing"
)

const (
	defaultStreamName     = "CE_EVENTS"
	defaultStreamPrefix   = "ce"
	defaultStreamMaxAge   = 168 * time.Hour
	defaultStreamMaxBytes = int64(2 * 1024 * 1024 * 1024) // 2 GiB
	defaultDupeWindow     = 2 * time.Minute

	defaultDLQName     = "CE_DLQ"
	defaultDLQPrefix   = "ce_dlq"
	defaultDLQMaxAge   = 720 * time.Hour
	defaultDLQMaxBytes = int64(512 * 1024 * 1024) // 512 MiB

	defaultRouteConcurrency = 2
	defaultRouteMaxDeliver  = 5
	defaultRouteTimeout     = 15 * time.Second

	clusterServiceSuffix = ".svc.cluster.local"
)

var (
	sourceTokenPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	eventTypePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	eventSegmentRegex  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	routeNamePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	streamNamePattern  = regexp.MustCompile(`^[A-Z0-9_-]{1,64}$`)
	prefixTokenPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	defaultBackoffSecs = []int{10, 30, 60, 120, 300}
)

// Config defines the JetStream streams, delivery policy, and HTTP routes for Keryx.
type Config struct {
	Stream   StreamConfig   `yaml:"stream"`
	DLQ      StreamConfig   `yaml:"dlq"`
	Delivery DeliveryConfig `yaml:"delivery"`
	Routes   []RouteConfig  `yaml:"routes"`
}

// DeliveryConfig restricts which HTTP subscriber targets Keryx is allowed to deliver to.
// By default only cluster-internal *.svc.cluster.local endpoints are permitted; any external
// or LAN target must be explicitly allowlisted in AllowedHosts and use HTTPS.
type DeliveryConfig struct {
	AllowClusterSvc *bool    `yaml:"allow_cluster_svc"`
	AllowedHosts    []string `yaml:"allowed_hosts"`
}

// StreamConfig configures one JetStream stream.
type StreamConfig struct {
	Name          string        `yaml:"name"`
	SubjectPrefix string        `yaml:"subject_prefix"`
	MaxAge        time.Duration `yaml:"max_age"`
	MaxBytes      int64         `yaml:"max_bytes"`
	DupeWindow    time.Duration `yaml:"dupe_window"`
}

// RouteConfig maps a CloudEvent type pattern (and optional source) to an HTTP subscriber.
type RouteConfig struct {
	Name           string        `yaml:"name"`
	EventType      string        `yaml:"event_type"`
	Source         string        `yaml:"source"`
	Target         string        `yaml:"target"`
	Concurrency    int           `yaml:"concurrency"`
	MaxDeliver     int           `yaml:"max_deliver"`
	BackoffSeconds []int         `yaml:"backoff_seconds"`
	Timeout        time.Duration `yaml:"timeout"`
}

// DefaultConfig returns a valid Config with no routes (ingest-only persistence).
func DefaultConfig() *Config {
	cfg := &Config{}
	cfg.applyDefaults()
	return cfg
}

// LoadConfig loads a YAML routes file (or returns DefaultConfig when path is empty).
func LoadConfig(path string, extraAllowedHosts ...string) (*Config, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		cfg := DefaultConfig()
		cfg.Delivery.AllowedHosts = append(cfg.Delivery.AllowedHosts, extraAllowedHosts...)
		cfg.applyDefaults()
		return cfg, nil
	}
	cleanPath := filepath.Clean(trimmed)
	// #nosec G304,G703 -- config path comes from trusted operator environment configuration
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("keryx: read config %s: %w", cleanPath, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("keryx: parse config %s: %w", cleanPath, err)
	}
	cfg.Delivery.AllowedHosts = append(cfg.Delivery.AllowedHosts, extraAllowedHosts...)
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks stream settings, delivery policy, and all route definitions.
func (c *Config) Validate() error {
	if err := validateStreamConfig("stream", c.Stream); err != nil {
		return err
	}
	if err := validateStreamConfig("dlq", c.DLQ); err != nil {
		return err
	}
	if c.Stream.Name == c.DLQ.Name || c.Stream.SubjectPrefix == c.DLQ.SubjectPrefix {
		return errors.New("keryx: stream and dlq must use distinct names and subject prefixes")
	}

	seenNames := make(map[string]struct{}, len(c.Routes))
	for i := range c.Routes {
		if err := validateRouteConfig(c.Routes[i], c.Delivery, seenNames); err != nil {
			return err
		}
	}
	return nil
}

// ValidateSource validates that a CloudEvent source is a single NATS-safe identifier (e.g. SAT client_id).
func ValidateSource(source string) error {
	trimmed := strings.TrimSpace(source)
	if !sourceTokenPattern.MatchString(trimmed) {
		return fmt.Errorf("keryx: invalid event source %q", source)
	}
	return nil
}

// SubjectForEvent validates source and exact event type and returns the full NATS subject ce.<source>.<type>.
func SubjectForEvent(prefix, source, eventType string) (string, error) {
	if err := ValidateSource(source); err != nil {
		return "", err
	}
	trimmedType := strings.TrimSpace(eventType)
	if !eventTypePattern.MatchString(trimmedType) || strings.Contains(trimmedType, "..") || strings.HasSuffix(trimmedType, ".") {
		return "", fmt.Errorf("keryx: invalid event type %q", eventType)
	}
	return prefix + "." + strings.TrimSpace(source) + "." + trimmedType, nil
}

// FilterSubjectForRoute validates a route's event_type pattern (supporting NATS '*' and trailing '>')
// and optional source filter, returning the JetStream consumer FilterSubject.
func FilterSubjectForRoute(prefix string, route RouteConfig) (string, error) {
	trimmedType := strings.TrimSpace(route.EventType)
	if err := validateEventTypePattern(trimmedType); err != nil {
		return "", err
	}
	sourceToken := "*"
	if trimmedSource := strings.TrimSpace(route.Source); trimmedSource != "" {
		if err := ValidateSource(trimmedSource); err != nil {
			return "", err
		}
		sourceToken = trimmedSource
	}
	return prefix + "." + sourceToken + "." + trimmedType, nil
}

// ValidateDeliveryTarget enforces the Keryx outbound delivery network policy for one route target URL.
func ValidateDeliveryTarget(target string, policy DeliveryConfig) error {
	if err := commoneventing.ValidateEndpoint(target); err != nil {
		return err
	}
	parsed, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return fmt.Errorf("keryx: parse target %q: %w", target, err)
	}
	hostname := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	hostPort := strings.ToLower(strings.TrimSpace(parsed.Host))

	if policy.allowClusterSvc() && isClusterServiceHost(hostname) {
		return nil
	}
	if !policy.isHostAllowed(hostname, hostPort) {
		return fmt.Errorf("keryx: target host %q is not allowed by delivery policy (must be *%s or listed in delivery.allowed_hosts)", hostPort, clusterServiceSuffix)
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return fmt.Errorf("keryx: non-cluster target %q must use https", target)
	}
	return nil
}

func (d DeliveryConfig) allowClusterSvc() bool {
	if d.AllowClusterSvc == nil {
		return true
	}
	return *d.AllowClusterSvc
}

func (d DeliveryConfig) isHostAllowed(hostname, hostPort string) bool {
	for _, raw := range d.AllowedHosts {
		allowed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if allowed == "" {
			continue
		}
		if allowed == hostname || allowed == hostPort {
			return true
		}
	}
	return false
}

func isClusterServiceHost(hostname string) bool {
	return len(hostname) > len(clusterServiceSuffix) && strings.HasSuffix(hostname, clusterServiceSuffix)
}

func validateEventTypePattern(pattern string) error {
	if pattern == "" || len(pattern) > 128 {
		return fmt.Errorf("keryx: invalid route event_type %q", pattern)
	}
	segments := strings.Split(pattern, ".")
	for i, seg := range segments {
		switch seg {
		case "":
			return fmt.Errorf("keryx: invalid route event_type %q", pattern)
		case "*":
			continue
		case ">":
			if i != len(segments)-1 {
				return fmt.Errorf("keryx: wildcard '>' must be the last segment in %q", pattern)
			}
		default:
			if !eventSegmentRegex.MatchString(seg) {
				return fmt.Errorf("keryx: invalid route event_type segment %q in %q", seg, pattern)
			}
		}
	}
	return nil
}

func (c *Config) applyDefaults() {
	applyStreamDefaults(&c.Stream, StreamConfig{
		Name:          defaultStreamName,
		SubjectPrefix: defaultStreamPrefix,
		MaxAge:        defaultStreamMaxAge,
		MaxBytes:      defaultStreamMaxBytes,
		DupeWindow:    defaultDupeWindow,
	})
	applyStreamDefaults(&c.DLQ, StreamConfig{
		Name:          defaultDLQName,
		SubjectPrefix: defaultDLQPrefix,
		MaxAge:        defaultDLQMaxAge,
		MaxBytes:      defaultDLQMaxBytes,
		DupeWindow:    defaultDupeWindow,
	})
	normalizedHosts := make([]string, 0, len(c.Delivery.AllowedHosts))
	for _, h := range c.Delivery.AllowedHosts {
		if trimmed := strings.TrimSpace(h); trimmed != "" {
			normalizedHosts = append(normalizedHosts, trimmed)
		}
	}
	c.Delivery.AllowedHosts = normalizedHosts
	for i := range c.Routes {
		applyRouteDefaults(&c.Routes[i])
	}
}

func applyStreamDefaults(s *StreamConfig, def StreamConfig) {
	if strings.TrimSpace(s.Name) == "" {
		s.Name = def.Name
	}
	if strings.TrimSpace(s.SubjectPrefix) == "" {
		s.SubjectPrefix = def.SubjectPrefix
	}
	if s.MaxAge <= 0 {
		s.MaxAge = def.MaxAge
	}
	if s.MaxBytes <= 0 {
		s.MaxBytes = def.MaxBytes
	}
	if s.DupeWindow <= 0 {
		s.DupeWindow = def.DupeWindow
	}
}

func applyRouteDefaults(r *RouteConfig) {
	r.Name = strings.TrimSpace(r.Name)
	r.EventType = strings.TrimSpace(r.EventType)
	r.Source = strings.TrimSpace(r.Source)
	r.Target = strings.TrimSpace(r.Target)
	if r.Concurrency <= 0 {
		r.Concurrency = defaultRouteConcurrency
	}
	if r.MaxDeliver <= 0 {
		r.MaxDeliver = defaultRouteMaxDeliver
	}
	if len(r.BackoffSeconds) == 0 {
		r.BackoffSeconds = append([]int(nil), defaultBackoffSecs...)
	}
	if r.Timeout <= 0 {
		r.Timeout = defaultRouteTimeout
	}
}

func validateStreamConfig(label string, s StreamConfig) error {
	if !streamNamePattern.MatchString(s.Name) {
		return fmt.Errorf("keryx: %s.name %q is invalid", label, s.Name)
	}
	if !prefixTokenPattern.MatchString(s.SubjectPrefix) {
		return fmt.Errorf("keryx: %s.subject_prefix %q is invalid", label, s.SubjectPrefix)
	}
	return nil
}

func validateRouteConfig(r RouteConfig, delivery DeliveryConfig, seen map[string]struct{}) error {
	if !routeNamePattern.MatchString(r.Name) {
		return fmt.Errorf("keryx: route name %q is invalid", r.Name)
	}
	if _, exists := seen[r.Name]; exists {
		return fmt.Errorf("keryx: duplicate route name %q", r.Name)
	}
	seen[r.Name] = struct{}{}
	if _, err := FilterSubjectForRoute("ce", r); err != nil {
		return fmt.Errorf("keryx: route %q: %w", r.Name, err)
	}
	if err := ValidateDeliveryTarget(r.Target, delivery); err != nil {
		return fmt.Errorf("keryx: route %q target: %w", r.Name, err)
	}
	for _, secs := range r.BackoffSeconds {
		if secs <= 0 {
			return fmt.Errorf("keryx: route %q backoff_seconds must be positive", r.Name)
		}
	}
	return nil
}
