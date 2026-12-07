// Package server implements the Keryx CloudEvents v1.0 HTTP gateway and NATS JetStream dispatcher.
package server

import (
	"errors"
	"fmt"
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
)

var (
	eventTypePattern   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	routeNamePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	streamNamePattern  = regexp.MustCompile(`^[A-Z0-9_-]{1,64}$`)
	prefixTokenPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	defaultBackoffSecs = []int{10, 30, 60, 120, 300}
)

// Config defines the JetStream streams and HTTP delivery routes for Keryx.
type Config struct {
	Stream StreamConfig  `yaml:"stream"`
	DLQ    StreamConfig  `yaml:"dlq"`
	Routes []RouteConfig `yaml:"routes"`
}

// StreamConfig configures one JetStream stream.
type StreamConfig struct {
	Name          string        `yaml:"name"`
	SubjectPrefix string        `yaml:"subject_prefix"`
	MaxAge        time.Duration `yaml:"max_age"`
	MaxBytes      int64         `yaml:"max_bytes"`
	DupeWindow    time.Duration `yaml:"dupe_window"`
}

// RouteConfig maps a CloudEvent type (and optional source) to an HTTP subscriber.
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
func LoadConfig(path string) (*Config, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return DefaultConfig(), nil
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
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks stream settings and all route definitions.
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
		if err := validateRouteConfig(c.Routes[i], seenNames); err != nil {
			return err
		}
	}
	return nil
}

// SubjectForType validates an event type and returns its full NATS subject.
func SubjectForType(prefix, eventType string) (string, error) {
	trimmed := strings.TrimSpace(eventType)
	if !eventTypePattern.MatchString(trimmed) || strings.Contains(trimmed, "..") || strings.HasSuffix(trimmed, ".") {
		return "", fmt.Errorf("keryx: invalid event type %q", eventType)
	}
	return prefix + "." + trimmed, nil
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

func validateRouteConfig(r RouteConfig, seen map[string]struct{}) error {
	if !routeNamePattern.MatchString(r.Name) {
		return fmt.Errorf("keryx: route name %q is invalid", r.Name)
	}
	if _, exists := seen[r.Name]; exists {
		return fmt.Errorf("keryx: duplicate route name %q", r.Name)
	}
	seen[r.Name] = struct{}{}
	if _, err := SubjectForType("ce", r.EventType); err != nil {
		return fmt.Errorf("keryx: route %q: %w", r.Name, err)
	}
	if err := commoneventing.ValidateEndpoint(r.Target); err != nil {
		return fmt.Errorf("keryx: route %q target: %w", r.Name, err)
	}
	for _, secs := range r.BackoffSeconds {
		if secs <= 0 {
			return fmt.Errorf("keryx: route %q backoff_seconds must be positive", r.Name)
		}
	}
	return nil
}
