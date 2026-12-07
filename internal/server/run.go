package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	commonlog "github.com/heliantheons/common/log"
)

const (
	defaultListenAddr = ":8080"
	natsConnectRetry  = 2 * time.Second
)

// RunFromEnv starts the Keryx server configured via KERYX_* environment variables.
func RunFromEnv() error {
	logger, err := commonlog.New(commonlog.Config{
		Service:     "keryx",
		Version:     envOrDefault("KERYX_VERSION", "production"),
		Environment: envOrDefault("KERYX_ENV", "production"),
		Level:       envOrDefault("KERYX_LOG_LEVEL", "info"),
	})
	if err != nil {
		return fmt.Errorf("keryx: initialize logger: %w", err)
	}

	addr := envOrDefault("KERYX_ADDR", defaultListenAddr)
	natsURL := strings.TrimSpace(os.Getenv("KERYX_NATS_URL"))
	if natsURL == "" {
		return errors.New("keryx: KERYX_NATS_URL is required")
	}
	natsToken := strings.TrimSpace(os.Getenv("KERYX_NATS_TOKEN"))
	configPath := strings.TrimSpace(os.Getenv("KERYX_CONFIG"))

	cfg, err := LoadConfig(configPath)
	if err != nil {
		return err
	}
	authenticator, err := buildAuthenticator(logger)
	if err != nil {
		return err
	}

	signalCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	nc, err := connectNATS(signalCtx, natsURL, natsToken, logger)
	if err != nil {
		return err
	}
	defer nc.Close()

	js, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("keryx: initialize jetstream: %w", err)
	}
	if err := ensureStreams(signalCtx, js, cfg); err != nil {
		return err
	}

	dispatcher, err := NewDispatcher(logger)
	if err != nil {
		return err
	}
	workerWG, err := StartRouteWorkers(signalCtx, js, cfg, dispatcher, logger)
	if err != nil {
		return err
	}

	gateway := NewGateway(&natsStore{conn: nc, js: js}, cfg.Stream.SubjectPrefix, logger, WithAuthenticator(authenticator))
	server := &http.Server{
		Addr:              addr,
		Handler:           gateway.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	serverErrs := make(chan error, 1)
	go func() {
		logger.Info("keryx started",
			"addr", addr,
			"stream", cfg.Stream.Name,
			"routes", len(cfg.Routes),
		)
		serverErrs <- server.ListenAndServe()
	}()

	var serveErr error
	select {
	case <-signalCtx.Done():
		logger.Info("keryx shutdown requested")
	case err := <-serverErrs:
		if !errors.Is(err, http.ErrServerClosed) {
			serveErr = fmt.Errorf("keryx: serve HTTP: %w", err)
		}
		stop()
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelShutdown()
	shutdownErr := server.Shutdown(shutdownCtx)
	workerWG.Wait()
	if drainErr := nc.Drain(); drainErr != nil && !errors.Is(drainErr, nats.ErrConnectionClosed) {
		logger.Warn("nats drain failed", "error", drainErr)
	}
	return errors.Join(serveErr, shutdownErr)
}

func connectNATS(ctx context.Context, rawURL, token string, logger *slog.Logger) (*nats.Conn, error) {
	opts := []nats.Option{
		nats.Name("keryx"),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(natsConnectRetry),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			logger.Warn("nats disconnected", "error", err)
		}),
		nats.ReconnectHandler(func(nc *nats.Conn) {
			logger.Info("nats reconnected", "url", nc.ConnectedUrl())
		}),
	}
	if token != "" {
		opts = append(opts, nats.Token(token))
	}

	deadline := time.Now().Add(30 * time.Second)
	for {
		nc, err := nats.Connect(rawURL, opts...)
		if err == nil {
			logger.Info("nats connected", "url", nc.ConnectedUrl())
			return nc, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil, fmt.Errorf("keryx: connect nats: %w", err)
		}
		logger.Warn("waiting for nats connection", "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(natsConnectRetry):
		}
	}
}

func ensureStreams(ctx context.Context, js jetstream.JetStream, cfg *Config) error {
	for _, s := range []StreamConfig{cfg.Stream, cfg.DLQ} {
		_, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
			Name:       s.Name,
			Subjects:   []string{s.SubjectPrefix + ".>"},
			Storage:    jetstream.FileStorage,
			Retention:  jetstream.LimitsPolicy,
			Discard:    jetstream.DiscardOld,
			MaxAge:     s.MaxAge,
			MaxBytes:   s.MaxBytes,
			Duplicates: s.DupeWindow,
			Replicas:   1,
		})
		if err != nil {
			return fmt.Errorf("keryx: ensure stream %q: %w", s.Name, err)
		}
	}
	return nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func buildAuthenticator(logger *slog.Logger) (Authenticator, error) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("KERYX_AUTH_DISABLED")), "true") {
		logger.Warn("keryx SAT authentication disabled via KERYX_AUTH_DISABLED=true")
		return nil, nil
	}
	aegisEndpoint := strings.TrimSpace(os.Getenv("KERYX_AEGIS_ENDPOINT"))
	if aegisEndpoint == "" {
		return nil, errors.New("keryx: KERYX_AEGIS_ENDPOINT is required unless KERYX_AUTH_DISABLED=true")
	}
	audience := envOrDefault("KERYX_AEGIS_AUDIENCE", defaultAegisAudience)
	requiredScope := defaultRequiredScope
	if rawScope, ok := os.LookupEnv("KERYX_AUTH_REQUIRED_SCOPE"); ok {
		requiredScope = strings.TrimSpace(rawScope)
	}
	var allowedClients []string
	if rawClients := strings.TrimSpace(os.Getenv("KERYX_AUTH_ALLOWED_CLIENTS")); rawClients != "" {
		allowedClients = strings.Split(rawClients, ",")
	}
	return NewSATAuthenticator(SATAuthenticatorConfig{
		AegisEndpoint:  aegisEndpoint,
		Audience:       audience,
		RequiredScope:  requiredScope,
		AllowedClients: allowedClients,
	})
}
