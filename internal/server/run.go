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
	"sync"
	"syscall"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	cryptoutil "github.com/heliantheons/common/crypto"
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

	rt, err := loadRuntimeFromEnv(logger)
	if err != nil {
		return err
	}
	signalCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	nc, err := connectNATS(signalCtx, rt.natsURL, rt.natsToken, logger)
	if err != nil {
		return err
	}
	defer nc.Close()

	js, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("keryx: initialize jetstream: %w", err)
	}
	if err := ensureStreams(signalCtx, js, rt.cfg); err != nil {
		return err
	}

	dispatcher, err := NewDispatcher(logger, WithDeliverySigner(rt.deliverySigner))
	if err != nil {
		return err
	}
	workerWG, err := StartRouteWorkers(signalCtx, js, rt.cfg, dispatcher, logger)
	if err != nil {
		return err
	}

	gateway := NewGateway(&natsStore{conn: nc, js: js}, rt.cfg.Stream.SubjectPrefix, logger, WithAuthenticator(rt.authenticator))
	server := &http.Server{
		Addr:              rt.addr,
		Handler:           gateway.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return serveAndShutdown(signalCtx, stop, server, workerWG, nc, rt, logger)
}

type runtimeConfig struct {
	addr           string
	natsURL        string
	natsToken      string
	cfg            *Config
	authenticator  Authenticator
	deliverySigner cryptoutil.Signer
}

func loadRuntimeFromEnv(logger *slog.Logger) (*runtimeConfig, error) {
	natsURL := strings.TrimSpace(os.Getenv("KERYX_NATS_URL"))
	if natsURL == "" {
		return nil, errors.New("keryx: KERYX_NATS_URL is required")
	}
	cfg, err := LoadConfig(strings.TrimSpace(os.Getenv("KERYX_CONFIG")), splitCommaEnv("KERYX_DELIVERY_ALLOWED_HOSTS")...)
	if err != nil {
		return nil, err
	}
	authenticator, err := buildAuthenticator(logger)
	if err != nil {
		return nil, err
	}
	deliverySigner, err := buildDeliverySigner()
	if err != nil {
		return nil, err
	}
	return &runtimeConfig{
		addr:           envOrDefault("KERYX_ADDR", defaultListenAddr),
		natsURL:        natsURL,
		natsToken:      strings.TrimSpace(os.Getenv("KERYX_NATS_TOKEN")),
		cfg:            cfg,
		authenticator:  authenticator,
		deliverySigner: deliverySigner,
	}, nil
}

func serveAndShutdown(signalCtx context.Context, stop context.CancelFunc, server *http.Server, workerWG *sync.WaitGroup, nc *nats.Conn, rt *runtimeConfig, logger *slog.Logger) error {
	serverErrs := make(chan error, 1)
	go func() {
		logger.Info("keryx started",
			"addr", rt.addr,
			"stream", rt.cfg.Stream.Name,
			"routes", len(rt.cfg.Routes),
			"signing_key_id", rt.deliverySigner.KeyID(),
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

func splitCommaEnv(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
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
	allowedClients := splitCommaEnv("KERYX_AUTH_ALLOWED_CLIENTS")
	return NewSATAuthenticator(SATAuthenticatorConfig{
		AegisEndpoint:  aegisEndpoint,
		Audience:       audience,
		AllowedClients: allowedClients,
	})
}

func buildDeliverySigner() (cryptoutil.Signer, error) {
	keyID := strings.TrimSpace(os.Getenv("KERYX_SIGNING_KEY_ID"))
	if keyID == "" {
		return nil, errors.New("keryx: KERYX_SIGNING_KEY_ID is required")
	}
	rawKey := strings.TrimSpace(os.Getenv("KERYX_SIGNING_PRIVATE_KEY"))
	if rawKey == "" {
		return nil, errors.New("keryx: KERYX_SIGNING_PRIVATE_KEY is required")
	}
	priv, err := cryptoutil.ParseEd25519PrivateKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("keryx: parse KERYX_SIGNING_PRIVATE_KEY: %w", err)
	}
	signer, err := cryptoutil.NewEd25519Signer(keyID, priv)
	if err != nil {
		return nil, fmt.Errorf("keryx: initialize delivery signer: %w", err)
	}
	return signer, nil
}
