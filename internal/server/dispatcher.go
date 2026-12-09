package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/heliantheons/common/crypto/asymmetric"
	commoneventing "github.com/heliantheons/common/eventing"
)

const (
	maxSubscriberResponseBytes = 8 * 1024
	httpDialTimeout            = 5 * time.Second
	httpKeepAlive              = 30 * time.Second
)

// DLQRecord wraps a permanently failed delivery written to the DLQ stream.
type DLQRecord struct {
	Route     string          `json:"route"`
	Target    string          `json:"target"`
	Attempts  uint64          `json:"attempts"`
	LastError string          `json:"last_error"`
	FailedAt  time.Time       `json:"failed_at"`
	Event     json.RawMessage `json:"event"`
}

// DispatcherOption configures optional behavior on Dispatcher.
type DispatcherOption func(*Dispatcher)

// WithDeliverySigner attaches a Signer used to sign every outbound HTTP delivery request.
func WithDeliverySigner(signer asymmetric.Signer) DispatcherOption {
	return func(d *Dispatcher) {
		d.signer = signer
	}
}

// Dispatcher delivers CloudEvents from JetStream routes to HTTP subscribers.
type Dispatcher struct {
	httpClient *http.Client
	signer     asymmetric.Signer
	logger     *slog.Logger
}

// NewDispatcher creates a Dispatcher with redirect protection and pooled connections.
func NewDispatcher(logger *slog.Logger, opts ...DispatcherOption) (*Dispatcher, error) {
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("keryx: unexpected default HTTP transport")
	}
	transport := baseTransport.Clone()
	transport.DialContext = (&net.Dialer{
		Timeout:   httpDialTimeout,
		KeepAlive: httpKeepAlive,
	}).DialContext

	d := &Dispatcher{
		httpClient: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("keryx: subscriber redirects are not allowed")
			},
		},
		logger: logger,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d, nil
}

// ShouldDeliver returns true when the CloudEvent matches the route's optional source filter.
func ShouldDeliver(route RouteConfig, ev cloudevents.Event) bool {
	if route.Source == "" {
		return true
	}
	return strings.TrimSpace(ev.Source()) == route.Source
}

// BackoffForAttempt returns the retry delay for a 1-based delivery attempt number.
func BackoffForAttempt(route RouteConfig, attempt uint64) time.Duration {
	if len(route.BackoffSeconds) == 0 {
		return 10 * time.Second
	}
	idx := 0
	if attempt > 1 {
		idx = int(attempt - 1)
	}
	if idx >= len(route.BackoffSeconds) {
		idx = len(route.BackoffSeconds) - 1
	}
	return time.Duration(route.BackoffSeconds[idx]) * time.Second
}

// Deliver posts the CloudEvent in structured JSON mode to route.Target, signs the request
// with the configured delivery signer, and requires a 2xx response.
func (d *Dispatcher) Deliver(ctx context.Context, route RouteConfig, ev cloudevents.Event) error {
	deliverCtx, cancel := context.WithTimeout(ctx, route.Timeout)
	defer cancel()

	body, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal subscriber event: %w", err)
	}
	req, err := http.NewRequestWithContext(deliverCtx, http.MethodPost, route.Target, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build subscriber request: %w", err)
	}
	req.Header.Set("Content-Type", commoneventing.ContentTypeCloudEvents)
	if d.signer != nil {
		if err := commoneventing.SignRequest(deliverCtx, d.signer, req, body, time.Now().UTC()); err != nil {
			return fmt.Errorf("sign subscriber request: %w", err)
		}
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("post to subscriber: %w", err)
	}
	defer func() {
		resp.Body.Close()
	}()

	if _, drainErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxSubscriberResponseBytes)); drainErr != nil {
		return fmt.Errorf("read subscriber response: %w", drainErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("subscriber returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// StartRouteWorkers ensures durable JetStream pull consumers and starts worker goroutines for every route.
func StartRouteWorkers(ctx context.Context, js jetstream.JetStream, cfg *Config, dispatcher *Dispatcher, logger *slog.Logger) (*sync.WaitGroup, error) {
	var wg sync.WaitGroup
	for _, route := range cfg.Routes {
		consumer, err := ensureRouteConsumer(ctx, js, cfg, route)
		if err != nil {
			return nil, err
		}
		msgs, err := consumer.Messages(jetstream.PullMaxMessages(route.Concurrency * 2))
		if err != nil {
			return nil, fmt.Errorf("keryx: open message iterator for route %q: %w", route.Name, err)
		}

		go func(iter jetstream.MessagesContext) {
			<-ctx.Done()
			iter.Stop()
		}(msgs)

		for range route.Concurrency {
			wg.Add(1)
			go func(r RouteConfig, iter jetstream.MessagesContext) {
				defer wg.Done()
				runWorkerLoop(ctx, js, cfg, r, iter, dispatcher, logger)
			}(route, msgs)
		}
		logger.Info("route worker started",
			"route", route.Name,
			"source", route.Source,
			"event_type", route.EventType,
			"target", route.Target,
			"concurrency", route.Concurrency,
		)
	}
	return &wg, nil
}

func ensureRouteConsumer(ctx context.Context, js jetstream.JetStream, cfg *Config, route RouteConfig) (jetstream.Consumer, error) {
	filterSubject, err := FilterSubjectForRoute(cfg.Stream.SubjectPrefix, route)
	if err != nil {
		return nil, err
	}
	consumerName := "keryx-" + route.Name
	consumer, err := js.CreateOrUpdateConsumer(ctx, cfg.Stream.Name, jetstream.ConsumerConfig{
		Durable:       consumerName,
		FilterSubject: filterSubject,
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       route.Timeout + 5*time.Second,
		MaxDeliver:    route.MaxDeliver + 1,
		MaxAckPending: route.Concurrency * 8,
	})
	if err != nil {
		return nil, fmt.Errorf("keryx: ensure consumer %q: %w", consumerName, err)
	}
	return consumer, nil
}

func runWorkerLoop(ctx context.Context, js jetstream.JetStream, cfg *Config, route RouteConfig, iter jetstream.MessagesContext, dispatcher *Dispatcher, logger *slog.Logger) {
	for {
		msg, err := iter.Next()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, jetstream.ErrMsgIteratorClosed) {
				return
			}
			logger.Warn("fetch next jetstream message failed", "route", route.Name, "error", err)
			continue
		}
		handleRouteMessage(ctx, js, cfg, route, msg, dispatcher, logger)
	}
}

func handleRouteMessage(ctx context.Context, js jetstream.JetStream, cfg *Config, route RouteConfig, msg jetstream.Msg, dispatcher *Dispatcher, logger *slog.Logger) {
	raw := msg.Data()
	var ev cloudevents.Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		logger.Warn("dropping malformed cloud event from stream", "route", route.Name, "error", err)
		if termErr := msg.Term(); termErr != nil {
			logger.Warn("term malformed message failed", "route", route.Name, "error", termErr)
		}
		return
	}
	if !ShouldDeliver(route, ev) {
		if ackErr := msg.Ack(); ackErr != nil {
			logger.Warn("ack filtered message failed", "route", route.Name, "error", ackErr)
		}
		return
	}

	deliverErr := dispatcher.Deliver(ctx, route, ev)
	if deliverErr == nil {
		if ackErr := msg.Ack(); ackErr != nil {
			logger.Warn("ack delivered message failed", "route", route.Name, "error", ackErr)
		}
		logger.Info("cloud event delivered", "route", route.Name, "event_id", ev.ID(), "target", route.Target)
		return
	}

	handleDeliveryFailure(ctx, js, cfg, route, msg, raw, deliverErr, logger)
}

func handleDeliveryFailure(ctx context.Context, js jetstream.JetStream, cfg *Config, route RouteConfig, msg jetstream.Msg, raw []byte, deliverErr error, logger *slog.Logger) {
	var attempts uint64 = 1
	if meta, metaErr := msg.Metadata(); metaErr == nil && meta != nil && meta.NumDelivered > 0 {
		attempts = meta.NumDelivered
	}

	if attempts >= uint64(route.MaxDeliver) {
		dlqSubject := cfg.DLQ.SubjectPrefix + "." + route.Name
		dlqPayload, marshalErr := json.Marshal(DLQRecord{
			Route:     route.Name,
			Target:    route.Target,
			Attempts:  attempts,
			LastError: deliverErr.Error(),
			FailedAt:  time.Now().UTC(),
			Event:     json.RawMessage(raw),
		})
		if marshalErr == nil {
			if _, pubErr := js.Publish(ctx, dlqSubject, dlqPayload); pubErr != nil {
				logger.Error("publish to dlq failed, retrying delivery", "route", route.Name, "dlq_subject", dlqSubject, "error", pubErr)
				if nakErr := msg.NakWithDelay(BackoffForAttempt(route, attempts)); nakErr != nil {
					logger.Warn("nak after dlq publish failure failed", "route", route.Name, "error", nakErr)
				}
				return
			}
		}
		logger.Error("delivery exhausted retries, routed to dlq",
			"route", route.Name,
			"attempts", attempts,
			"dlq_subject", dlqSubject,
			"error", deliverErr,
		)
		if termErr := msg.Term(); termErr != nil {
			logger.Warn("term dlq message failed", "route", route.Name, "error", termErr)
		}
		return
	}

	delay := BackoffForAttempt(route, attempts)
	logger.Warn("subscriber delivery failed, scheduling retry",
		"route", route.Name,
		"attempt", attempts,
		"retry_in", delay.String(),
		"error", deliverErr,
	)
	if nakErr := msg.NakWithDelay(delay); nakErr != nil {
		logger.Warn("nak message failed", "route", route.Name, "error", nakErr)
	}
}

type natsStore struct {
	conn *nats.Conn
	js   jetstream.JetStream
}

func (s *natsStore) Publish(ctx context.Context, subject, msgID string, payload []byte) error {
	_, err := s.js.Publish(ctx, subject, payload, jetstream.WithMsgID(msgID))
	return err
}

func (s *natsStore) Healthy() bool {
	return s.conn != nil && s.conn.IsConnected()
}
