# Keryx

Lightweight CloudEvents v1.0 HTTP gateway and declarative NATS JetStream dispatcher for Helios.

## Overview

- **Ingress**: Accepts standard CloudEvents v1.0 over HTTP (`POST /v1/events` and `POST /`, both structured and binary modes) using `github.com/cloudevents/sdk-go/v2`, plus `GET /health`.
- **Durability & Deduplication**: Persists accepted events into NATS JetStream (`CE_EVENTS`, subject `ce.<event_type>`) using the CloudEvent `id` as `Nats-Msg-Id`.
- **Delivery**: Runs durable JetStream pull consumers per declared route in `routes.yaml` with bounded concurrency, exponential backoff retries, redirect protection, and dead-letter routing to `CE_DLQ`.
- **Decoupling**: Business services only speak standard CloudEvents HTTP (via `github.com/heliantheons/common/eventing`) and never depend on NATS directly.

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `KERYX_NATS_URL` | Yes | — | NATS server URL (e.g. `nats://nats.messaging.svc.cluster.local:4222`) |
| `KERYX_NATS_TOKEN` | No | `""` | NATS authentication token |
| `KERYX_ADDR` | No | `:8080` | HTTP listen address |
| `KERYX_CONFIG` | No | `""` | Path to YAML routes config (defaults to ingest-only persistence when empty) |
| `KERYX_AEGIS_ENDPOINT` | Yes* | — | Aegis API base URL for SAT public key verification (e.g. `http://aegis.heliantheon-system.svc.cluster.local:18000/api`) |
| `KERYX_AEGIS_AUDIENCE` | No | `keryx` | Expected `aud` claim on incoming Aegis Service Access Tokens |
| `KERYX_AUTH_REQUIRED_SCOPE` | No | `events:publish` | Required scope on SAT (set empty to skip scope check) |
| `KERYX_AUTH_ALLOWED_CLIENTS` | No | `""` | Optional comma-separated allowlist of `client_id` values |
| `KERYX_AUTH_DISABLED` | No | `false` | Set `true` only for local development without Aegis SAT verification |
| `KERYX_LOG_LEVEL` | No | `info` | Structured log level (`debug`, `info`, `warn`, `error`) |
| `KERYX_ENV` | No | `production` | Deployment environment label in logs |
| `KERYX_VERSION` | No | `production` | Service version label in logs |

See `example.routes.yaml` for route configuration format.
