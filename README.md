# Keryx

Lightweight CloudEvents v1.0 HTTP gateway and declarative NATS JetStream dispatcher for Helios.

## Overview

- **Ingress**: Accepts standard CloudEvents v1.0 over HTTP (`POST /events`, both structured and binary modes) using `github.com/cloudevents/sdk-go/v2`, plus `GET /health`.
- **Zero-Trust Identity**: Requires an Aegis Service Access Token (SAT) on `POST /events` and binds CloudEvent `source` directly to the authenticated SAT `cli` claim (rejecting mismatched sources with `403`).
- **Durability & Deduplication**: Persists accepted events into NATS JetStream (`CE_EVENTS`, subject `ce.<source>.<event_type>`) using the CloudEvent `id` as `Nats-Msg-Id`.
- **Declarative Routing & Wildcards**: Runs durable JetStream pull consumers per declared route in `routes.yaml` with wildcard `event_type` support (`*` / `>`), bounded concurrency, exponential backoff retries, redirect protection, and dead-letter routing to `CE_DLQ`.
- **Outbound Delivery Policy & Direct Signing**: Restricts delivery targets to cluster-internal `*.svc.cluster.local` endpoints by default (explicit HTTPS allowlist required for external targets) and signs every outbound HTTP request locally with Ed25519 (`X-Event-Key-Id`, `X-Event-Timestamp`, `X-Event-Signature`).

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `KERYX_NATS_URL` | Yes | — | NATS server URL (e.g. `nats://nats.messaging.svc.cluster.local:4222`) |
| `KERYX_NATS_TOKEN` | No | `""` | NATS authentication token |
| `KERYX_ADDR` | No | `:8080` | HTTP listen address |
| `KERYX_CONFIG` | No | `""` | Path to YAML routes config (defaults to ingest-only persistence when empty) |
| `KERYX_SIGNING_KEY_ID` | Yes | — | Key ID (`kid`) sent in `X-Event-Key-Id` for outbound Ed25519 delivery signatures |
| `KERYX_SIGNING_PRIVATE_KEY` | Yes | — | Base64url-encoded Ed25519 private key (32-byte seed or 64-byte key) |
| `KERYX_DELIVERY_ALLOWED_HOSTS` | No | `""` | Optional comma-separated allowlist of non-cluster HTTPS delivery target hosts (`host` or `host:port`) |
| `KERYX_AEGIS_ENDPOINT` | Yes* | — | Aegis API base URL for SAT public key verification (e.g. `http://aegis.heliantheon-system.svc.cluster.local:18000/api`) |
| `KERYX_AEGIS_AUDIENCE` | No | `keryx` | Expected `aud` claim on incoming Aegis Service Access Tokens |
| `KERYX_AUTH_ALLOWED_CLIENTS` | No | `""` | Optional comma-separated allowlist of `client_id` values |
| `KERYX_AUTH_DISABLED` | No | `false` | Set `true` only for local development without Aegis SAT verification |
| `KERYX_LOG_LEVEL` | No | `info` | Structured log level (`debug`, `info`, `warn`, `error`) |
| `KERYX_ENV` | No | `production` | Deployment environment label in logs |
| `KERYX_VERSION` | No | `production` | Service version label in logs |

See `example.routes.yaml` for route and delivery policy configuration format.
