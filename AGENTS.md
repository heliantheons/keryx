# Keryx

CloudEvents v1.0 HTTP 事件网关与 NATS JetStream 路由分发服务。

## 目录结构与边界

| 目录 / 文件 | 职责 |
| --- | --- |
| `main.go` | 进程入口，调用 `internal/server.RunFromEnv` |
| `internal/server/config.go` | 声明式 `routes.yaml` 配置解析、默认值与校验 |
| `internal/server/gateway.go` | CloudEvents v1.0 HTTP 入站（Structured/Binary）与 `/health` |
| `internal/server/dispatcher.go` | JetStream 持久化拉取消费、并发投递、退避重试与 DLQ |
| `internal/server/run.go` | 环境变量加载、NATS 连接、Stream 幂等初始化与优雅停机 |

边界约定：
- 只负责标准 CloudEvents 接收、持久化、路由分发与死信隔离，不承载任何业务领域逻辑。
- 上下游服务只通过 HTTP CloudEvents 协议交互，不向业务方暴露 NATS 细节。

## 常用命令

```bash
make test
make lint
make build
make fmt
```

## 验证 Checklist

1. `go vet ./...`
2. `go test -race -count=1 ./...`
3. `make build`
4. `golangci-lint run ./...`
