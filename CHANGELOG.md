# Changelog

All notable changes to `@datadock-labs/otel-cardinality-cost-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency pure-JS static analyzer implementing 14 deterministic OpenTelemetry & observability cost rules (`OTEL-001`..`OTEL-014`) across JS/TS, Python, Go, Java, C#/.NET, OTel Collector YAML, Prometheus configs, and production config files.
- High-cardinality unbounded label detection (`user_id`, `request_id`, `trace_id`, `session_id`, `email`, `ip`, `url`, `uuid`, `order_id`, `timestamp`), dynamic/interpolated metric names, raw HTTP path labels, and excessive histogram buckets (`>20`).
- OTel Collector pipeline analyzer verifying `memory_limiter` (presence & ordering) and `batch` processors.
- Production trace sampling (`AlwaysOnSampler`/`1.0`), production `debug`/`verbose` log level, deprecated OTel semantic conventions, required resource attributes (`service.name`, `service.version`, `deployment.environment.name`), unstructured logging, raw header/cookie/auth logging, span leak (`end()`), and `recordException` checks.
- Deterministic reporters: SARIF 2.1.0, RFC 4180 CRLF CSV (with CWE-1236 formula neutralization), SHA-256 JSON integrity envelope, and GitHub Step Summary Markdown table with SHA-256 digest.
- GitHub Marketplace Action `node24` entry point (`bin/action-entry.mjs`, `action.yml`) and standalone CLI (`bin/cli.mjs`).
