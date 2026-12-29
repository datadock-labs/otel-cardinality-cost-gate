# OpenTelemetry Cardinality & Structured Logging Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) that prevents **$10K–$50K+/mo Datadog, Grafana Cloud, and Prometheus observability billing spikes**, OTel Collector OOM crashes, span leaks, and sensitive header logging across **JavaScript/TypeScript, Python, Go, Java, C#/.NET, OTel Collector YAML, and Prometheus configs**.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`OTEL-001`..`OTEL-014`)** covering cardinality explosion, collector pipelines, sampling, semantic conventions, resource attributes, structured logging, and span hygiene
- **Deterministic outputs**: SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (with CWE-1236 formula neutralization)

## GitHub Action Usage (`node24`)

```yaml
name: OTel Cardinality & Logging Gate

on:
  pull_request:

jobs:
  otel-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/otel-cardinality-cost-gate@v1
        with:
          path: .
          fail-on: error
          sarif-file: otel-gate.sarif
          csv-file: otel-gate.csv
          json-file: otel-gate.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: otel-gate.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory or file to scan relative to workspace root (or absolute path). |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `max-histogram-buckets` | `20` | Maximum allowed explicit histogram bucket boundaries before `OTEL-004`. |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `OTEL-009,OTEL-011`). |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `cardinality-risks` | Count of cardinality explosion findings (`OTEL-001`..`OTEL-004`). |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `sarif-file` | Written SARIF report path, if requested. |

## Standalone CLI Usage

```bash
# Scan repository
node bin/cli.mjs scan .

# Emit SARIF, CSV, and JSON reports
node bin/cli.mjs scan ./src --sarif otel.sarif --csv otel.csv --json-file otel.json

# Fail on warnings too, disabling specific rules
node bin/cli.mjs scan . --strict --disable-rules OTEL-011

# Machine-readable JSON output to stdout
node bin/cli.mjs scan . --json

# List all 14 deterministic rules
node bin/cli.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded threshold · `2` usage/config/runtime error.

## Rules (`OTEL-001`..`OTEL-014`)

| Rule ID | Family | Severity | Description |
| --- | --- | --- | --- |
| `OTEL-001` | `cardinality` | `error` | High-cardinality unbounded label (`user_id`, `request_id`, `trace_id`, `session_id`, `email`, `ip`, `url`, `uuid`, `order_id`, `timestamp`) in metric attributes or `labelNames`. |
| `OTEL-002` | `cardinality` | `error` | Dynamic or interpolated metric name creating unbounded metric families. |
| `OTEL-003` | `cardinality` | `error` | Raw unbounded HTTP path/URL (`req.url`, `req.originalUrl`, `r.URL.Path`, etc.) passed as a metric label value. |
| `OTEL-004` | `cardinality` | `warning` | Excessive histogram bucket count (`>20` buckets) causing time-series explosion. |
| `OTEL-005` | `collector` | `error` | OTel Collector pipeline missing `memory_limiter` processor (or not placed first). |
| `OTEL-006` | `collector` | `warning` | OTel Collector pipeline missing `batch` processor. |
| `OTEL-007` | `sampling` | `error` | 100% (`AlwaysOnSampler` / `1.0`) trace sampling enabled in production config/code. |
| `OTEL-008` | `logging` | `warning` | `debug`, `trace`, or `verbose` log level left enabled in production configuration. |
| `OTEL-009` | `semconv` | `warning` | Deprecated OpenTelemetry semantic convention attribute name (`http.method`, `http.status_code`, `net.peer.ip`, etc.). |
| `OTEL-010` | `resource` | `warning` | Missing required OTel resource attributes (`service.name`, `service.version`, `deployment.environment.name`). |
| `OTEL-011` | `logging` | `warning` | Unstructured stdout logging (`console.log`, `fmt.Println`, `print()`, `System.out.println`, `Console.WriteLine`) in production server code. |
| `OTEL-012` | `logging` | `error` | Raw HTTP headers, cookies, authorization tokens, or credentials written directly to logs. |
| `OTEL-013` | `tracing` | `error` | Manual OTel span started without guaranteed `end()` / `End()` / `using` cleanup. |
| `OTEL-014` | `tracing` | `warning` | Error/catch block inside traced span omits `recordException` or error status. |

## Configuration (`.datadock-policy.json`)

```json
{
  "failOn": "error",
  "strict": false,
  "maxHistogramBuckets": 20,
  "disableRules": [],
  "ruleSeverities": {
    "OTEL-004": "error"
  },
  "ignorePaths": ["examples/demo"]
}
```

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network requests, zero API keys, and zero telemetry. Read the full privacy policy at [https://datadock-labs.github.io/privacy/github-otel-cardinality-cost-gate.html](https://datadock-labs.github.io/privacy/github-otel-cardinality-cost-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
