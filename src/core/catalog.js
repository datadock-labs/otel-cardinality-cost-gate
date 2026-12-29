export const RULES = Object.freeze([
  {
    id: 'OTEL-001',
    family: 'cardinality',
    title: 'High-cardinality unbounded label in metric attributes or labelNames',
    defaultSeverity: 'error',
    description:
      'Unbounded identifier (user_id, request_id, trace_id, session_id, email, ip, url, full_path, uuid, order_id, timestamp) passed into Prometheus or OpenTelemetry metric labels/attributes, causing custom metric series explosion.',
    recommendation:
      'Remove unbounded per-user/per-request identifiers from metric labels; attach them to trace span attributes or structured logs instead.',
  },
  {
    id: 'OTEL-002',
    family: 'cardinality',
    title: 'Dynamic or interpolated metric name',
    defaultSeverity: 'error',
    description:
      'Metric instrument name is constructed dynamically via template interpolation, string concatenation, or format string, generating unbounded metric families in Prometheus/Datadog/Grafana.',
    recommendation:
      'Use a static constant metric name (e.g. "http.server.request.duration") and place bounded categorical dimensions (e.g. route template) in attributes.',
  },
  {
    id: 'OTEL-003',
    family: 'cardinality',
    title: 'Unbounded raw HTTP URL or path passed directly as metric label',
    defaultSeverity: 'error',
    description:
      'Raw HTTP request URL/path (req.url, req.originalUrl, req.path, r.URL.Path, request.getRequestURI()) is passed into a metric attribute, exploding series counts for every unique resource ID or query string.',
    recommendation:
      'Use the low-cardinality parameterized route template (e.g. req.route.path or http.route like "/orders/:id") instead of raw request URL/path.',
  },
  {
    id: 'OTEL-004',
    family: 'cardinality',
    title: 'Excessive histogram bucket count (>20 buckets)',
    defaultSeverity: 'warning',
    description:
      'Histogram defines more than the allowed explicit bucket boundaries (>20 by default), multiplying active time series across every label combination and driving up observability billing.',
    recommendation:
      'Reduce explicit bucket count to <= 20 focused around SLA thresholds, or switch to OpenTelemetry exponential histograms.',
  },
  {
    id: 'OTEL-005',
    family: 'collector',
    title: 'OTel Collector pipeline missing memory_limiter processor',
    defaultSeverity: 'error',
    description:
      'OpenTelemetry Collector pipeline omits the memory_limiter processor (or does not place it first), exposing the collector to OOM kills and telemetry blackouts under traffic spikes.',
    recommendation:
      'Configure processors.memory_limiter and list "memory_limiter" as the first processor in every service.pipelines.* entry.',
  },
  {
    id: 'OTEL-006',
    family: 'collector',
    title: 'OTel Collector pipeline missing batch processor',
    defaultSeverity: 'warning',
    description:
      'OpenTelemetry Collector pipeline omits the batch processor, sending tiny unbatched export RPCs that inflate network egress cost and backend rate-limit errors.',
    recommendation:
      'Add the "batch" processor to every service.pipelines.* processors list after memory_limiter.',
  },
  {
    id: 'OTEL-007',
    family: 'sampling',
    title: '100% (AlwaysOnSampler / 1.0) trace sampling in production',
    defaultSeverity: 'error',
    description:
      'Always-on or 100% ratio (1.0) trace sampling is configured outside dev/local environments, ingesting every health check and request span at maximum observability cost.',
    recommendation:
      'Use ParentBased(TraceIdRatioBasedSampler(0.05..0.1)) or tail-based sampling in production to capture errors and slow traces without 100% baseline volume.',
  },
  {
    id: 'OTEL-008',
    family: 'logging',
    title: 'Debug or verbose log level enabled in production configuration',
    defaultSeverity: 'warning',
    description:
      'Production configuration or logger initialization enables debug/trace/verbose logging, causing 5x-20x log ingestion cost spikes and potential sensitive payload leakage.',
    recommendation:
      'Set default production log level to "info" or "warn" and gate debug logging behind non-production or dynamic feature-flagged overrides.',
  },
  {
    id: 'OTEL-009',
    family: 'semconv',
    title: 'Deprecated OpenTelemetry semantic convention attribute name',
    defaultSeverity: 'warning',
    description:
      'Uses legacy deprecated OpenTelemetry semantic convention keys (e.g. http.method, http.status_code, net.peer.ip, deployment.environment) superseded by stable v1.21+ conventions.',
    recommendation:
      'Migrate to stable OTel semantic conventions (http.request.method, http.response.status_code, network.peer.address, deployment.environment.name).',
  },
  {
    id: 'OTEL-010',
    family: 'resource',
    title: 'Missing required OpenTelemetry resource attributes',
    defaultSeverity: 'warning',
    description:
      'OpenTelemetry Resource configuration omits one or more mandatory identity attributes (service.name, service.version, deployment.environment.name), fragmenting service maps and cost attribution.',
    recommendation:
      'Declare service.name, service.version, and deployment.environment.name in your OTel Resource or OTEL_RESOURCE_ATTRIBUTES.',
  },
  {
    id: 'OTEL-011',
    family: 'logging',
    title: 'Unstructured stdout logging in production server code',
    defaultSeverity: 'warning',
    description:
      'Production server code calls unstructured stdout logging (console.log, fmt.Println, print(), System.out.println, Console.WriteLine) without JSON fields or trace correlation.',
    recommendation:
      'Use a structured JSON logger (pino, winston, structlog, slog, zap, SLF4J, ILogger) with trace_id/span_id correlation.',
  },
  {
    id: 'OTEL-012',
    family: 'logging',
    title: 'Logging raw HTTP headers, cookies, or authorization tokens',
    defaultSeverity: 'error',
    description:
      'Logger directly emits raw HTTP headers, cookies, Authorization tokens, or process environment variables, exposing bearer tokens and session secrets in log aggregators.',
    recommendation:
      'Allowlist safe non-sensitive header fields or apply redaction hooks (e.g. pino redact) before emitting request metadata.',
  },
  {
    id: 'OTEL-013',
    family: 'tracing',
    title: 'Manual OpenTelemetry span started without guaranteed end()',
    defaultSeverity: 'error',
    description:
      'A manual span/activity is started without a matching span.end() / defer span.End() / using disposal in the same scope, causing memory leaks and dropped traces.',
    recommendation:
      'Always end manually started spans in a finally block, defer span.End(), Python with context manager, or C# using block.',
  },
  {
    id: 'OTEL-014',
    family: 'tracing',
    title: 'Catch/except block in traced span omits recordException or error status',
    defaultSeverity: 'warning',
    description:
      'An error handler inside a manually traced span scope handles or rethrows an exception without calling recordException() and setting SpanStatusCode.ERROR.',
    recommendation:
      'Call span.recordException(err) and span.setStatus({ code: SpanStatusCode.ERROR }) inside catch/except blocks before ending or rethrowing.',
  },
]);

export const CARDINALITY_RULE_IDS = new Set([
  'OTEL-001',
  'OTEL-002',
  'OTEL-003',
  'OTEL-004',
]);

export const ALL_RULES = RULES;
export const RULE_MAP = new Map(RULES.map((rule) => [rule.id, rule]));
