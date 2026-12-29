import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanContent } from '../src/index.js';

describe('OTEL-001..004 Cardinality Explosion Rules', () => {
  it('OTEL-001: flags high-cardinality JS prom-client labelNames and OTel counter.add attributes', () => {
    const js = `
import { Counter } from 'prom-client';
const reqCounter = new Counter({
  name: 'http_requests_total',
  help: 'HTTP requests',
  labelNames: ['method', 'user_id', 'trace_id'],
});
reqCounter.inc({ method: 'GET', email: user.email });
`;
    const report = scanContent('src/metrics.js', js);
    const hits = report.findings.filter((f) => f.ruleId === 'OTEL-001');
    assert.ok(hits.length >= 2, JSON.stringify(hits, null, 2));
    assert.equal(report.status, 'fail');
    assert.ok(report.counts.cardinalityRisks >= 2);
  });

  it('OTEL-001: flags high-cardinality labels in Python prometheus_client and OTel meter', () => {
    const py = `
from prometheus_client import Counter
c = Counter('orders_total', 'Orders', labelnames=['status', 'order_id', 'session_id'])
c.labels(status='ok', order_id=order.id, session_id=sid).inc()
`;
    const report = scanContent('app/metrics.py', py);
    const hits = report.findings.filter((f) => f.ruleId === 'OTEL-001');
    assert.ok(hits.length >= 2);
  });

  it('OTEL-001: flags high-cardinality labels in Go prometheus and OTel attributes', () => {
    const go = `
package metrics
import "github.com/prometheus/client_golang/prometheus"
var reqs = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "api_reqs"}, []string{"method", "client_ip", "request_id"})
`;
    const report = scanContent('pkg/metrics.go', go);
    assert.ok(report.findings.some((f) => f.ruleId === 'OTEL-001'));
  });

  it('OTEL-001: flags high-cardinality labels in Java Micrometer and C# TagList', () => {
    const java = `
import io.micrometer.core.instrument.Counter;
Counter.builder("checkout.orders").tag("customer_id", cid).register(registry);
`;
    const cs = `
using System.Diagnostics.Metrics;
counter.Add(1, new KeyValuePair<string, object>("userId", uid));
`;
    assert.ok(scanContent('Checkout.java', java).findings.some((f) => f.ruleId === 'OTEL-001'));
    assert.ok(scanContent('Checkout.cs', cs).findings.some((f) => f.ruleId === 'OTEL-001'));
  });

  it('OTEL-001: flags high-cardinality target_label in Prometheus config', () => {
    const prom = `
scrape_configs:
  - job_name: api
    metric_relabel_configs:
      - source_labels: [__meta_path]
        target_label: user_id
`;
    const report = scanContent('prometheus.yml', prom);
    assert.ok(report.findings.some((f) => f.ruleId === 'OTEL-001'));
  });

  it('OTEL-001: passes clean low-cardinality metric labels (method, status_code, route_template)', () => {
    const clean = `
import { Counter } from 'prom-client';
const httpCounter = new Counter({
  name: 'http_requests_total',
  help: 'HTTP requests',
  labelNames: ['method', 'status_class', 'route_template'],
});
httpCounter.inc({ method: 'GET', status_class: '2xx', route_template: '/orders/:id' });
`;
    const report = scanContent('src/metrics.js', clean);
    assert.equal(report.findings.filter((f) => f.ruleId === 'OTEL-001').length, 0);
  });

  it('OTEL-002: flags dynamic interpolated metric names across JS, Python, Go, Java, and C#', () => {
    const js = 'const c = meter.createCounter(`http_${route}_total`);\n';
    const py = 'c = Counter(f"api_{endpoint}_latency", "latency")\n';
    const go = 'c := prometheus.NewCounter(prometheus.CounterOpts{ Name: fmt.Sprintf("http_%s", route) })\n';
    const java = 'Counter.builder("orders_" + tenant).register(reg);\n';
    const cs = 'meter.CreateCounter<long>($"jobs_{queueName}");\n';

    assert.ok(scanContent('a.js', js).findings.some((f) => f.ruleId === 'OTEL-002'));
    assert.ok(scanContent('a.py', py).findings.some((f) => f.ruleId === 'OTEL-002'));
    assert.ok(scanContent('a.go', go).findings.some((f) => f.ruleId === 'OTEL-002'));
    assert.ok(scanContent('A.java', java).findings.some((f) => f.ruleId === 'OTEL-002'));
    assert.ok(scanContent('A.cs', cs).findings.some((f) => f.ruleId === 'OTEL-002'));
  });

  it('OTEL-002: passes static constant metric names', () => {
    const js = 'const c = meter.createCounter("http.server.requests");\n';
    const report = scanContent('src/m.js', js);
    assert.equal(report.findings.filter((f) => f.ruleId === 'OTEL-002').length, 0);
  });

  it('OTEL-003: flags raw req.url / req.originalUrl / r.URL.Path passed into metric attributes', () => {
    const js = `
import { metrics } from '@opentelemetry/api';
const hist = metrics.getMeter('api').createHistogram('http.duration');
hist.record(durationMs, { route: req.originalUrl, method: req.method });
`;
    const go = `
// prometheus metric
latencyHist.WithLabelValues(r.URL.Path).Observe(elapsed)
`;
    assert.ok(scanContent('srv.js', js).findings.some((f) => f.ruleId === 'OTEL-003'));
    assert.ok(scanContent('srv.go', go).findings.some((f) => f.ruleId === 'OTEL-003'));
  });

  it('OTEL-003: passes parameterized req.route.path in metrics', () => {
    const js = `
import { metrics } from '@opentelemetry/api';
const hist = metrics.getMeter('api').createHistogram('http.duration');
hist.record(durationMs, { route: req.route.path, method: req.method });
`;
    const report = scanContent('srv.js', js);
    assert.equal(report.findings.filter((f) => f.ruleId === 'OTEL-003').length, 0);
  });

  it('OTEL-004: flags explicit histogram bucket array with > 20 buckets and linearBuckets(>20)', () => {
    const buckets25 = Array.from({ length: 25 }, (_, i) => i * 10).join(', ');
    const js = `
import { Histogram } from 'prom-client';
const h1 = new Histogram({ name: 'lat', help: 'h', buckets: [${buckets25}] });
const h2 = new Histogram({ name: 'lat2', help: 'h2', buckets: linearBuckets(0.01, 0.05, 40) });
`;
    const report = scanContent('src/hist.js', js);
    const hits = report.findings.filter((f) => f.ruleId === 'OTEL-004');
    assert.equal(hits.length, 2);
  });

  it('OTEL-004: respects custom maxHistogramBuckets and passes <= 20 buckets', () => {
    const js = `
import { Histogram } from 'prom-client';
const h = new Histogram({ name: 'lat', help: 'h', buckets: [5, 10, 25, 50, 100, 250, 500, 1000] });
`;
    assert.equal(scanContent('src/hist.js', js).findings.filter((f) => f.ruleId === 'OTEL-004').length, 0);
    assert.equal(
      scanContent('src/hist.js', js, { maxHistogramBuckets: 5 }).findings.filter((f) => f.ruleId === 'OTEL-004').length,
      1,
    );
  });
});

describe('OTEL-005 & OTEL-006 OTel Collector Pipeline Rules', () => {
  it('OTEL-005 & OTEL-006: flags collector pipelines missing memory_limiter and batch processors', () => {
    const collector = `
receivers:
  otlp:
    protocols:
      grpc:
processors:
  attributes: {}
exporters:
  otlp:
    endpoint: collector:4317
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [attributes]
      exporters: [otlp]
`;
    const report = scanContent('otel-collector.yaml', collector);
    assert.ok(report.findings.some((f) => f.ruleId === 'OTEL-005'));
    assert.ok(report.findings.some((f) => f.ruleId === 'OTEL-006'));
  });

  it('OTEL-005: flags memory_limiter when NOT first processor in pipeline', () => {
    const collector = `
receivers:
  otlp: {}
processors:
  batch: {}
  memory_limiter: {}
exporters:
  otlp: {}
service:
  pipelines:
    metrics:
      receivers: [otlp]
      processors:
        - batch
        - memory_limiter
      exporters: [otlp]
`;
    const report = scanContent('otel-collector.yml', collector);
    assert.ok(report.findings.some((f) => f.ruleId === 'OTEL-005' && f.message.includes('position 2')));
    assert.equal(report.findings.filter((f) => f.ruleId === 'OTEL-006').length, 0);
  });

  it('OTEL-005 & OTEL-006: passes valid OTel Collector with memory_limiter first and batch present', () => {
    const collector = `
receivers:
  otlp: {}
processors:
  memory_limiter:
    limit_mib: 512
  batch:
    send_batch_size: 1024
exporters:
  otlp: {}
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlp]
    metrics:
      receivers: [otlp]
      processors:
        - memory_limiter
        - batch
      exporters: [otlp]
`;
    const report = scanContent('otel-collector-config.yaml', collector);
    assert.equal(report.findings.length, 0, JSON.stringify(report.findings, null, 2));
  });
});
