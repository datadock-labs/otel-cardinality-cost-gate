import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanContent } from '../src/index.js';

describe('OTEL-007..014 Sampling, Logging, SemConv, Resource & Tracing Rules', () => {
  it('OTEL-007: flags AlwaysOnSampler and 1.0 ratio trace sampling in production code/env', () => {
    const js = `
import { AlwaysOnSampler, TraceIdRatioBasedSampler } from '@opentelemetry/sdk-trace-base';
const s1 = new AlwaysOnSampler();
const s2 = new TraceIdRatioBasedSampler(1.0);
`;
    const envProd = 'OTEL_TRACES_SAMPLER=always_on\n';
    assert.equal(scanContent('src/tracing.js', js).findings.filter((f) => f.ruleId === 'OTEL-007').length, 2);
    assert.equal(scanContent('.env.production', envProd).findings.filter((f) => f.ruleId === 'OTEL-007').length, 1);
  });

  it('OTEL-007: skips dev/local configs and passes fractional ratio sampler', () => {
    const devEnv = 'OTEL_TRACES_SAMPLER=always_on\n';
    const prodJs = `
import { ParentBasedSampler, TraceIdRatioBasedSampler } from '@opentelemetry/sdk-trace-base';
export const sampler = new ParentBasedSampler({ root: new TraceIdRatioBasedSampler(0.1) });
`;
    assert.equal(scanContent('.env.development', devEnv).findings.filter((f) => f.ruleId === 'OTEL-007').length, 0);
    assert.equal(scanContent('src/tracing.js', prodJs).findings.filter((f) => f.ruleId === 'OTEL-007').length, 0);
  });

  it('OTEL-008: flags debug/trace/verbose log levels in production configs and logger setup', () => {
    const prodCfg = 'LOG_LEVEL=debug\n';
    const yamlCfg = 'logging:\n  level: verbose\n';
    const pyCode = 'import logging\nlogging.basicConfig(level=logging.DEBUG)\n';
    assert.ok(scanContent('.env.production', prodCfg).findings.some((f) => f.ruleId === 'OTEL-008'));
    assert.ok(scanContent('config/application.yml', yamlCfg).findings.some((f) => f.ruleId === 'OTEL-008'));
    assert.ok(scanContent('app/main.py', pyCode).findings.some((f) => f.ruleId === 'OTEL-008'));
  });

  it('OTEL-008: allows debug level in explicit development config and info level in prod', () => {
    assert.equal(
      scanContent('appsettings.Development.json', '{"Logging": {"Default": "Debug"}}\n').findings.filter((f) => f.ruleId === 'OTEL-008').length,
      0,
    );
    assert.equal(
      scanContent('config/application.yml', 'logging:\n  level: info\n').findings.filter((f) => f.ruleId === 'OTEL-008').length,
      0,
    );
  });

  it('OTEL-009: flags deprecated OTel semantic conventions and recommends stable replacements', () => {
    const js = `
span.setAttributes({
  'http.method': 'POST',
  'http.status_code': 200,
  'net.peer.ip': remoteIp,
  'deployment.environment': 'production',
});
`;
    const report = scanContent('src/httpSpan.js', js);
    const hits = report.findings.filter((f) => f.ruleId === 'OTEL-009');
    assert.equal(hits.length, 4);
    assert.ok(hits.some((h) => h.message.includes('http.request.method')));
    assert.ok(hits.some((h) => h.message.includes('http.response.status_code')));
    assert.ok(hits.some((h) => h.message.includes('network.peer.address')));
    assert.ok(hits.some((h) => h.message.includes('deployment.environment.name')));
  });

  it('OTEL-009: passes stable v1.21+ semantic convention attributes', () => {
    const js = `
span.setAttributes({
  'http.request.method': 'POST',
  'http.response.status_code': 200,
  'network.peer.address': remoteIp,
  'deployment.environment.name': 'production',
});
`;
    const report = scanContent('src/httpSpan.js', js);
    assert.equal(report.findings.filter((f) => f.ruleId === 'OTEL-009').length, 0);
  });

  it('OTEL-010: flags OTel Resource missing service.version and deployment.environment.name', () => {
    const js = `
import { Resource } from '@opentelemetry/resources';
const resource = new Resource({
  'service.name': 'billing-api',
});
`;
    const report = scanContent('src/otel.js', js);
    const hits = report.findings.filter((f) => f.ruleId === 'OTEL-010');
    assert.equal(hits.length, 1);
    assert.ok(hits[0].message.includes('service.version'));
    assert.ok(hits[0].message.includes('deployment.environment.name'));
  });

  it('OTEL-010: flags incomplete OTEL_RESOURCE_ATTRIBUTES and passes complete Resource', () => {
    const env = 'OTEL_RESOURCE_ATTRIBUTES=service.name=checkout\n';
    assert.equal(scanContent('.env.production', env).findings.filter((f) => f.ruleId === 'OTEL-010').length, 1);

    const complete = `
import { resourceFromAttributes } from '@opentelemetry/resources';
const res = resourceFromAttributes({
  'service.name': 'checkout-api',
  'service.version': '2.1.0',
  'deployment.environment.name': 'production',
});
`;
    assert.equal(scanContent('src/otel.js', complete).findings.filter((f) => f.ruleId === 'OTEL-010').length, 0);
  });

  it('OTEL-011: flags console.log, fmt.Println, print(), System.out.println in prod server code', () => {
    assert.ok(scanContent('src/server.js', 'console.log("started");\n').findings.some((f) => f.ruleId === 'OTEL-011'));
    assert.ok(scanContent('app/views.py', 'print("order created")\n').findings.some((f) => f.ruleId === 'OTEL-011'));
    assert.ok(scanContent('cmd/api/handler.go', 'fmt.Println("ok")\n').findings.some((f) => f.ruleId === 'OTEL-011'));
    assert.ok(scanContent('Service.java', 'System.out.println("ok");\n').findings.some((f) => f.ruleId === 'OTEL-011'));
    assert.ok(scanContent('Worker.cs', 'Console.WriteLine("ok");\n').findings.some((f) => f.ruleId === 'OTEL-011'));
  });

  it('OTEL-011: ignores CLI/script paths (bin/, scripts/)', () => {
    assert.equal(scanContent('bin/cli.js', 'console.log("help");\n').findings.filter((f) => f.ruleId === 'OTEL-011').length, 0);
    assert.equal(scanContent('scripts/migrate.py', 'print("done")\n').findings.filter((f) => f.ruleId === 'OTEL-011').length, 0);
  });

  it('OTEL-012: flags logging raw req.headers, req.cookies, authorization, and process.env', () => {
    const js = `
logger.info({ headers: req.headers }, 'incoming request');
logger.warn({ cookies: req.cookies }, 'cookie dump');
logger.error({ env: process.env }, 'crash dump');
`;
    const report = scanContent('src/middleware.js', js);
    const hits = report.findings.filter((f) => f.ruleId === 'OTEL-012');
    assert.equal(hits.length, 3);
  });

  it('OTEL-012: passes safe structured log fields and redacted logging', () => {
    const js = `
logger.info({ method: req.method, envName: process.env.NODE_ENV, redactedHeaders: redactHeaders(req.headers) }, 'ok');
`;
    const report = scanContent('src/middleware.js', js);
    assert.equal(report.findings.filter((f) => f.ruleId === 'OTEL-012').length, 0);
  });

  it('OTEL-013: flags manual span started without end() across JS and Go, passes when properly ended', () => {
    const leakyJs = `
export async function charge(tracer) {
  const span = tracer.startSpan('charge');
  await runCharge();
  return true;
}
`;
    const cleanJs = `
export async function charge(tracer) {
  const span = tracer.startSpan('charge');
  try {
    return await runCharge();
  } finally {
    span.end();
  }
}
`;
    const leakyGo = `
package pay
func charge(ctx context.Context) {
  ctx, span := tracer.Start(ctx, "charge")
  doWork(ctx)
}
`;
    assert.ok(scanContent('src/pay.js', leakyJs).findings.some((f) => f.ruleId === 'OTEL-013'));
    assert.equal(scanContent('src/pay.js', cleanJs).findings.filter((f) => f.ruleId === 'OTEL-013').length, 0);
    assert.ok(scanContent('pay.go', leakyGo).findings.some((f) => f.ruleId === 'OTEL-013'));
  });

  it('OTEL-014: flags catch block inside span missing recordException / error status, passes when present', () => {
    const bad = `
export async function handle(tracer) {
  const span = tracer.startSpan('work');
  try {
    await doWork();
  } catch (err) {
    logger.error({ err }, 'failed');
    throw err;
  } finally {
    span.end();
  }
}
`;
    const good = `
export async function handle(tracer) {
  const span = tracer.startSpan('work');
  try {
    await doWork();
  } catch (err) {
    span.recordException(err);
    span.setStatus({ code: SpanStatusCode.ERROR });
    throw err;
  } finally {
    span.end();
  }
}
`;
    assert.ok(scanContent('src/work.js', bad).findings.some((f) => f.ruleId === 'OTEL-014'));
    assert.equal(scanContent('src/work.js', good).findings.filter((f) => f.ruleId === 'OTEL-014').length, 0);
  });

  it('supports inline datadock-ignore suppression comments', () => {
    const js = `
// datadock-ignore-next-line OTEL-011
console.log('intentional startup banner');
`;
    const report = scanContent('src/server.js', js);
    assert.equal(report.findings.filter((f) => f.ruleId === 'OTEL-011').length, 0);
  });
});
