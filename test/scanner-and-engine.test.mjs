import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ConfigError,
  RULES,
  listRules,
  resolveConfig,
  runPolicyGate,
  scanContent,
  scanDirectory,
} from '../src/index.js';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'otel-gate-test-'));
}

describe('Scanner, Config & Policy Engine', () => {
  it('exposes exactly 14 rules (OTEL-001..OTEL-014) via RULES and listRules()', () => {
    assert.equal(RULES.length, 14);
    assert.equal(RULES[0].id, 'OTEL-001');
    assert.equal(RULES[13].id, 'OTEL-014');
    const card = listRules({ family: 'cardinality' });
    assert.equal(card.total, 4);
    assert.equal(card.externalEgress, false);
  });

  it('scans nested directories, skips binary files and ignored paths', () => {
    const tmp = makeTempDir();
    try {
      fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
      fs.mkdirSync(path.join(tmp, 'ignored-dir'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, 'src', 'metrics.js'),
        'import { Counter } from "prom-client";\nnew Counter({ name: "a", help: "h", labelNames: ["user_id"] });\n',
      );
      fs.writeFileSync(
        path.join(tmp, 'ignored-dir', 'bad.js'),
        'import { Counter } from "prom-client";\nnew Counter({ name: "b", help: "h", labelNames: ["email"] });\n',
      );
      fs.writeFileSync(path.join(tmp, 'src', 'bin.dat'), Buffer.from([0x00, 0x01, 0x02, 0x03]));

      const cfg = resolveConfig({ rootDir: tmp, overrides: { ignorePaths: ['ignored-dir'] } });
      const scan = scanDirectory(tmp, cfg);
      const report = runPolicyGate(scan, cfg);
      assert.equal(report.counts.errors, 1);
      assert.equal(report.findings[0].file, 'src/metrics.js');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('loads .datadock-policy.json and supports disableRules and ruleSeverities overrides', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(tmp, '.datadock-policy.json'),
        JSON.stringify({
          failOn: 'error',
          disableRules: ['OTEL-011'],
          ruleSeverities: { 'OTEL-004': 'error' },
        }),
      );
      const cfg = resolveConfig({ rootDir: tmp });
      assert.deepEqual(cfg.disableRules, ['OTEL-011']);
      assert.equal(cfg.ruleSeverities['OTEL-004'], 'error');

      const buckets25 = Array.from({ length: 25 }, (_, i) => i).join(',');
      const report = scanContent(
        'src/app.js',
        `console.log("hi");\nnew Histogram({ name: "x", help: "h", buckets: [${buckets25}] });\n`,
        cfg,
      );
      assert.equal(report.findings.filter((f) => f.ruleId === 'OTEL-011').length, 0);
      assert.equal(report.findings[0].ruleId, 'OTEL-004');
      assert.equal(report.findings[0].severity, 'error');
      assert.equal(report.status, 'fail');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('throws ConfigError on invalid failOn, invalid maxHistogramBuckets, or missing config file', () => {
    assert.throws(() => resolveConfig({ overrides: { failOn: 'bogus' } }), ConfigError);
    assert.throws(() => resolveConfig({ overrides: { maxHistogramBuckets: 0 } }), ConfigError);
    assert.throws(() => resolveConfig({ configPath: '/nonexistent/missing-policy.json' }), ConfigError);
  });

  it('produces deterministic SHA-256 summary digest across repeated scans', () => {
    const code = 'console.log("hello");\n';
    const r1 = scanContent('src/a.js', code);
    const r2 = scanContent('src/a.js', code);
    assert.match(r1.summarySha256, /^[a-f0-9]{64}$/);
    assert.equal(r1.summarySha256, r2.summarySha256);
  });

  it('supports single-file scan via scanDirectory()', () => {
    const tmp = makeTempDir();
    try {
      const f = path.join(tmp, 'srv.js');
      fs.writeFileSync(f, 'console.log("prod stdout");\n');
      const cfg = resolveConfig({ rootDir: tmp, overrides: { strict: true } });
      const report = runPolicyGate(scanDirectory(f, cfg), cfg);
      assert.equal(report.status, 'fail');
      assert.equal(report.counts.warnings, 1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
