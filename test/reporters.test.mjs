import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  scanContent,
} from '../src/index.js';

describe('Reporters (SARIF 2.1.0, RFC 4180 CSV, SHA-256 JSON, Markdown)', () => {
  it('formatSarif produces valid SARIF 2.1.0 with rules, results, and zero-egress metadata', () => {
    const report = scanContent(
      'src/metrics.js',
      'import { Counter } from "prom-client";\nnew Counter({ name: "x", help: "h", labelNames: ["user_id"] });\n',
    );
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs[0].tool.driver.name, 'otel-cardinality-cost-gate');
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].properties.piiCollected, false);
    assert.equal(sarif.runs[0].results.length, 1);
    assert.equal(sarif.runs[0].results[0].ruleId, 'OTEL-001');
    assert.equal(sarif.runs[0].results[0].level, 'error');
  });

  it('formatCsv emits RFC 4180 CRLF lines and neutralizes CWE-1236 spreadsheet formulas', () => {
    const report = {
      findings: [
        {
          severity: 'error',
          ruleId: 'OTEL-001',
          family: 'cardinality',
          file: '=HYPERLINK("http://evil")',
          line: 10,
          message: '+SUM(A1:A2)',
          recommendation: '@cmd',
        },
      ],
    };
    const csv = formatCsv(report);
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.includes(`"'=HYPERLINK(""http://evil"")"`));
    assert.ok(csv.includes(`'+SUM(A1:A2)`));
    assert.ok(csv.includes(`'@cmd`));
  });

  it('formatJson embeds verifiable SHA-256 integrity envelope', () => {
    const report = scanContent('src/server.js', 'console.log("hi");\n');
    const parsed = JSON.parse(formatJson(report));
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    assert.match(parsed.integrity.sha256, /^[a-f0-9]{64}$/);
    const { integrity, ...payload } = parsed;
    const expected = crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    assert.equal(integrity.sha256, expected);
  });

  it('formatMarkdown renders pass/fail summary table with SHA-256 digest and escaped pipes', () => {
    const passReport = scanContent('src/clean.js', 'export const ok = 1;\n');
    const passMd = formatMarkdown(passReport);
    assert.ok(passMd.includes('**PASS**'));
    assert.ok(passMd.includes(passReport.summarySha256));

    const failReport = scanContent(
      'src/bad.js',
      'import { Counter } from "prom-client";\nnew Counter({ name: "a", help: "h", labelNames: ["email"] });\n',
    );
    const failMd = formatMarkdown(failReport);
    assert.ok(failMd.includes('**FAIL**'));
    assert.ok(failMd.includes('`OTEL-001`'));
  });
});
