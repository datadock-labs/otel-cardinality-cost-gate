import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runAction } from '../bin/action-entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'cli.mjs');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'otel-cli-e2e-'));
}

function runCli(args, cwd = REPO_ROOT) {
  try {
    const stdout = execFileSync(process.execPath, [CLI_PATH, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { code: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      code: err.status ?? 2,
      stdout: err.stdout ? err.stdout.toString('utf8') : '',
      stderr: err.stderr ? err.stderr.toString('utf8') : '',
    };
  }
}

describe('CLI & GitHub Action E2E', () => {
  it('CLI rules --json returns all 14 OTEL rules with exit code 0', () => {
    const res = runCli(['rules', '--json']);
    assert.equal(res.code, 0);
    const rules = JSON.parse(res.stdout);
    assert.equal(rules.length, 14);
    assert.equal(rules[0].id, 'OTEL-001');
  });

  it('CLI scan returns exit 1 on violation, writes SARIF/CSV/JSON, and respects --disable-rules & --fail-on', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(tmp, 'metrics.js'),
        'import { Counter } from "prom-client";\nnew Counter({ name: "req", help: "h", labelNames: ["user_id"] });\n',
      );
      const sarifOut = path.join(tmp, 'out.sarif');
      const csvOut = path.join(tmp, 'out.csv');
      const jsonOut = path.join(tmp, 'out.json');

      const failRes = runCli([
        'scan',
        tmp,
        '--sarif',
        sarifOut,
        '--csv',
        csvOut,
        '--json-file',
        jsonOut,
        '--json',
      ]);
      assert.equal(failRes.code, 1);
      assert.equal(JSON.parse(failRes.stdout).status, 'fail');
      assert.ok(fs.existsSync(sarifOut));
      assert.ok(fs.existsSync(csvOut));
      assert.ok(fs.existsSync(jsonOut));

      const disabledRes = runCli(['scan', tmp, '--disable-rules', 'OTEL-001']);
      assert.equal(disabledRes.code, 0);

      const failOnNone = runCli(['scan', tmp, '--fail-on', 'none']);
      assert.equal(failOnNone.code, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI --strict fails on warnings and returns exit 2 on unknown option', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'server.js'), 'console.log("hello");\n');
      assert.equal(runCli(['scan', tmp]).code, 0);
      assert.equal(runCli(['scan', tmp, '--strict']).code, 1);
      assert.equal(runCli(['--unknown-flag']).code, 2);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('GitHub Action runAction writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, and SARIF/CSV/JSON files', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(tmp, 'otel-collector.yaml'),
        'receivers:\n  otlp: {}\nexporters:\n  otlp: {}\nservice:\n  pipelines:\n    traces:\n      receivers: [otlp]\n      processors: []\n      exporters: [otlp]\n',
      );
      const outputFile = path.join(tmp, 'gh-output.txt');
      const summaryFile = path.join(tmp, 'gh-summary.md');
      const report = runAction({
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile,
        INPUT_PATH: '.',
        'INPUT_FAIL-ON': 'error',
        'INPUT_SARIF-FILE': 'reports/otel.sarif',
        'INPUT_CSV-FILE': 'reports/otel.csv',
        'INPUT_JSON-FILE': 'reports/otel.json',
        'INPUT_WRITE-SUMMARY': 'true',
      });

      assert.equal(report.status, 'fail');
      assert.ok(fs.existsSync(path.join(tmp, 'reports', 'otel.sarif')));
      assert.ok(fs.existsSync(path.join(tmp, 'reports', 'otel.csv')));
      assert.ok(fs.existsSync(path.join(tmp, 'reports', 'otel.json')));

      const ghOut = fs.readFileSync(outputFile, 'utf8');
      assert.ok(ghOut.includes('status=fail'));
      assert.ok(ghOut.includes('sarif-file=reports/otel.sarif'));

      const summary = fs.readFileSync(summaryFile, 'utf8');
      assert.ok(summary.includes('OpenTelemetry Cardinality & Structured Logging Gate'));
      assert.ok(summary.includes('OTEL-005'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
