# Operations Runbook (`OPS.md`)

## Architecture & Guarantees
- **Package:** `@datadock-labs/otel-cardinality-cost-gate` (Node ESM, `>=18`, GitHub Action `runs: using: "node24"`).
- **Dependencies:** Zero runtime and zero dev dependencies (`dependencies: {}`, `devDependencies: {}`).
- **External Binaries:** None required.
- **Network / Data:** Zero outbound network egress (`externalEgress: false`), zero API keys, zero telemetry, zero PII collection (`piiCollected: false`).
- **Privacy Policy:** `https://datadock-labs.github.io/privacy/github-otel-cardinality-cost-gate.html`

## Verification
```bash
npm test
node bin/cli.mjs rules --json
node bin/cli.mjs scan . --json
```

## Release Checklist
1. Confirm `action.yml` specifies `using: "node24"`, `main: "bin/action-entry.mjs"`, `branding` (`bar-chart-2` / `green`), and `description` is `<= 125` characters.
2. Confirm `package.json` has `dependencies: {}` and `devDependencies: {}`.
3. Confirm all repository files are UTF-8 (no BOM) with LF line endings.
4. Run `npm test` — all tests must pass with zero failures across Node 20/24 on Linux and Windows.
5. Tag release (`v1.0.0` and moving major tag `v1`) only after user/orchestrator approval.
