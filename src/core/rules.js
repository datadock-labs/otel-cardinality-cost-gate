import { RULE_MAP } from './catalog.js';
import { createFinding, isSuppressedAtLine, toPosixPath } from './utils.js';

const HIGH_CARDINALITY_LABELS = Object.freeze([
  'user_id',
  'userid',
  'user.id',
  'request_id',
  'requestid',
  'req_id',
  'trace_id',
  'traceid',
  'span_id',
  'spanid',
  'session_id',
  'sessionid',
  'email',
  'user_email',
  'ip',
  'client_ip',
  'clientip',
  'remote_addr',
  'remote_ip',
  'url',
  'full_path',
  'fullpath',
  'raw_path',
  'raw_url',
  'uuid',
  'guid',
  'order_id',
  'orderid',
  'transaction_id',
  'tx_id',
  'timestamp',
  'created_at',
  'correlation_id',
  'customer_id',
  'account_id',
  'jwt',
  'token',
  'query_string',
]);

const HIGH_CARDINALITY_SET = new Set(HIGH_CARDINALITY_LABELS);

// Built dynamically to avoid self-matching deprecated keys when dogfood-scanning src/
const DEPRECATED_SEMCONV = Object.freeze([
  [['http', 'method'].join('.'), ['http', 'request', 'method'].join('.')],
  [['http', 'status_code'].join('.'), ['http', 'response', 'status_code'].join('.')],
  [['http', 'url'].join('.'), ['url', 'full'].join('.')],
  [['http', 'target'].join('.'), ['url', 'path'].join('.')],
  [['http', 'scheme'].join('.'), ['url', 'scheme'].join('.')],
  [['http', 'host'].join('.'), ['server', 'address'].join('.')],
  [['http', 'user_agent'].join('.'), ['user_agent', 'original'].join('.')],
  [['net', 'peer', 'ip'].join('.'), ['network', 'peer', 'address'].join('.')],
  [['net', 'peer', 'port'].join('.'), ['network', 'peer', 'port'].join('.')],
  [['net', 'host', 'name'].join('.'), ['server', 'address'].join('.')],
  [['net', 'host', 'port'].join('.'), ['server', 'port'].join('.')],
  [['enduser', 'id'].join('.'), ['user', 'id'].join('.')],
  [['db', 'statement'].join('.'), ['db', 'query', 'text'].join('.')],
  [['messaging', 'destination'].join('.'), ['messaging', 'destination', 'name'].join('.')],
  [['deployment', 'environment'].join('.'), ['deployment', 'environment', 'name'].join('.')],
]);

const CODE_KINDS = new Set(['js', 'python', 'go', 'java', 'csharp']);

function isCommentLine(line, kind) {
  const trimmed = line.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) return true;
  if ((kind === 'python' || kind === 'otel-collector' || kind === 'prometheus-config' || kind === 'config' || kind === 'env-config') && trimmed.startsWith('#')) {
    return true;
  }
  return false;
}

function isDevOrTestPath(relPath) {
  const p = toPosixPath(relPath).toLowerCase();
  return (
    /(?:^|\/)(?:dev|development|local|test|tests|__tests__|spec|mocks?|fixtures?|examples?|samples?|staging)\b/.test(p) ||
    /(?:\.|[-_])(?:dev|development|local|test|spec|example|sample)\./.test(p) ||
    p.endsWith('.env.local') ||
    p.endsWith('.env.development') ||
    p.endsWith('.env.example')
  );
}

function isCliOrScriptPath(relPath) {
  const p = toPosixPath(relPath).toLowerCase();
  return (
    /(?:^|\/)(?:bin|cli|scripts|tools|test|tests|__tests__|examples|benchmarks)\//.test(p) ||
    /(?:^|\/)(?:cli|main-cli)\.[a-z]+$/.test(p) ||
    /\.(?:test|spec)\.[a-z]+$/.test(p)
  );
}

function pushFinding(findings, lines, ruleId, relPath, line, message, evidence, extra = {}) {
  if (isSuppressedAtLine(lines, line, ruleId)) return;
  const rule = RULE_MAP.get(ruleId);
  if (!rule) return;
  findings.push(
    createFinding(rule, {
      file: relPath,
      line,
      message,
      evidence,
      ...extra,
    }),
  );
}

function isHighCardinalityName(rawKey) {
  const normalized = String(rawKey || '')
    .trim()
    .replace(/^['"`]|['"`]$/g, '')
    .toLowerCase();
  return HIGH_CARDINALITY_SET.has(normalized);
}

function collectBlockWindow(lines, startIdx, maxLines = 14) {
  const parts = [];
  let depth = 0;
  let sawOpen = false;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + maxLines); i += 1) {
    const line = lines[i];
    parts.push({ lineNo: i + 1, text: line });
    for (let c = 0; c < line.length; c += 1) {
      const ch = line[c];
      if (ch === '(' || ch === '{' || ch === '[') {
        depth += 1;
        sawOpen = true;
      } else if (ch === ')' || ch === '}' || ch === ']') {
        depth -= 1;
      }
    }
    if (sawOpen && depth <= 0) break;
  }
  return parts;
}

// OTEL-001: High-cardinality labels in Prometheus/OTel metrics
function checkHighCardinalityLabels(relPath, content, lines, kind, findings) {
  if (kind === 'prometheus-config' || kind === 'otel-collector') {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (isCommentLine(line, kind)) continue;
      const m = line.match(/\b(?:target_label|key|attribute)\s*:\s*['"]?([A-Za-z0-9_.-]+)['"]?/);
      if (m && isHighCardinalityName(m[1])) {
        pushFinding(
          findings,
          lines,
          'OTEL-001',
          relPath,
          i + 1,
          `High-cardinality metric label '${m[1]}' configured in observability pipeline.`,
          line.trim(),
        );
      }
    }
    return;
  }

  if (!CODE_KINDS.has(kind)) return;

  const metricTriggerRegex =
    /\b(?:labelNames|labelnames|NewCounterVec|NewHistogramVec|NewGaugeVec|NewSummaryVec|createCounter|createHistogram|createUpDownCounter|createObservableGauge|create_counter|create_histogram|create_up_down_counter|Counter\.builder|Histogram\.builder|Timer\.builder|CreateCounter|CreateHistogram|WithAttributes|Attributes\.of|Attributes\.builder|Tags\.of|TagList)\b|\.(?:labels|add|record|inc|dec|observe|set|Add|Record|WithLabelValues|tag|put)\s*\(/;

  const hasMetricContext =
    /\b(?:prom-client|prometheus|opentelemetry|otel|MeterProvider|createCounter|createHistogram|Counter|Histogram|Gauge|labelNames|labelnames|NewCounterVec|NewHistogramVec|metric\.WithAttributes|meter\.|TagList|Micrometer)\b/i.test(
      content,
    );

  if (!hasMetricContext) return;

  const seenLines = new Set();

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    if (!metricTriggerRegex.test(line)) continue;

    // Exclude non-metric .add/.set/.put on plain JS Set/Map when no metric identifier on line
    if (/\.(?:add|set|put)\s*\(/.test(line) && !/(?:counter|histogram|gauge|metric|meter|timer|summary|attributes|attr|tags|labels|otel|prom)/i.test(line)) {
      continue;
    }

    const windowLines = collectBlockWindow(lines, i, 12);
    for (const entry of windowLines) {
      if (isCommentLine(entry.text, kind)) continue;
      const detectedKeys = [];

      // Quoted string labels: 'user_id', "request_id"
      const quotedMatches = entry.text.matchAll(/['"`]([A-Za-z_][A-Za-z0-9_.-]{1,40})['"`]/g);
      for (const qm of quotedMatches) {
        if (isHighCardinalityName(qm[1])) {
          detectedKeys.push(qm[1]);
        }
      }

      // Unquoted object keys or kwargs: { user_id: uid } or labels(user_id=uid)
      const keyMatches = entry.text.matchAll(/(?:^|[{,\s(])([A-Za-z_][A-Za-z0-9_]{1,40})\s*(?::|=)(?!=)/g);
      for (const km of keyMatches) {
        if (isHighCardinalityName(km[1])) {
          detectedKeys.push(km[1]);
        }
      }

      const unique = [...new Set(detectedKeys)];
      if (unique.length > 0 && !seenLines.has(entry.lineNo)) {
        seenLines.add(entry.lineNo);
        pushFinding(
          findings,
          lines,
          'OTEL-001',
          relPath,
          entry.lineNo,
          `High-cardinality unbounded label(s) [${unique.join(', ')}] passed into metric attributes/labels.`,
          entry.text.trim(),
        );
      }
    }
  }
}

// OTEL-002: Dynamic / interpolated metric names
function checkDynamicMetricNames(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const patterns = [
    // JS/TS template literal or concatenation in createCounter / new Counter / createHistogram / createGauge
    /\b(?:createCounter|createHistogram|createUpDownCounter|createObservableGauge|createGauge|create_counter|create_histogram|create_gauge|Int64Counter|Float64Histogram|Int64Histogram|CreateCounter|CreateHistogram|counterBuilder|histogramBuilder)\s*(?:<[^>]+>)?\s*\(\s*(?:`[^`]*\$\{[^`]+`|f['"][^'"]*\{[^'"]+['"]|\$['"][^'"]*\{[^'"]+['"]|['"][^'"]+['"]\s*\+\s*[A-Za-z_]|fmt\.Sprintf\s*\(|String\.format\s*\()/,
    // JS prom-client new Counter({ name: `...${...}` }) or name: 'x_' + route
    /\bname\s*:\s*(?:`[^`]*\$\{[^`]+`|['"][a-z0-9_.:-]+['"]\s*\+\s*[A-Za-z_])/i,
    // Go CounterOpts{ Name: fmt.Sprintf(...) } or Name: "http_" + route
    /\bName\s*:\s*(?:fmt\.Sprintf\s*\(|"[^"]+"\s*\+\s*[A-Za-z_])/,
    // Python Counter(f"http_{route}", ...) or Histogram("req_" + ep)
    /\b(?:Counter|Histogram|Gauge|Summary)\s*\(\s*(?:f['"][^'"]*\{[^'"]+['"]|['"][^'"]+['"]\s*\+\s*[A-Za-z_]|['"][^'"]+['"]\.format\s*\()/,
    // Java Counter.builder("http_" + route)
    /\b(?:Counter|Timer|DistributionSummary|Gauge)\.builder\s*\(\s*(?:"[^"]+"\s*\+\s*[A-Za-z_]|String\.format\s*\()/,
  ];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    for (const re of patterns) {
      if (re.test(line)) {
        // For generic `name:` property, verify metric context within +-4 lines
        if (/^\s*name\s*:/i.test(line)) {
          const ctx = lines.slice(Math.max(0, i - 4), Math.min(lines.length, i + 4)).join('\n');
          if (!/\b(?:Counter|Histogram|Gauge|Summary|prom|metric|meter)\b/i.test(ctx)) {
            continue;
          }
        }
        pushFinding(
          findings,
          lines,
          'OTEL-002',
          relPath,
          i + 1,
          'Dynamic or interpolated metric name detected; unbounded metric names cause billing spikes and backend cardinality limits.',
          line.trim(),
        );
        break;
      }
    }
  }
}

// OTEL-003: Raw HTTP URL / path passed directly as metric label value
function checkRawHttpPathMetricLabel(relPath, content, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;
  if (!/\b(?:prom-client|prometheus|opentelemetry|otel|Counter|Histogram|Gauge|meter|metric|labels|Attributes|TagList)\b/i.test(content)) {
    return;
  }

  const rawPathExpr =
    /\b(?:req\.url|req\.originalUrl|req\.path|request\.url|request\.path|request\.full_path|r\.URL\.Path|r\.RequestURI|request\.getRequestURI\(\)|HttpContext\.Request\.Path|ctx\.request\.url)\b/;
  const metricLineCtx =
    /\b(?:counter|histogram|gauge|metric|meter|labels|WithAttributes|Attributes|TagList|tag|observe|record|inc)\b|\.(?:add|record|observe|inc|set)\s*\(/i;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    const codeOnly = line.replace(/'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"/g, '""');
    if (!rawPathExpr.test(codeOnly)) continue;

    const surrounding = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 2)).join('\n');
    if (metricLineCtx.test(surrounding) && !/\broute\.path\b/.test(codeOnly)) {
      pushFinding(
        findings,
        lines,
        'OTEL-003',
        relPath,
        i + 1,
        'Raw unbounded HTTP path/URL expression passed as metric label value; use a parameterized route template instead.',
        line.trim(),
      );
    }
  }
}

// OTEL-004: Excessive histogram bucket count (> maxHistogramBuckets)
function checkHistogramBuckets(relPath, lines, kind, maxBuckets, findings) {
  if (!CODE_KINDS.has(kind) && kind !== 'otel-collector' && kind !== 'config') return;

  // 1. Check linearBuckets / exponentialBuckets helper calls with 3rd arg count > maxBuckets
  const helperRe = /\b(?:linearBuckets|exponentialBuckets|LinearBuckets|ExponentialBuckets)\s*\([^,]+,[^,]+,\s*(\d+)\s*\)/;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    const hm = line.match(helperRe);
    if (hm) {
      const count = Number(hm[1]);
      if (Number.isFinite(count) && count > maxBuckets) {
        pushFinding(
          findings,
          lines,
          'OTEL-004',
          relPath,
          i + 1,
          `Histogram generator requests ${count} buckets (exceeds max ${maxBuckets}), multiplying active time series.`,
          line.trim(),
        );
      }
    }
  }

  // 2. Explicit bucket boundary arrays across 1 or more lines
  const arrayStartRe =
    /\b(?:buckets|Buckets|ExplicitBucketBoundaries|explicit_bucket_boundaries|explicitBucketBoundaries|boundaries|serviceLevelObjectives)\s*(?::|=|\()\s*(?:\[\]|(?:new\s+double\[\])|\[\]float64)?\s*([[{(])/;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    const m = line.match(arrayStartRe);
    if (!m) continue;

    const openChar = m[1];
    const closeChar = openChar === '[' ? ']' : openChar === '{' ? '}' : ')';
    const startPos = m.index + m[0].length;

    let collected = line.slice(startPos);
    let endIdx = collected.indexOf(closeChar);
    let j = i;
    while (endIdx === -1 && j + 1 < Math.min(lines.length, i + 25)) {
      j += 1;
      collected += ` ${lines[j]}`;
      endIdx = collected.indexOf(closeChar);
    }
    const inner = endIdx !== -1 ? collected.slice(0, endIdx) : collected;
    const numbers = inner
      .split(',')
      .map((s) => s.trim())
      .filter((s) => /^-?\d+(?:\.\d+)?(?:e[+-]?\d+)?$/i.test(s));

    if (numbers.length > maxBuckets) {
      pushFinding(
        findings,
        lines,
        'OTEL-004',
        relPath,
        i + 1,
        `Histogram defines ${numbers.length} explicit buckets (exceeds max ${maxBuckets}), causing time-series explosion.`,
        line.trim(),
      );
    }
  }
}

// OTEL-005 & OTEL-006: OTel Collector YAML pipeline checks
function parseOtelCollectorPipelines(lines) {
  const pipelines = [];
  let inService = false;
  let serviceIndent = -1;
  let inPipelines = false;
  let pipelinesIndent = -1;
  let currentPipeline = null;
  let currentSection = '';
  let sectionIndent = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const noComment = raw.replace(/#.*$/, '');
    if (!noComment.trim()) continue;

    const indent = noComment.match(/^(\s*)/)[1].length;
    const trimmed = noComment.trim();

    if (inService && indent <= serviceIndent) {
      inService = false;
      inPipelines = false;
      currentPipeline = null;
      currentSection = '';
    }

    if (!inService) {
      if (/^service\s*:\s*$/.test(trimmed)) {
        inService = true;
        serviceIndent = indent;
      }
      continue;
    }

    if (inPipelines && indent <= pipelinesIndent) {
      inPipelines = false;
      currentPipeline = null;
      currentSection = '';
    }

    if (!inPipelines) {
      if (/^pipelines\s*:\s*$/.test(trimmed)) {
        inPipelines = true;
        pipelinesIndent = indent;
      }
      continue;
    }

    if (currentPipeline && indent <= currentPipeline.indent) {
      currentPipeline = null;
      currentSection = '';
    }

    if (!currentPipeline) {
      const pm = trimmed.match(/^([A-Za-z0-9_./-]+)\s*:\s*$/);
      if (pm) {
        currentPipeline = {
          name: pm[1],
          line: i + 1,
          indent,
          processors: [],
          processorsLine: i + 1,
          hasProcessorsKey: false,
        };
        pipelines.push(currentPipeline);
      }
      continue;
    }

    if (currentSection && indent <= sectionIndent && !trimmed.startsWith('-')) {
      currentSection = '';
    }

    const secMatch = trimmed.match(/^(receivers|processors|exporters)\s*:\s*(.*)$/);
    if (secMatch) {
      currentSection = secMatch[1];
      sectionIndent = indent;
      if (currentSection === 'processors') {
        currentPipeline.hasProcessorsKey = true;
        currentPipeline.processorsLine = i + 1;
        const inline = secMatch[2].trim();
        if (inline.startsWith('[') && inline.endsWith(']')) {
          const items = inline
            .slice(1, -1)
            .split(',')
            .map((s) => s.trim().replace(/^['"]|['"]$/g, ''))
            .filter(Boolean);
          currentPipeline.processors.push(...items);
        }
      }
      continue;
    }

    if (currentSection === 'processors' && trimmed.startsWith('-')) {
      const item = trimmed.slice(1).trim().replace(/^['"]|['"]$/g, '');
      if (item) currentPipeline.processors.push(item);
    }
  }

  return pipelines;
}

function checkOtelCollector(relPath, lines, kind, findings) {
  if (kind !== 'otel-collector') return;

  const pipelines = parseOtelCollectorPipelines(lines);
  for (const pipe of pipelines) {
    const memIdx = pipe.processors.findIndex((p) => p === 'memory_limiter' || p.startsWith('memory_limiter/'));
    if (memIdx === -1) {
      pushFinding(
        findings,
        lines,
        'OTEL-005',
        relPath,
        pipe.processorsLine,
        `OTel Collector pipeline '${pipe.name}' is missing the 'memory_limiter' processor.`,
        `pipelines.${pipe.name}.processors = [${pipe.processors.join(', ')}]`,
      );
    } else if (memIdx > 0) {
      pushFinding(
        findings,
        lines,
        'OTEL-005',
        relPath,
        pipe.processorsLine,
        `OTel Collector pipeline '${pipe.name}' places 'memory_limiter' at position ${memIdx + 1}; it must be the first processor to prevent OOM crashes.`,
        `pipelines.${pipe.name}.processors = [${pipe.processors.join(', ')}]`,
      );
    }

    const hasBatch = pipe.processors.some((p) => p === 'batch' || p.startsWith('batch/'));
    if (!hasBatch) {
      pushFinding(
        findings,
        lines,
        'OTEL-006',
        relPath,
        pipe.processorsLine,
        `OTel Collector pipeline '${pipe.name}' is missing the 'batch' processor.`,
        `pipelines.${pipe.name}.processors = [${pipe.processors.join(', ')}]`,
      );
    }
  }
}

// OTEL-007: 100% AlwaysOnSampler / 1.0 sampling in production
function checkTraceSampling(relPath, lines, kind, findings) {
  if (isDevOrTestPath(relPath)) return;

  const patterns = [
    /\bnew\s+AlwaysOnSampler\s*\(/,
    /\bAlwaysOnSampler\s*\(\s*\)/,
    /\bAlwaysSample\s*\(\s*\)/,
    /\bSampler\.alwaysOn\s*\(\s*\)/,
    /\bALWAYS_ON\b/,
    /\bOTEL_TRACES_SAMPLER\s*[:=]\s*['"]?always_on['"]?/i,
    /\bOTEL_TRACES_SAMPLER_ARG\s*[:=]\s*['"]?(?:1|1\.0|1\.00)['"]?(?:\s|$|,|;)/i,
    /\b(?:TraceIdRatioBasedSampler|TraceIdRatioBased|TraceIDRatioBased|TraceIdRatioBasedSampler\.create)\s*\(\s*(?:1|1\.0|1\.00)\s*\)/,
    /\b(?:traces_sample_rate|tracesSampleRate|traceSampleRate|sample_rate)\s*[:=]\s*['"]?(?:1|1\.0|1\.00)['"]?(?:\s|$|,|;|\})/,
    /\bsampling_percentage\s*[:=]\s*['"]?100(?:\.0+)?['"]?(?:\s|$|,)/,
  ];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;

    // Respect explicit dev-only guards on same or previous line
    const prev = i > 0 ? lines[i - 1] : '';
    if (/(?:NODE_ENV|APP_ENV|ENVIRONMENT|isDev|isDevelopment)\s*(?:===?|==)\s*['"](?:dev|development|local|test)['"]/i.test(`${prev}\n${line}`)) {
      continue;
    }

    for (const re of patterns) {
      if (re.test(line)) {
        pushFinding(
          findings,
          lines,
          'OTEL-007',
          relPath,
          i + 1,
          '100% (AlwaysOn / 1.0) trace sampling configured in production; switch to ratio or tail-based sampling.',
          line.trim(),
        );
        break;
      }
    }
  }
}

// OTEL-008: debug / trace / verbose log level in production config
function checkDebugLogLevel(relPath, lines, kind, findings) {
  if (isDevOrTestPath(relPath)) return;

  const isConfigLike =
    kind === 'config' || kind === 'env-config' || kind === 'otel-collector';

  const configPatterns = [
    /\bLOG_LEVEL\s*[:=]\s*['"]?(?:debug|trace|verbose|silly)['"]?(?:\s|$|,|;)/i,
    /["']?(?:logLevel|log_level|logging\.level\.root|Default|verbosity)["']?\s*[:=]\s*["']?(?:debug|trace|verbose|silly)["']?(?:\s|$|,|;|\})/i,
    /^\s*level\s*:\s*["']?(?:debug|trace|verbose|silly)["']?\s*$/i,
  ];

  const codePatterns = [
    /\blogging\.basicConfig\s*\([^)]*level\s*=\s*logging\.DEBUG\b/,
    /\b(?:pino|createLogger|winston\.createLogger|bunyan\.createLogger)\s*\(\s*\{[^}]*\blevel\s*:\s*['"](?:debug|trace|verbose|silly)['"]/,
    /\bSetLevel\s*\(\s*(?:logrus\.DebugLevel|logrus\.TraceLevel|zap\.DebugLevel|zerolog\.DebugLevel|slog\.LevelDebug)\s*\)/,
  ];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    const prev = i > 0 ? lines[i - 1] : '';
    if (/(?:NODE_ENV|APP_ENV|ENVIRONMENT|isDev|DEBUG_MODE)\s*(?:===?|==)\s*['"](?:dev|development|local|test)['"]/i.test(`${prev}\n${line}`)) {
      continue;
    }

    const activePatterns = isConfigLike ? configPatterns : codePatterns;
    for (const re of activePatterns) {
      if (re.test(line)) {
        pushFinding(
          findings,
          lines,
          'OTEL-008',
          relPath,
          i + 1,
          'Debug/trace/verbose log level is enabled in production config or logger setup.',
          line.trim(),
        );
        break;
      }
    }
  }
}

// OTEL-009: Deprecated OTel semantic conventions
function checkDeprecatedSemconv(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind) && kind !== 'otel-collector' && kind !== 'config') return;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;

    for (const [deprecatedKey, replacement] of DEPRECATED_SEMCONV) {
      const escaped = deprecatedKey.replace(/\./g, '\\.');
      const re = new RegExp(`(?:['"\`]${escaped}['"\`]|(?:^|\\s)${escaped}\\s*[:=])`);
      if (re.test(line)) {
        // Avoid triggering on deployment.environment.name when checking deployment.environment
        if (deprecatedKey === ['deployment', 'environment'].join('.') && line.includes(['deployment', 'environment', 'name'].join('.'))) {
          continue;
        }
        pushFinding(
          findings,
          lines,
          'OTEL-009',
          relPath,
          i + 1,
          `Deprecated OTel semantic convention '${deprecatedKey}' used; migrate to '${replacement}'.`,
          line.trim(),
        );
      }
    }
  }
}

// OTEL-010: Missing required OTel resource attributes
function checkResourceAttributes(relPath, content, lines, kind, findings) {
  const serviceNameKey = ['service', 'name'].join('.');
  const serviceVersionKey = ['service', 'version'].join('.');
  const deployEnvKey = ['deployment', 'environment', 'name'].join('.');
  const legacyDeployEnvKey = ['deployment', 'environment'].join('.');

  const hasName = (block) =>
    block.includes(serviceNameKey) ||
    /\b(?:ATTR_SERVICE_NAME|SEMRESATTRS_SERVICE_NAME|ResourceAttributes\.SERVICE_NAME|semconv\.ServiceName|AddService|OTEL_SERVICE_NAME)\b/.test(block);
  const hasVersion = (block) =>
    block.includes(serviceVersionKey) ||
    /\b(?:ATTR_SERVICE_VERSION|SEMRESATTRS_SERVICE_VERSION|ResourceAttributes\.SERVICE_VERSION|semconv\.ServiceVersion|serviceVersion)\b/.test(block);
  const hasEnv = (block) =>
    block.includes(deployEnvKey) ||
    block.includes(legacyDeployEnvKey) ||
    /\b(?:ATTR_DEPLOYMENT_ENVIRONMENT|SEMRESATTRS_DEPLOYMENT_ENVIRONMENT|ResourceAttributes\.DEPLOYMENT_ENVIRONMENT|semconv\.DeploymentEnvironment)\b/.test(block);

  if (kind === 'env-config' || kind === 'config' || kind === 'otel-collector') {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (isCommentLine(line, kind)) continue;
      const m = line.match(/\bOTEL_RESOURCE_ATTRIBUTES\s*[:=]\s*['"]?([^'"\n]+)['"]?/);
      if (m) {
        const val = m[1];
        const missing = [];
        if (!hasName(val) && !content.includes('OTEL_SERVICE_NAME')) missing.push(serviceNameKey);
        if (!hasVersion(val)) missing.push(serviceVersionKey);
        if (!hasEnv(val)) missing.push(deployEnvKey);
        if (missing.length > 0) {
          pushFinding(
            findings,
            lines,
            'OTEL-010',
            relPath,
            i + 1,
            `OTEL_RESOURCE_ATTRIBUTES is missing required attribute(s): ${missing.join(', ')}.`,
            line.trim(),
          );
        }
      }
    }
    return;
  }

  if (!CODE_KINDS.has(kind)) return;

  const resourceTrigger =
    /\b(?:new\s+Resource|resourceFromAttributes|Resource\.create|resource\.NewWithAttributes|Resource\.getDefault\(\)\.merge)\s*\(/;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    if (!resourceTrigger.test(line)) continue;

    const block = collectBlockWindow(lines, i, 14)
      .map((entry) => entry.text)
      .join('\n');

    const missing = [];
    if (!hasName(block)) missing.push(serviceNameKey);
    if (!hasVersion(block)) missing.push(serviceVersionKey);
    if (!hasEnv(block)) missing.push(deployEnvKey);

    if (missing.length > 0) {
      pushFinding(
        findings,
        lines,
        'OTEL-010',
        relPath,
        i + 1,
        `OpenTelemetry Resource definition omits required attribute(s): ${missing.join(', ')}.`,
        line.trim(),
      );
    }
  }
}

// OTEL-011: Unstructured stdout logging in production server code
function checkUnstructuredLogging(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;
  if (isCliOrScriptPath(relPath) || isDevOrTestPath(relPath)) return;

  const patternsByKind = {
    js: /\bconsole\.(?:log|debug|info|warn|error)\s*\(/,
    python: /(?:^|[^\w.])print\s*\(/,
    go: /\bfmt\.(?:Println|Printf|Print)\s*\(/,
    java: /\bSystem\.(?:out|err)\.(?:println|print|printf)\s*\(/,
    csharp: /\bConsole\.(?:WriteLine|Write)\s*\(/,
  };

  const re = patternsByKind[kind];
  if (!re) return;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    if (re.test(line)) {
      pushFinding(
        findings,
        lines,
        'OTEL-011',
        relPath,
        i + 1,
        'Unstructured stdout logging detected in production code; replace with a structured JSON logger with trace correlation.',
        line.trim(),
      );
    }
  }
}

// OTEL-012: Logging raw HTTP headers, cookies, authorization, or credentials
function checkSensitiveHeaderLogging(relPath, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const logCallRe =
    /\b(?:logger|log|logging|slog|zap|console|ILogger|_logger)\.(?:info|warn|warning|error|debug|trace|log|Info|Warn|Error|Debug|LogInformation|LogWarning|LogError|LogDebug)\s*\(/i;
  const sensitiveRe =
    /\b(?:req\.headers|request\.headers|req\.cookies|request\.cookies|r\.Header|HttpContext\.Request\.Headers|headers\[['"](?:authorization|cookie|set-cookie|x-api-key)['"]\]|headers\.authorization|headers\.cookie|process\.env\b(?!\.[A-Z0-9_]+))/i;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    if (!logCallRe.test(line)) continue;

    const snippet = lines.slice(i, Math.min(lines.length, i + 4)).join(' ');
    if (sensitiveRe.test(snippet) && !/\bredact/i.test(snippet)) {
      pushFinding(
        findings,
        lines,
        'OTEL-012',
        relPath,
        i + 1,
        'Raw HTTP headers, cookies, authorization token, or full process.env dumped directly to logs.',
        line.trim(),
      );
    }
  }
}

function collectBraceBlockFrom(lines, startIdx, startCharIdx, maxLines = 20) {
  const collected = [];
  let depth = 0;
  let sawOpen = false;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + maxLines); i += 1) {
    const line = lines[i];
    const from = i === startIdx ? Math.max(0, startCharIdx) : 0;
    collected.push(line.slice(from));
    for (let c = from; c < line.length; c += 1) {
      if (line[c] === '{') {
        depth += 1;
        sawOpen = true;
      } else if (line[c] === '}') {
        depth -= 1;
      }
    }
    if (sawOpen && depth <= 0) break;
  }
  return collected.join('\n');
}

// OTEL-013 & OTEL-014: Span lifecycle end() and recordException() inside catch blocks
function checkSpanLifecycle(relPath, content, lines, kind, findings) {
  if (!CODE_KINDS.has(kind)) return;

  const startPatterns = [
    // JS/TS: const span = tracer.startSpan(...)
    /(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[A-Za-z0-9_$.]+\.startSpan\s*\(/,
    // Python: span = tracer.start_span(...) (NOT `with tracer.start_as_current_span`)
    /^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[A-Za-z0-9_.]+\.start_span\s*\(/,
    // Go: ctx, span := tracer.Start(...)
    /,\s*([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*[A-Za-z0-9_.]*(?:tracer|Tracer|otel)[A-Za-z0-9_.]*\.Start\s*\(/,
    // Java: Span span = tracer.spanBuilder(...).startSpan()
    /\bSpan\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^;]+\.startSpan\s*\(/,
    // C#: var activity = source.StartActivity(...) without `using`
    /(?<!using\s+)(?:var|Activity\??)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[A-Za-z0-9_.]+\.StartActivity\s*\(/,
  ];

  const hasAnySpan = /\b(?:startSpan|startActiveSpan|start_span|start_as_current_span|StartActivity|tracer\.Start)\b/.test(content);
  if (!hasAnySpan) return;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;
    if (/\bwith\s+/.test(line) || /\busing\s+/.test(line)) continue;

    let spanVar = '';
    for (const re of startPatterns) {
      const m = line.match(re);
      if (m) {
        spanVar = m[m.length - 1];
        break;
      }
    }
    if (!spanVar) continue;

    // Look ahead up to 45 lines for spanVar.end()/End()/Dispose()
    const endWindow = lines.slice(i + 1, Math.min(lines.length, i + 45)).join('\n');
    const escapedVar = spanVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const endRe = new RegExp(`\\b${escapedVar}\\s*(?:\\?\\.)?\\.(?:end|End|Dispose)\\s*\\(`);
    if (!endRe.test(endWindow)) {
      pushFinding(
        findings,
        lines,
        'OTEL-013',
        relPath,
        i + 1,
        `Manual OpenTelemetry span '${spanVar}' is started without a matching '${spanVar}.end()' / 'End()' cleanup call.`,
        line.trim(),
      );
    }
  }

  // OTEL-014: Catch/except block in span-instrumented function omits recordException / error status
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (isCommentLine(line, kind)) continue;

    const catchMatch = line.match(/\bcatch\s*\(\s*[A-Za-z_][A-Za-z0-9_]*[^)]*\)\s*\{/);
    const isExcept = /^\s*except\b[^:]*:\s*$/.test(line);
    if (!catchMatch && !isExcept) continue;

    // Ensure there is an OTel span started within 25 lines before this catch/except
    const preceding = lines.slice(Math.max(0, i - 25), i).join('\n');
    if (!/\b(?:startSpan|startActiveSpan|start_span|start_as_current_span|StartActivity)\b/.test(preceding)) {
      continue;
    }

    const catchBlock = catchMatch
      ? collectBraceBlockFrom(lines, i, catchMatch.index + catchMatch[0].length - 1, 20)
      : lines.slice(i, Math.min(lines.length, i + 10)).join('\n');

    const hasRecord = /\b(?:recordException|record_exception|RecordError|RecordException)\s*\(/.test(catchBlock);
    const hasErrorStatus = /\b(?:setStatus|set_status|SetStatus)\s*\([^)]*(?:ERROR|Error)/.test(catchBlock);

    if (!hasRecord || !hasErrorStatus) {
      pushFinding(
        findings,
        lines,
        'OTEL-014',
        relPath,
        i + 1,
        'Error handler inside traced span scope omits recordException() and/or SpanStatusCode.ERROR status.',
        line.trim(),
      );
    }
  }
}

export function scanFileRules(relPath, content, kind, config = {}) {
  if (!kind || kind === 'ignore') return [];
  const findings = [];
  const lines = String(content || '').split('\n');
  const maxBuckets = Number(config.maxHistogramBuckets) || 20;

  checkHighCardinalityLabels(relPath, content, lines, kind, findings);
  checkDynamicMetricNames(relPath, lines, kind, findings);
  checkRawHttpPathMetricLabel(relPath, content, lines, kind, findings);
  checkHistogramBuckets(relPath, lines, kind, maxBuckets, findings);
  checkOtelCollector(relPath, lines, kind, findings);
  checkTraceSampling(relPath, lines, kind, findings);
  checkDebugLogLevel(relPath, lines, kind, findings);
  checkDeprecatedSemconv(relPath, lines, kind, findings);
  checkResourceAttributes(relPath, content, lines, kind, findings);
  checkUnstructuredLogging(relPath, lines, kind, findings);
  checkSensitiveHeaderLogging(relPath, lines, kind, findings);
  checkSpanLifecycle(relPath, content, lines, kind, findings);

  return findings;
}
