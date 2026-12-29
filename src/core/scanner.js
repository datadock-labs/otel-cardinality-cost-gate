import fs from 'node:fs';
import path from 'node:path';
import {
  getBasename,
  getExtension,
  hasUtf8BomBuffer,
  isBinaryBuffer,
  isIgnoredPath,
  normalizeLineEndings,
  toPosixPath,
} from './utils.js';

const MAX_FILE_BYTES = 2 * 1024 * 1024;

const CODE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.py',
  '.go',
  '.java',
  '.kt',
  '.cs',
]);

const CONFIG_EXTENSIONS = new Set([
  '.yaml',
  '.yml',
  '.json',
  '.properties',
  '.toml',
  '.ini',
]);

export function classifyFile(relPath, content = '') {
  const posix = toPosixPath(relPath).toLowerCase();
  const base = getBasename(posix);
  const ext = getExtension(posix);

  if (
    base === '.datadock-policy.json' ||
    base === 'package.json' ||
    base === 'package-lock.json' ||
    base === 'tsconfig.json' ||
    base === 'action.yml' ||
    base === 'action.yaml' ||
    posix.includes('.github/workflows/')
  ) {
    return 'ignore';
  }

  if (CODE_EXTENSIONS.has(ext)) {
    if (ext === '.py') return 'python';
    if (ext === '.go') return 'go';
    if (ext === '.java' || ext === '.kt') return 'java';
    if (ext === '.cs') return 'csharp';
    return 'js';
  }

  if (base === '.env' || base.startsWith('.env.')) {
    return 'env-config';
  }

  if (ext === '.yaml' || ext === '.yml') {
    const isOtelCollector =
      (base.includes('otel') || base.includes('collector') || /^\s*receivers\s*:/m.test(content)) &&
      /^\s*service\s*:/m.test(content) &&
      /^\s*pipelines\s*:/m.test(content);
    if (isOtelCollector) return 'otel-collector';

    const isPrometheus =
      base.includes('prometheus') ||
      /^\s*scrape_configs\s*:/m.test(content) ||
      /^\s*metric_relabel_configs\s*:/m.test(content);
    if (isPrometheus) return 'prometheus-config';

    return 'config';
  }

  if (CONFIG_EXTENSIONS.has(ext)) {
    return 'config';
  }

  return 'ignore';
}

function readFileEntry(absPath, relPath) {
  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return null;
  }
  if (!stat.isFile()) return null;

  if (stat.size > MAX_FILE_BYTES) {
    return {
      path: toPosixPath(relPath),
      content: '',
      kind: 'ignore',
      isBinary: true,
      hasBom: false,
      size: stat.size,
      skippedLarge: true,
    };
  }

  const buffer = fs.readFileSync(absPath);
  const isBinary = isBinaryBuffer(buffer);
  const hasBom = !isBinary && hasUtf8BomBuffer(buffer);
  const content = isBinary ? '' : normalizeLineEndings(buffer.toString('utf8'));
  return {
    path: toPosixPath(relPath),
    content,
    kind: isBinary ? 'ignore' : classifyFile(relPath, content),
    isBinary,
    hasBom,
    size: buffer.length,
    skippedLarge: false,
  };
}

function walkDirectory(rootDir, currentDir, ignorePaths, files) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const absPath = path.join(currentDir, entry.name);
    const relPath = toPosixPath(path.relative(rootDir, absPath));
    if (!relPath || isIgnoredPath(relPath, ignorePaths)) continue;

    if (entry.isDirectory()) {
      walkDirectory(rootDir, absPath, ignorePaths, files);
    } else if (entry.isFile()) {
      const fileEntry = readFileEntry(absPath, relPath);
      if (fileEntry) files.push(fileEntry);
    }
  }
}

export function scanDirectory(targetPath, config = {}) {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Scan path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  const ignorePaths = config.ignorePaths || [];

  if (stat.isFile()) {
    const entry = readFileEntry(resolved, path.basename(resolved));
    return {
      mode: 'scan',
      rootDir: path.dirname(resolved),
      files: entry ? [entry] : [],
    };
  }

  if (!stat.isDirectory()) {
    throw new Error(`Scan path is neither a file nor a directory: ${resolved}`);
  }

  const files = [];
  walkDirectory(resolved, resolved, ignorePaths, files);

  return {
    mode: 'scan',
    rootDir: resolved,
    files,
  };
}
