import { escapeCsvCell } from '../core/utils.js';

const HEADERS = [
  'severity',
  'ruleId',
  'family',
  'file',
  'line',
  'message',
  'recommendation',
];

export function formatCsv(report) {
  const rows = [HEADERS.map(escapeCsvCell).join(',')];
  for (const f of report.findings || []) {
    rows.push(
      [
        f.severity || '',
        f.ruleId || '',
        f.family || '',
        f.file || '',
        f.line ?? 1,
        f.message || '',
        f.recommendation || '',
      ]
        .map(escapeCsvCell)
        .join(','),
    );
  }
  // RFC 4180 CRLF line endings
  return `${rows.join('\r\n')}\r\n`;
}
