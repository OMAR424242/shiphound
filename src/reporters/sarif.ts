import { sanitize } from '../core/sanitize.js';
import type { Finding, Rule, Severity } from '../core/types.js';
import type { ScanReport } from './terminal.js';

type SarifLevel = 'error' | 'warning' | 'note';

const SCHEMA_URL = 'https://json.schemastore.org/sarif-2.1.0.json';

const LEVEL: Record<Severity, SarifLevel> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
};

const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '3.0',
};

const PSEUDO_RULES: ReadonlyArray<{ id: string; level: SarifLevel; description: string }> = [
  { id: 'parse-error', level: 'warning', description: 'File could not be parsed' },
  { id: 'lookup-unverified', level: 'note', description: 'Registry lookup was inconclusive' },
  { id: 'rule-error', level: 'error', description: 'A rule crashed' },
  {
    id: 'scan-incomplete',
    level: 'error',
    description: 'File limit reached; some files were not scanned',
  },
];

/** Strips controls without truncating, and makes lone surrogates encodable (U+FFFD). */
function toUri(file: string): string {
  return sanitize(file, Infinity).toWellFormed().split('/').map(encodeURIComponent).join('/');
}

function messageText(finding: Finding): string {
  const text = sanitize(finding.message);
  return finding.hint === undefined ? text : `${text} Fix: ${sanitize(finding.hint)}`;
}

export function renderSarif(
  report: ScanReport,
  rules: Rule[],
  opts: { repoUrl: string; version: string },
): object {
  const { repoUrl, version } = opts;

  const driverRules = [
    ...rules.map((rule) => ({
      id: rule.id,
      shortDescription: { text: rule.title },
      helpUri: `${repoUrl}#${rule.docs}`,
      defaultConfiguration: { level: LEVEL[rule.defaultSeverity] },
      properties: {
        'security-severity': SECURITY_SEVERITY[rule.defaultSeverity],
        tags: ['security'],
      },
    })),
    ...PSEUDO_RULES.map((rule) => ({
      id: rule.id,
      shortDescription: { text: rule.description },
      helpUri: `${repoUrl}#diagnostics`,
      defaultConfiguration: { level: rule.level },
    })),
  ];
  const indexById = new Map(driverRules.map((rule, index) => [rule.id, index]));
  const pseudoLevel = new Map(PSEUDO_RULES.map((rule) => [rule.id, rule.level]));

  const results = report.findings.map((finding) => {
    const level =
      (finding.diagnostic === true ? pseudoLevel.get(finding.ruleId) : undefined) ??
      LEVEL[finding.severity];
    const ruleIndex = indexById.get(finding.ruleId);
    return {
      ruleId: sanitize(finding.ruleId),
      ...(ruleIndex === undefined ? {} : { ruleIndex }),
      level,
      message: { text: messageText(finding) },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: toUri(finding.file), uriBaseId: '%SRCROOT%' },
            region: { startLine: Math.max(1, finding.line) },
          },
        },
      ],
      partialFingerprints: { 'shiphound/v1': finding.fingerprint },
    };
  });

  return {
    $schema: SCHEMA_URL,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: { name: 'shiphound', version, informationUri: repoUrl, rules: driverRules },
        },
        originalUriBaseIds: { '%SRCROOT%': { uri: 'file:///' } },
        results,
      },
    ],
  };
}
