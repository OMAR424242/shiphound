import type { Config } from './config.js';
import type { Ecosystem, RegistryClient, UnverifiedReason } from '../registry/types.js';

export type Severity = 'critical' | 'high' | 'medium' | 'low';
export interface Location {
  file: string;
  line: number;
} // file: repo-relative, forward slashes
export interface Finding {
  ruleId: string;
  severity: Severity;
  message: string;
  file: string;
  line: number;
  fingerprint: string;
  hint?: string;
  diagnostic?: boolean; // parse-error / lookup-unverified / rule-error / scan-incomplete
}
export type FileKind = 'sql' | 'env' | 'source' | 'manifest' | 'toml' | 'npmrc' | 'text';
export interface ScannedFile {
  path: string;
  absPath: string;
  kind: FileKind;
  text: string;
  tracked: boolean;
}
export type ApiRole = 'anon' | 'authenticated' | 'public';
export interface TableInfo {
  schema: string;
  name: string;
  rlsEnabled: boolean;
  at: Location;
  grantedTo: Set<ApiRole>; // surviving explicit grants after replay
  defaultsRevoked: boolean; // ALTER DEFAULT PRIVILEGES ... REVOKE seen for its schema before CREATE
}
export interface PolicyInfo {
  schema: string;
  table: string;
  name: string;
  command: 'all' | 'select' | 'insert' | 'update' | 'delete';
  roles: string[]; // [] means PUBLIC
  usingTrue: boolean;
  checkTrue: boolean;
  permissive: boolean; // false for AS RESTRICTIVE
  usingSignedInOnly?: boolean; // true for every row once the caller is signed in
  checkSignedInOnly?: boolean;
  usingUserMetadata?: boolean; // reads user_metadata, which users can edit
  checkUserMetadata?: boolean;
  at: Location;
}
export interface ViewInfo extends Pick<TableInfo, 'schema' | 'name' | 'at' | 'grantedTo'> {
  defaultsRevoked: boolean; // neither anon nor authenticated keeps the automatic SELECT grant
  anonRevoked: boolean; // anon does not keep it
  securityInvoker: boolean;
  materialized: boolean;
  reads: string[]; // `${schema}.${name}` of the tables and views in its query
  checksCaller: boolean; // its query looks at who is calling, e.g. auth.uid()
}
export interface FunctionInfo {
  schema: string;
  name: string;
  args: string[]; // input argument types
  at: Location;
  securityDefiner: boolean;
  returns: 'trigger' | 'boolean' | 'other';
  access: 'none' | 'read' | 'write'; // what its body does to tables
  checksCaller: boolean; // looks at who is calling, or takes a secret such as an invite token
  /** 'default' means only older Supabase projects grant it automatically. */
  execute: Record<ApiRole, 'granted' | 'default' | 'revoked'>;
}
export interface BucketInfo {
  id: string;
  public: boolean;
  at: Location;
}
export interface SchemaState {
  tables: Map<string, TableInfo>; // key `${schema}.${name}`
  policies: PolicyInfo[];
  buckets: BucketInfo[];
  views: ViewInfo[];
  functions: FunctionInfo[];
}
export interface SecretCandidate {
  kind: 'code-literal' | 'client-ref' | 'env-literal';
  at: Location;
  redacted: string;
  variable?: string;
  localDemo?: true; // the public key shared by every local Supabase stack
}
export interface Dependency {
  ecosystem: 'npm' | 'pypi';
  name: string;
  spec: string;
  at: Location;
}
export interface ProjectModel {
  root: string;
  schema: SchemaState;
  secrets: SecretCandidate[];
  dependencies: Dependency[];
}

export interface RuleContext {
  config: Config;
  registry: RegistryClient;
}
export interface Rule {
  id: string;
  title: string;
  defaultSeverity: Severity;
  docs: string; // README anchor slug
  check(model: ProjectModel, ctx: RuleContext): Finding[] | Promise<Finding[]>;
}

export interface ScanReport {
  findings: Finding[];
  unverified: Array<{ ecosystem: Ecosystem; name: string; reason: UnverifiedReason }>;
  filesScanned: number;
  configNotes: string[];
}
