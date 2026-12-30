export interface GuardDiscoveryConfig {
  mode?: 'auto' | 'ollama' | 'docker' | 'custom' | string
  ollama_url?: string
  docker_url?: string
  custom_url?: string
}

export interface GatewayStatus {
  version?: string
  status: string
  active_filters: string[]
  active_filters_count: number
  gateway_id?: string
  ingress_port?: number
  ingress_host?: string
  ingress_url?: string
  guard_tier?: string
  guard_status?: {
    tier?: string
    custom_url?: string
    model?: string
    active?: boolean
  }
  guard_discovery?: GuardDiscoveryConfig
  guard_model?: string
  guard_endpoint?: string
  guard_latency_ms?: number
  hot_reload?: boolean
  allow_stdio?: boolean
  admin_auth_required?: boolean
}

export function isGuardActive(status?: GatewayStatus | null): boolean {
  return status?.guard_tier === 'neural_active' || Boolean(status?.guard_status?.active)
}

export interface SettingMeta {
  key: string
  category: 'limits' | 'timeouts' | 'guard' | 'maintenance' | string
  type?: 'int' | 'float' | 'string' | 'bool'
  data_type?: 'int' | 'float' | 'string' | 'bool'
  label: string
  description: string
  unit?: string
  min?: number
  max?: number
  step?: number
  requires_restart?: boolean
}

export interface SettingItem extends SettingMeta {
  value: any
  is_overridden: boolean
}

export interface SettingsResponse {
  status: string
  categories: string[]
  settings: SettingItem[]
}

export interface SecurityFiltersConfig {
  prefill_block: boolean
  rate_limiting: boolean
  loop_protection: boolean
  schema_validation: boolean
  dlp: boolean
  guard: boolean
  hitl: boolean
}

export function isAdminRole(role?: string): boolean {
  return (role || '').trim().toLowerCase() === 'admin'
}

export interface ApiKeyItem {
  id: string
  name: string
  agent_name?: string
  prefix: string
  key_prefix?: string
  raw_key?: string
  role?: string
  created_at: string
  last_used_at?: string
  revoked?: boolean
}

export interface CreatedApiKey {
  id: string
  name: string
  agent_name?: string
  api_key: string
  raw_key?: string
  key: string
  prefix?: string
  key_prefix?: string
  role?: string
  created_at?: string
}

export interface ProtocolConfig {
  id?: string
  protocol_id?: string
  name?: string
  protocol_name?: string
  description?: string
  type: string // "stdio", "sse", "http"
  command?: string
  args?: string[]
  env?: string[]
  url_or_command?: string
  auth_token?: string
  headers?: Record<string, string>
  allowed_tools?: string[]
}

export interface ToolMetadata {
  name: string
  raw_name?: string
  canonical_name?: string
  protocol_name?: string
  protocol_id?: string
  description?: string
  inputSchema?: Record<string, unknown>
}

export type ToolGovernanceMode =
  | 'autonomous'
  | 'guarded_block'
  | 'guarded_hitl'
  | 'strict_always_hitl'

export interface ToolOverrides {
  enabled_tools?: string[]
}

export interface RateLimitOverride {
  enabled?: boolean
  max_burst: number
  refill_rate: number
}

export interface LoopProtectionOverride {
  enabled: boolean
  max_repeat: number
  window_seconds: number
  exclude_tools?: string[]
}

export type FilterEnforcementMode = 'enforce' | 'audit' | 'off'

export interface SchemaValidationOverride {
  mode: FilterEnforcementMode
}

export interface GuardOverride {
  mode: FilterEnforcementMode
}

export interface AgentConfig {
  agent_id: string
  agent_name: string
  description?: string
  routing_mode: string // "aggregated" | "direct"
  protocols?: ProtocolConfig[]
  enabled_tools?: string[]
  tool_overrides?: ToolOverrides
  tool_governance?: Record<string, ToolGovernanceMode>
  retained_governance?: Record<string, Record<string, ToolGovernanceMode>>
  rate_limit?: RateLimitOverride
  loop_protection?: LoopProtectionOverride
  schema_validation?: SchemaValidationOverride
  guard?: GuardOverride
}

export interface AgentItem {
  name: string
  routing_mode: string
  config: AgentConfig
  tools?: ToolMetadata[]
  effective_tools?: ToolMetadata[]
  status: string
}

export interface ProtocolItem {
  id: string
  protocol_id?: string
  name: string
  protocol_name?: string
  description?: string
  type: string
  command?: string
  args?: string[]
  env?: string[]
  url_or_command?: string
  auth_token?: string
  headers?: Record<string, string>
  allowed_tools?: string[]
  status?: string
  created_at?: string
  updated_at?: string
}

export interface ToolSchemaRecord {
  tool_name: string
  protocol_id?: string
  schema_json: Record<string, unknown> | unknown
  sha256_hash: string
  first_seen_at?: string
  last_seen_at?: string
  is_pinned?: boolean
}

export interface PresetMetadata {
  id: string
  name: string
  description?: string
  category: 'devops' | 'data' | 'web' | 'productivity' | 'memory' | string
  type: string
  command?: string
  args?: string[]
  url?: string
  env_requirements?: string[]
  icon?: string
  doc_url?: string
}

export interface AuditEvent {
  id?: string
  timestamp: string
  trace_id?: string
  method?: string
  event_type: string
  severity: 'DEBUG' | 'INFO' | 'WARN' | 'ERROR' | 'CRITICAL' | 'AUDIT'
  decision?: string
  layer?: string
  action?: string
  agent?: string
  session_id?: string
  client_name?: string
  client_version?: string
  tool_name?: string
  phase?: string
  request_decision?: string
  response_decision?: string
  matched_rule?: string
  audited_rules?: string[]
  latency_ms?: number
  input_size_bytes?: number
  output_size_bytes?: number
  payload_preview?: string
  raw_payload_preview?: string
  original_payload?: string
  original_payload_preview?: string
  original_request?: string
  request?: string
  original_response?: string
  response?: string
  error_message?: string
  details?: Record<string, unknown>
  error?: string
  user_id?: string
  client_ip?: string
  api_key_id?: string
  human_approved?: boolean
  approved_by?: string
  approval_channel?: string
  hash_version?: string
  integrity_hash?: string
}

export type AnalyticsWindow = '1h' | '24h' | '7d'

export interface DroppedEventsStats {
  duckdb: number
  broker: number
  jsonl: number
  total: number
}

export interface AnalyticsSummary {
  enabled: boolean
  window: AnalyticsWindow | string
  generated_at?: string
  total_calls: number
  allowed_count: number
  blocked_count: number
  masked_count: number
  audit_count: number
  error_count: number
  block_rate: number
  p50_latency_ms: number
  p95_latency_ms: number
  p99_latency_ms: number
  top_rules: { rule: string; count: number }[]
  top_tools: { tool_name: string; count: number }[]
  dropped_events: DroppedEventsStats
  guard_latency_ms: number
}

export interface SecurityAuditRecord {
  id: string
  timestamp: string
  trace_id?: string
  session_id?: string
  client_name?: string
  event_type: string
  actor_id: string
  actor_role: string
  client_ip?: string
  resource_type?: string
  resource_id?: string
  action: string
  outcome: string
  reason?: string
  metadata?: Record<string, unknown>
  hash_version?: string
  integrity_hash: string
}

export interface TableIntegrityReport {
  checked: number
  v2_verified: number
  legacy_v1: number
  tampered_count?: number
  tampered_ids?: string[]
}

export interface SegmentVerifyError {
  segment: string
  line?: number
  reason: string
}

export interface AuditVerifyResponse {
  valid: boolean
  duckdb?: {
    valid: boolean
    hmac_enabled: boolean
    tool_audit_logs: TableIntegrityReport
    tool_audit_responses: TableIntegrityReport
    security_audit_logs: TableIntegrityReport
  }
  jsonl?: {
    valid: boolean
    segments_checked: number
    entries_checked: number
    hmac_enabled: boolean
    broken_segments?: SegmentVerifyError[]
  }
}

export interface ReadyzResponse {
  status: string
  draining: boolean
  components: Record<string, unknown>
}

export interface AuditQuerySummary {
  total: number
  allowed: number
  masked: number
  audit: number
  blocked: number
  pending?: number
  avg_latency_ms: number
}

export interface AuditLogsQueryParams {
  limit?: number
  offset?: number
  decision?: string
  agent_name?: string
  tool_name?: string
  trace_id?: string
  session_id?: string
  client_name?: string
  matched_rule?: string
  q?: string
  since?: string
  until?: string
  summary?: boolean
}

export interface SecurityAuditQueryParams {
  limit?: number
  offset?: number
  event_type?: string
  actor_id?: string
  session_id?: string
  client_name?: string
  outcome?: string
  since?: string
  until?: string
}

export interface AuditSessionSummary {
  session_id: string
  agent_name: string
  client_name?: string
  client_version?: string
  first_seen: string
  last_seen: string
  total_calls: number
  allowed_count: number
  masked_count: number
  audit_count: number
  blocked_count: number
  avg_latency_ms: number
}

export interface AuditSessionsQueryParams {
  limit?: number
  offset?: number
  agent_name?: string
  client_name?: string
  q?: string
  since?: string
  until?: string
}

export interface AuditSessionsResponse {
  enabled: boolean
  total: number
  limit: number
  offset: number
  sessions: AuditSessionSummary[]
}

export interface HITLApprovalRequest {
  kind?: 'live' | 'deferred'
  call_id: string
  approval_id?: string
  client_name?: string
  tool_name: string
  arguments: Record<string, unknown>
  risk_score: number
  threat_domain: string
  cwe: string
  matched_rules?: string[]
  matched_cwes?: string[]
  decision_engine: string
  created_at: string
  expires_at: string
}

export type GuardInstallStatus = 'NOT_INSTALLED' | 'INSTALLING' | 'INSTALLED' | 'FAILED'
export type GuardThreatAction = 'hitl' | 'block'

export interface GuardModel {
  id: string
  name: string
  family: string
  paradigm?: 'generative_llm' | 'decision_model'
  parameter_size: string
  ram_required_mb: number
  disk_size_mb: number
  description: string
  recommended_for: string
  benchmark_accuracy: number
  benchmark_fp_rate: number
  benchmark_avg_latency_ms: number
  benchmark_p95_latency_ms: number
  num_layers?: number
  num_kv_heads?: number
  head_dim?: number
  context_window?: number
  install_status: GuardInstallStatus
  is_active: boolean
  default_action: GuardThreatAction
  critical_tools_json: string
  source_url: string
  ollama_source?: string
  docker_image?: string
  endpoint_url?: string
  runtime_type?: 'docker' | 'ollama'
  entrypoint_script?: string
  installed_at?: string
  updated_at: string
}

export interface HostResources {
  total_bytes: number
  available_bytes: number
  used_bytes: number
  swap_total_bytes: number
  swap_used_bytes: number
  cpu_percent: number
  cgroup_limited: boolean
  ollama_rss_bytes: number
}

export interface GuardProcessStatus {
  running: boolean
  model_id?: string
  pid: number
  memory_rss_mb: number
  health_status: 'HEALTHY' | 'DEGRADED' | 'STOPPED' | 'FAILED' | string
  started_at?: string
}

export interface GuardInstallProgress {
  model_id: string
  status: GuardInstallStatus
  step: string
  progress: number
  message?: string
  error?: string
  updated_at: string
}

// DLP & Policy Governance Types
export type DlpAction = 'mask' | 'block' | 'audit' | 'hitl'
export type RuleDirection = 'request' | 'response' | 'both'
export type DlpValidatorCategory = 'core' | 'regional_pii'

export interface DlpValidatorMeta {
  id: string
  label: string
  category: DlpValidatorCategory
  description: string
}

export interface DlpRule {
  id: string
  name: string
  description: string
  category: string
  regex: string
  default_action: DlpAction
  direction?: RuleDirection
  cwe?: string
  severity?: string
  validator?: string
  context_keywords?: string[]
  is_builtin: boolean
  created_at?: string
  updated_at?: string
}

export interface PolicyPack {
  id: string
  name: string
  description: string
  category: string
  rule_ids: string[]
  rules?: DlpRule[]
  is_builtin: boolean
  created_at?: string
  updated_at?: string
}

export interface RuleOverride {
  rule_id: string
  action: DlpAction
  enabled: boolean
}

export interface CustomPattern {
  name: string
  regex: string
  action: DlpAction
  direction?: RuleDirection
  validator?: string
  context_keywords?: string[]
}

export interface ToolExemption {
  request: boolean
  response: boolean
}

export interface AgentDlpConfig {
  agent_name: string
  pack_ids: string[]
  overrides: RuleOverride[]
  custom_patterns: CustomPattern[]
  tool_exemptions?: Record<string, ToolExemption>
  created_at?: string
  updated_at?: string
}

export interface EffectiveRule {
  rule_id: string
  name: string
  description: string
  category: string
  regex: string
  default_action: DlpAction
  resolved_action: DlpAction
  effective_action: DlpAction
  direction?: RuleDirection
  validator?: string
  context_keywords?: string[]
  is_bypassed: boolean
  is_overridden: boolean
  source_pack_ids: string[]
}

export interface CompiledAgentPolicy {
  agent_name: string
  enabled: boolean
  effective_rules: EffectiveRule[]
  custom_patterns: CustomPattern[]
  tool_exemptions: Record<string, ToolExemption>
}

export interface SmartRecommendation {
  pack_id: string
  pack_name: string
  rationale: string
  matched_tools?: string[]
}

export interface RecommendationRequest {
  protocol_types?: string[]
  protocol_names?: string[]
  tool_names?: string[]
  attached_packs?: string[]
}

export interface PolicySimulateRequest {
  payload: string
  rule_ids?: string[]
  pack_ids?: string[]
}

export interface PolicySimulateMatch {
  rule_id: string
  rule_name: string
  category: string
  action: DlpAction
  direction?: RuleDirection
  severity?: string
  cwe?: string
  validator?: string
  match_text: string
  index: number
  end: number
  canonicalized?: boolean
}

export type PolicySimulateVerdict = 'allow' | 'audit' | 'mask' | 'hitl' | 'block'

export interface PolicySimulateResponse {
  status: string
  engine: string
  verdict: PolicySimulateVerdict
  blocked: boolean
  blocking_rule?: string
  requires_hitl: boolean
  hitl_rule?: string
  audited: boolean
  audited_rules?: string[]
  modified: boolean
  masked_rules?: string[]
  masked_text: string
  matches: PolicySimulateMatch[]
  rules_evaluated: number
}

export type ThemeMode = 'system' | 'light' | 'dark'

export interface SecurityAlertEvent {
  type: 'SECURITY_ALERT'
  category: 'block' | 'critical' | 'guard_offline' | string
  title: string
  message: string
  target_fragment: 'audit' | 'guards' | string
  event_id: string
  timestamp: string
  tool_name?: string
  filter_name?: string
  decision?: string
}

// Versioned Tool Source Revisions & Promotion Gate (ARCH-100 / STUDIO-028)
export type RevisionState =
  | 'staged'
  | 'phase_a_audited'
  | 'awaiting_probe_auth'
  | 'ready_for_review'
  | 'active'
  | 'archived'
  | 'rejected'
  | 'revoked'
  | 'failed'

export interface BinaryArtifactEntry {
  relative_path: string
  sha256: string
  size_bytes: number
  format: string
  classification: string
}

export interface ToolSourceRevision {
  tool_source_id: string
  revision_id: string
  seq_num: number
  state: RevisionState
  contract_digest: string
  toolset_digest: string
  protocol_version?: string
  artifact_kind?: string
  package_name?: string
  pinned_version?: string
  artifact_digest?: string
  artifact_dir?: string
  resolved_entrypoint?: string
  binary_inventory?: BinaryArtifactEntry[]
  created_at: string
  promoted_at?: string
  archived_at?: string
  revoked_at?: string
  actor_id?: string
  reason?: string
}

export interface SchemaWideningAlert {
  tool_name: string
  json_path: string
  rule: string
  severity: string
  message: string
}

export interface AnnotationDowngradeAlert {
  tool_name: string
  field: string
  old_value: string
  new_value: string
  severity: string
  message: string
}

export interface ToolContractDiff {
  tool_name: string
  old_digest: string
  new_digest: string
  old_title?: string
  new_title?: string
  old_description?: string
  new_description?: string
  description_diff?: string[]
  output_schema_changed?: boolean
  meta_changed?: boolean
  schema_widenings?: SchemaWideningAlert[]
  annotation_downgrades?: AnnotationDowngradeAlert[]
}

export interface ContractDiff {
  added_tools: string[]
  removed_tools: string[]
  modified_tools: ToolContractDiff[]
  unchanged_count: number
  schema_widenings?: SchemaWideningAlert[]
  annotation_downgrades?: AnnotationDowngradeAlert[]
}

export interface ContractFinding {
  rule_id: string
  category: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' | string
  tool_name: string
  json_path: string
  message: string
  evidence?: string
  decoded_payload?: string
}

export interface RevisionScanReport {
  id: string
  tool_source_id: string
  revision_id: string
  phase: string
  verdict: 'PASSED' | 'PARTIAL_SCAN' | 'BLOCKED_PROMOTION' | 'FAILED' | string
  l2_status: 'PASSED' | 'BLOCKED' | 'L2_SKIPPED_GUARD_OFFLINE' | string
  findings_json?: ContractFinding[] | string
  binary_inventory_json?: BinaryArtifactEntry[] | string
  diff_json?: ContractDiff | string
  scanned_at: string
}

export interface RevisionListResponse {
  tool_source_id: string
  active_revision_id?: string
  status?: string
  pinned_version?: string
  revisions: ToolSourceRevision[]
  warnings?: string[]
}

export interface RevisionDiffResponse {
  tool_source_id: string
  active_revision_id?: string
  target_revision_id: string
  diff: ContractDiff
}

export interface RevisionReportResponse {
  revision: ToolSourceRevision
  reports: RevisionScanReport[]
}

export interface DiscoveryCheckResponse {
  tool_source_id: string
  artifact_kind: string
  current_version?: string
  latest_version?: string
  current_digest?: string
  discovered_digest?: string
  update_available: boolean
  deduplicated: boolean
  cooldown_active?: boolean
  checked_at: string
}

