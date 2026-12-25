// Shared domain types mirroring the Rust API payloads.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type FindingKind = 'observation' | 'suspected_issue' | 'validated_issue'
export type AnalystStatus =
  | 'new'
  | 'confirmed'
  | 'needs_review'
  | 'false_positive'
  | 'accepted_risk'
  | 'fixed'
export type TaskStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
export type SafetyLevel = 'safe' | 'intrusive' | 'exploit'
export type Role = 'admin' | 'scanner' | 'viewer'

export interface User {
  id: string
  email: string
  name: string
  role: Role
  created_at: string
  totp_enabled?: boolean
}

export interface FieldOption {
  value: string
  label: string
}

export interface PresetMeta {
  label?: string
  description?: string
  badge?: string
}

export interface PluginField {
  id: string
  label: string
  type: 'string' | 'text' | 'integer' | 'boolean' | 'select'
  required: boolean
  default?: unknown
  placeholder?: string
  help?: string
  pattern?: string
  message?: string
  options?: FieldOption[]
  min?: number
  max?: number
}

export interface Plugin {
  id: string
  name: string
  version: string
  description: string
  long_description?: string
  category: string
  icon?: string
  difficulty?: string
  tags: string[]
  engine: {
    type: 'cli' | 'native'
    binary?: string
    native?: string
    timeout_seconds: number
  }
  fields: PluginField[]
  presets: Record<string, Record<string, unknown>>
  preset_meta?: Record<string, PresetMeta>
  safety: {
    level: SafetyLevel
    /** Effective requirement: the manifest flag OR the instance-wide
     *  require_consent setting. This is what admission enforces. */
    requires_consent: boolean
    /** The plugin manifest's own flag (informational). */
    manifest_requires_consent?: boolean
    consent_message?: string
    allowed_targets: string[]
    max_concurrent: number
    max_per_hour: number
    capabilities: string[]
  }
  dependencies: { binaries: string[] }
  available: boolean
  missing_binaries: string[]
  enabled: boolean
}

export interface Task {
  id: string
  user_id: string
  plugin_id: string
  plugin_name: string
  target?: string
  status: TaskStatus
  inputs: Record<string, unknown>
  options: Record<string, unknown>
  exit_code?: number
  error?: string
  stats?: {
    findings?: number
    duration_ms?: number
    tool_exit_nonzero?: boolean
  }
  output_truncated: boolean
  workflow_run_id?: string
  workspace_id?: string
  sniper_run_id?: string
  vpn_profile_id?: string
  created_at: string
  started_at?: string
  finished_at?: string
}

export interface FpMemory {
  decided_by: string
  decided_by_email: string
  decided_at: string
  reason?: string | null
}

export interface Finding {
  id: string
  task_id: string
  plugin_id: string
  severity: Severity
  kind: FindingKind
  analyst_status: AnalystStatus
  category: string
  title: string
  description: string
  remediation: string
  proof: string
  url?: string
  metadata: Record<string, unknown>
  created_at: string
  /** FP-memory audit trail (present on GET /findings/:id and triage
   * responses when the finding is remembered as a false positive). */
  fp_memory?: FpMemory
  // --- Sprint 2.1 triage surface ---
  severity_override?: Severity | null
  severity_original?: Severity | null
  risk_level?: Severity | null
  verified?: boolean | null
  triage_reason?: string | null
  triage_by?: string | null
  triage_at?: string | null
  /** v3.0.0 enrichment (all optional; rendered by reports and the UI) */
  cve?: string | null
  cvss_v3?: number | null
  cvss_vector?: string | null
  cwe?: string | null
  owasp?: string | null
  epss_score?: number | null
  epss_percentile?: number | null
  cisa_kev?: boolean
  confidence?: 'certain' | 'uncertain' | null
}

export interface FindingEvidence {
  id: string
  finding_id: string
  evidence_type: 'http_pair' | 'screenshot' | 'command_output' | 'other'
  content: Record<string, unknown>
  content_sha256: string
  created_at: string
}

export interface DashboardSummary {
  tasks: {
    total: number
    running: number
    queued: number
    completed: number
    failed: number
    cancelled: number
  }
  findings: {
    critical: number
    high: number
    medium: number
    low: number
    info: number
    new: number
  }
  plugins: { total: number; available: number; enabled: number; load_issues: number }
  users_total: number
  workflows_total: number
  recent_tasks: Task[]
}

export interface WorkflowStep {
  plugin_id: string
  inputs: Record<string, unknown>
  preset?: string
  label?: string
}

export interface Workflow {
  id: string
  name: string
  description: string
  steps: WorkflowStep[]
  created_by: string
  created_at: string
  updated_at?: string
}

export interface WorkflowRun {
  id: string
  workflow_id: string
  status: TaskStatus
  task_ids: string[]
  error?: string
  created_at: string
  finished_at?: string
}

export interface ApiKey {
  id: string
  name: string
  prefix: string
  created_at: string
  last_used_at?: string
  revoked_at?: string
  expires_at?: string
  scope?: string
}

export interface AuditEntry {
  id: number
  ts: string
  user_id?: string
  plugin_id: string
  target: string
  verdict: string
  layer: string
  pattern: string
  reason: string
}

export interface Workspace {
  id: string
  name: string
  description: string
  created_by: string
  created_at: string
  updated_at?: string
  vpn_profile_id?: string | null
  tasks_total: number
  tasks_active: number
  targets_total: number
}

// --- v3.1.0: VPN profiles + Sniper Auto-Exploiter ---------------------------

export interface VpnProfile {
  id: string
  name: string
  status: 'disconnected' | 'connecting' | 'connected' | 'error'
  last_error?: string
  interface?: string
  connected_at?: string
  created_by: string
  created_at: string
  config_size: number
  openvpn_available: boolean
  config_text?: string
  error?: string
}

export interface SniperRunStep {
  step: number
  label: string
  plugin_id: string
  status: string
  task_id?: string | null
  findings_count?: number
  error?: string
}

export interface SniperRun {
  id: string
  finding_id: string
  workspace_id?: string
  category: string
  target?: string
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
  steps: SniperRunStep[]
  proof?: string
  outcome?: 'proven' | 'not_proven' | 'inconclusive'
  error?: string
  created_by: string
  created_at: string
  finished_at?: string
}

// --- v3.1.2: Attack-Target suites ---------------------------------------------

export type AttackSuite = 'quick' | 'web' | 'full' | 'internal'

export interface AttackTargetResponse {
  suite: AttackSuite
  target_id: string
  target: string
  workspace_id: string
  tasks: { id: string; plugin_id: string; status: string }[]
  skipped: { plugin_id: string; reason: string }[]
}

export interface PersonalWorkspace {
  id: null
  name: 'Personal'
  tasks_total: number
  tasks_active: number
}

export interface WorkspaceList {
  items: Workspace[]
  personal: PersonalWorkspace
}

export type TargetKind = 'hostname' | 'ip_address' | 'url'

export interface ScanTarget {
  id: string
  workspace_id: string
  name: string
  kind: TargetKind
  description: string
  created_by: string
  created_at: string
  scans_total: number
  last_scanned_at?: string
}

export interface ApiErrorShape {
  error: { code: number; message: string }
}

export type ReportFormat =
  | 'md'
  | 'csv'
  | 'html'
  | 'sarif'
  | 'json'
  | 'pdf'
  | 'docx'
  | 'xlsx'

export type ReportJobStatus = 'waiting' | 'in_progress' | 'finished' | 'failed'

export interface ReportJob {
  id: string
  task_id: string
  task_ids?: string[]
  executive?: boolean
  group_by?: 'target' | 'vulnerability' | null
  finding_ids?: string[]
  filters?: Record<string, boolean>
  format: ReportFormat
  severity_filter: string | null
  status: ReportJobStatus
  error: string | null
  file_bytes: number | null
  webhook_url: string | null
  webhook_attempts: number
  created_at: string
  started_at: string | null
  finished_at: string | null
  download_path: string | null
}

export interface ReportJobList {
  items: ReportJob[]
  total: number
  limit: number
  offset: number
}

export interface Schedule {
  id: string
  user_id: string
  workspace_id?: string
  name: string
  plugin_id: string
  inputs: Record<string, unknown>
  preset?: string
  target?: string
  interval_seconds: number
  frequency?: string | null
  anchor_time?: string | null
  tz?: string | null
  enabled: boolean
  next_run_at: string
  last_run_at?: string
  last_task_id?: string
  last_error?: string
  created_at: string
  updated_at?: string
}

export interface ScheduleList {
  items: Schedule[]
  total: number
  limit: number
  offset: number
}

export type AuthProfileMethod = 'cookie' | 'header' | 'form' | 'recorded'

export interface AuthProfile {
  id: string
  workspace_id?: string
  name: string
  method: AuthProfileMethod
  config: Record<string, unknown>
  notes: string
  created_by: string
  created_at: string
  updated_at?: string
}

export interface Wordlist {
  id: string
  workspace_id?: string
  name: string
  source: string
  file_path: string
  word_count: number
  size_bytes: number
  kind: string
  created_by: string
  created_at: string
}

export interface NotificationRule {
  id: string
  workspace_id?: string
  name: string
  rules: Record<string, unknown>
  enabled: boolean
  created_by: string
  created_at: string
  updated_at?: string
}

export interface NotificationLog {
  id: string
  rule_id: string
  task_id?: string
  finding_id?: string
  channel: string
  status: string
  http_status?: number
  error?: string
  payload?: Record<string, unknown>
  sent_at: string
}

export interface Branding {
  id: string
  org_name: string
  has_logo: boolean
  logo_size?: number
  primary_color: string
  accent_color: string
  footer_text: string
  updated_at?: string
  updated_by?: string
}
