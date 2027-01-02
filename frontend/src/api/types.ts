export interface AuthUser {
  username: string
  is_default_password: boolean
  timezone?: string
  version?: string
}

export interface OverviewLicense {
  sku_part_number: string
  product_name: string
  used: number
  total: number
  available: number
  capability_status: string
}

export interface Overview {
  id: string
  checked_at: string | null
  stale: boolean
  retry_at?: string | null
  throttled?: boolean
  indexed?: boolean
  detail_checked_at?: string | null
  field_times?: Record<string, string>
  api_last_error?: string | null
  permission_checked_at?: string | null
  last_known?: {
    total_users?: { value: number; at: string }
    global_admin_count?: { value: number; at: string }
    domain_at?: string
  }
  incomplete: string[]
  default_domain?: string | null
  country_code?: string | null
  total_users?: number | null
  global_admin_count?: number | null
  roles_unknown?: boolean
  pending?: number
  alerts?: number
  first_alert?: string | null
  renewal_days?: number | null
  products?: number
  seats_used?: number
  seats_total?: number
  seats_available?: number
  licenses?: OverviewLicense[]
}

export type ScanKind = 'connection' | 'permissions' | 'summary' | 'sync'
export interface Scan {
  id: string
  kind: ScanKind
  total: number
  done: number
  running: boolean
  cancelled: boolean
  result: { total: number; ok: number; error: number; partial?: number; results: (OrgPermissionCheckResult | Organization)[] } | null
}

export interface Organization {
  default_domain?: string | null
  id: string
  name: string
  cloud_env: 'global' | 'china'
  cloud_env_label: string
  tenant_id: string
  client_id: string
  notes: string
  api_status: 'untested' | 'ok' | 'error'
  api_last_error: string | null
  api_latency_ms: number | null
  api_checked_at: string | null
  permission_status?: 'full' | 'partial' | 'error' | null
  permission_checked_at?: string | null
  created_at: string | null
  updated_at: string | null
}

export interface OrgPermissionItem {
  name: string
  label: string
  required: boolean
  granted: boolean
}

export interface OrgDirectoryRoleItem {
  name: string
  label: string
  required: boolean
  granted: boolean
  matched_role: string | null
  unknown: boolean
}

export interface OrgPermissionCheckResult {
  org_id: string
  org_name: string
  organization: Organization | null
  ok: boolean
  status: 'full' | 'partial' | 'error'
  fully_authorized: boolean
  latency_ms: number | null
  error: string | null
  app_permissions: OrgPermissionItem[]
  directory_roles: OrgDirectoryRoleItem[]
  granted_app_permissions: string[]
  granted_directory_roles: string[]
  directory_roles_unknown: boolean
  directory_roles_error: string | null
  missing_required: string[]
  missing_recommended: string[]
  has_active_core_licenses?: boolean
  active_core_licenses?: OrgPermissionCoreLicense[]
  checked_at: string | null
}

export interface OrgPermissionCoreLicense {
  sku_id: string
  sku_part_number: string
  product_name: string
  capability_status: string
  status_label: string
  total: number
  used: number
  available: number
}

export interface BatchPermissionCheckResult {
  total: number
  ok: number
  full: number
  partial: number
  error: number
  with_active_licenses?: number
  results: OrgPermissionCheckResult[]
}

export interface DomainInfo {
  id: string
  is_verified?: boolean
  is_default: boolean
  is_initial: boolean
}

export interface SkuInfo {
  sku_id: string
  sku_part_number: string
  product_name: string
  is_free_or_viral?: boolean
  total: number
  used: number
  available: number
  enabled: number
  warning: number
  suspended: number
  usage_percent: number
  capability_status: string
  status_label: string
  renewal_date: string | null
  days_until_renewal: number | null
  is_low_stock: boolean
  is_expiring_soon: boolean
  alerts: string[]
}

export interface RoleSummary {
  id: string
  display_name: string
  role_template_id?: string
  member_count?: number
  description?: string
}

export interface TenantSummary {
  overview: Overview
  incomplete: string[]
  organization: Organization | null
  tenant_display_name: string
  country_code: string
  total_users: number | null
  global_admin_count: number | null
  privileged_admin_count: number | null
  active_roles_count: number | null
  roles: RoleSummary[]
  verified_domains: DomainInfo[]
  licenses: SkuInfo[]
  alerts_count: number
  alert_settings: {
    low_threshold: number
    low_percent: number
    expiry_days: number
  }
}

export interface UserRow {
  roles_unknown?: boolean
  licenses_unknown?: boolean
  id: string
  display_name: string
  given_name: string
  surname: string
  user_principal_name: string
  mail: string
  account_enabled: boolean | null
  usage_location: string
  created_at: string | null
  roles: { id: string; display_name: string }[]
  licenses: { inherited?: boolean; source_unknown?: boolean; sku_id: string; product_name: string }[]
}

export interface UserDetail extends UserRow {
  user_type: string
  last_password_change_at: string | null
  roles: { assignment_id?: string; id: string; display_name: string }[]
  licenses: { inherited?: boolean; source_unknown?: boolean; sku_id: string; sku_part_number: string; product_name: string }[]
}

export interface PaginatedResponse<T> {
  incomplete?: boolean
  warning?: string | null
  items: T[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface DeletedUser {
  id: string
  display_name: string
  user_principal_name: string
  mail: string
  deleted_at: string | null
  days_remaining: number | null
}

export type BatchTaskType =
  | 'batch_create_rule'
  | 'batch_create_csv'
  | 'batch_delete'
  | 'batch_reset_password'
  | 'batch_license'
  | 'batch_status'

export type TaskItemFilter = 'all' | 'success' | 'failed' | 'review' | 'closed' | 'pending'
export type TaskOutcome = 'applied' | 'not_applied' | 'closed'
export interface TargetPreview {
  review_token: string
  count: number
  legacy?: boolean
  sample: { id: string; display_name: string; user_principal_name: string }[]
}

export type BatchTaskStatus = 'pending' | 'running' | 'pausing' | 'stopping' | 'paused' | 'completed' | 'cancelled' | 'failed'

export interface BatchTask {
  id: number
  name: string
  org_id: string | null
  org_name: string
  task_type: BatchTaskType
  task_type_label: string
  status: BatchTaskStatus
  status_label: string
  config: Record<string, any>
  total_count: number
  pending_review: number
  confirmed_fail_count: number
  unprocessed_count: number
  in_flight: number
  closed_count: number
  retry_after: number
  retryUntil?: number
  needs_recheck: boolean
  requires_new_task: boolean
  skipped_count?: number
  processed_count: number
  success_count: number
  fail_count: number
  progress_percent: number
  concurrency: number
  eta_seconds: number | null
  rate_per_min: number | null
  last_error: string | null
  created_at: string | null
  started_at: string | null
  completed_at: string | null
}

export interface BatchTaskDetail extends BatchTask {
  failures: { reason: string; count: number }[]
  logs: string[]
  log_truncated: boolean
  item_total: number
  item_page: number
  item_pages: number
  recent_items: {
    in_flight: boolean
    id: number
    seq: number
    target_upn: string
    display_name: string | null
    password: string | null
    status: string
    pending_review: boolean
    message: string | null
    processed_at: string | null
  }[]
}

export interface CsvPreviewRow {
  row_num: number
  display_name: string
  given_name: string
  surname: string
  username: string
  domain: string
  upn: string
  password: string
  auto_password: boolean
  sku_ids: string[]
  usage_location: string
  valid: boolean
  errors: string[]
}

export interface CsvPreviewResult {
  total: number
  valid_count: number
  error_count: number
  rows: CsvPreviewRow[]
}

export interface SkuMappingItem {
  sku_part_number: string
  product_name: string
  is_custom: boolean
  is_builtin?: boolean
  updated_at: string | null
}

export interface AuditLogItem {
  id: number
  timestamp: string | null
  actor: string
  category: string
  action: string
  org_id: string | null
  org_name: string | null
  target: string | null
  detail: string | null
  status: string
  ip_address: string | null
}

export interface OrgMeta {
  domains: DomainInfo[]
  default_domain: string | null
  skus: SkuInfo[]
  roles: RoleSummary[]
  errors: {
    domains?: string
    skus?: string
    roles?: string
  }
}

export interface TestCredentialsResult {
  ok: boolean
  latency_ms: number | null
  error: string | null
}

export type OverviewIndexRow = [
  id: string, checked: number | null, stale: number, users: number | null, alerts: number | null,
  renewal: number | null, pending: number, incomplete: string[], retry: string | null,
]

export interface DashboardData {
  overview: Overview[]
  scans: Scan[]
  metrics: Record<string, number>
  is_default_password: boolean
  org_stats: {
    total: number
    ok: number
    error: number
    untested: number
    china: number
    global: number
  }
  task_stats: {
    pending_review: number
    total: number
    running: number
    paused: number
  }
  error_orgs: Organization[]
  recent_tasks: BatchTask[]
  recent_logs: AuditLogItem[]
}

export interface TurnstileSettings {
  site_key: string
  secret_configured: boolean
}

export type RegistrationPasswordMode = 'auto_generate' | 'user_defined'
export type RegistrationDisplayNameMode = 'hidden' | 'optional' | 'required'
export type RegistrationCampaignStatus =
  | 'active'
  | 'disabled'
  | 'org_missing'
  | 'verification_missing'
  | 'not_started'
  | 'expired'
  | 'exhausted'
export type RegistrationCodeStatus = 'unused' | 'active' | 'exhausted' | 'revoked' | 'expired'

export interface RegistrationCampaign {
  id: string
  slug: string
  name: string
  org_id: string | null
  org_name: string
  org_exists: boolean
  enabled: boolean
  available: boolean
  status_code: RegistrationCampaignStatus
  status_label: string
  status_reason: string
  allowed_domains: string[]
  default_domain: string
  sku_ids: string[]
  check_license_quota: boolean
  usage_location: string
  password_mode: RegistrationPasswordMode
  force_change_password: boolean
  display_name_mode: RegistrationDisplayNameMode
  prefix_min_len: number
  prefix_max_len: number
  reserved_prefixes: string[]
  max_registrations: number | null
  used_count: number
  starts_at: string | null
  expires_at: string | null
  turnstile_enabled: boolean
  public_title: string
  public_description: string
  success_message: string
  total_codes: number
  active_codes: number
  pending_count: number
  success_count: number
  failed_count: number
  created_at: string | null
  updated_at: string | null
}

export interface RegistrationCampaignPayload {
  expected_updated_at?: string | null
  name?: string
  slug?: string
  org_id?: string
  enabled?: boolean
  allowed_domains?: string[]
  default_domain?: string
  sku_ids?: string[]
  check_license_quota?: boolean
  usage_location?: string
  password_mode?: RegistrationPasswordMode
  force_change_password?: boolean
  display_name_mode?: RegistrationDisplayNameMode
  prefix_min_len?: number
  prefix_max_len?: number
  reserved_prefixes?: string[]
  max_registrations?: number | null
  starts_at?: string | null
  expires_at?: string | null
  turnstile_enabled?: boolean
  public_title?: string
  public_description?: string
  success_message?: string
}

export interface RegistrationCode {
  id: number
  version: string
  campaign_id: string
  code: string
  code_type: 'shared' | 'unique'
  code_type_label: string
  max_uses: number | null
  used_count: number
  is_revoked: boolean
  status: RegistrationCodeStatus
  status_label: string
  expires_at: string | null
  batch_note: string
  used_upns: string[]
  created_at: string | null
  last_used_at: string | null
}

export interface RegistrationRecord {
  id: number
  campaign_id: string | null
  campaign_name: string
  code_id: number | null
  code: string
  org_id: string | null
  org_name: string
  user_principal_name: string
  display_name: string
  assigned_sku_ids: string[]
  status: 'success' | 'failed' | 'pending' | 'partial'
  review_step?: string | null
  object_id?: string | null
  next_check?: string | null
  status_label: string
  message: string
  ip_address: string
  created_at: string | null
}

export interface PublicRegisterConfig {
  slug: string
  available: boolean
  status: RegistrationCampaignStatus
  status_message: string
  public_title: string
  public_description: string
  allowed_domains: string[]
  default_domain: string
  password_mode: RegistrationPasswordMode
  force_change_password: boolean
  display_name_mode: RegistrationDisplayNameMode
  prefix_min_len: number
  prefix_max_len: number
  turnstile_enabled: boolean
  turnstile_site_key: string
}

export interface PublicAvailabilityResult {
  available: boolean
  upn: string
  reason: string | null
}

export interface PublicRegisterSubmitResult {
  user_principal_name: string
  display_name: string
  password: string | null
  password_mode: RegistrationPasswordMode
  force_change_password: boolean
  cloud_env: 'global' | 'china'
  login_url: string
  success_message: string
}
