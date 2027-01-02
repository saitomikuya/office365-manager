import { friendlyError } from '../utils/errors'
import type {
  AuditLogItem,
  AuthUser,
  BatchPermissionCheckResult,
  BatchTask,
  BatchTaskDetail,
  TaskItemFilter,
  TaskOutcome,
  TargetPreview,
  CsvPreviewResult,
  DashboardData,
  DeletedUser,
  DomainInfo,
  Organization,
  OrgMeta,
  Overview,
  OverviewIndexRow,
  Scan,
  ScanKind,
  OrgPermissionCheckResult,
  PaginatedResponse,
  PublicAvailabilityResult,
  PublicRegisterConfig,
  PublicRegisterSubmitResult,
  RegistrationCampaign,
  RegistrationCampaignPayload,
  RegistrationCode,
  RegistrationRecord,
  RoleSummary,
  SkuInfo,
  SkuMappingItem,
  TenantSummary,
  TestCredentialsResult,
  TurnstileSettings,
  UserDetail,
  UserRow,
} from './types'

let inflightCount = 0
const inflightListeners = new Set<(count: number) => void>()

export function subscribeInflight(listener: (count: number) => void): () => void {
  inflightListeners.add(listener)
  listener(inflightCount)
  return () => {
    inflightListeners.delete(listener)
  }
}

function trackInflight(delta: 1 | -1) {
  inflightCount = Math.max(0, inflightCount + delta)
  inflightListeners.forEach((fn) => fn(inflightCount))
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string, public retryAfter = 0) {
    super(message)
    this.status = status
  }
}

export function uncertainWrite(err: unknown) {
  return !(err instanceof ApiError) || err.status === 0 || err.status >= 500 ||
    err.status === 408 || /结果.*(待核实|不确定|未知)|请勿重复|未确认/.test(err.message)
}

// Local to this page. A late 401 must reject its own request without ending
// a session established after the request started.
let authRevision = 0
export function getAuthRevision() {
  return authRevision
}

let onUnauthorized: (() => void) | null = null
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn
  return () => {
    if (onUnauthorized === fn) onUnauthorized = null
  }
}

const cooldowns = new Map<string, number>()
export function retrySeconds(orgId: string) {
  const until = cooldowns.get(orgId) || 0
  if (until <= Date.now()) {
    cooldowns.delete(orgId)
    return 0
  }
  return Math.ceil((until - Date.now()) / 1000)
}

// Translate the server's relative wait once, including when this page is later read from cache.
function withDeadline<T extends BatchTask>(task: T): T {
  return task.retry_after ? { ...task, retryUntil: Date.now() + task.retry_after * 1000 } : task
}

function readDelay(resp: Response) {
  const raw = resp.headers.get('Retry-After')
  if (!raw) return 0
  const delay = /^\d+$/.test(raw) ? Number(raw) : (Date.parse(raw) - Date.now()) / 1000
  return Number.isFinite(delay) ? Math.max(1, Math.ceil(delay)) : 0
}

function isRead(path: string, method?: string) {
  const endpoint = path.split('?')[0]
  return !method || method === 'GET' || /\/(check-availability|badges|preview-delete|preview-targets|preview-csv|credentials|export|test-credentials)$/.test(endpoint)
}

// Transport replays of a single submission retain the same key. Never retry a write on a read timeout.
const writes = new Set<string>()
async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const method = options.method || 'GET'
  if (isRead(path, method)) return send<T>(path, options)
  const key = method + ':' + path
  if (writes.has(key)) throw new ApiError(409, '正在处理，请勿重复提交')
  const operationId = Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, '0')).join('')
  writes.add(key)
  try {
    return await send<T>(path, { ...options, headers: { 'Idempotency-Key': operationId, ...options.headers } })
  } finally {
    writes.delete(key)
  }
}

async function fetchResponse(path: string, options: RequestInit): Promise<Response> {
  const org = path.match(/^\/api\/orgs\/([^/?]+)\/(?:summary|meta|users|deleted-users|domains|roles|skus|check-permissions|test)\b/)?.[1]
  const remaining = org ? retrySeconds(org) : 0
  if (remaining) throw new ApiError(429, '此组织暂缓，约 ' + remaining + ' 秒后可继续。', remaining)
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string> | undefined),
  }
  if (options.body && !(options.body instanceof FormData) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json'
  }

  const revision = authRevision
  let resp: Response
  trackInflight(1)
  try {
    resp = await fetch(path, {
      credentials: 'include',
      ...options,
      headers,
    })
  } catch (err: any) {
    if (err?.name === 'AbortError') throw err
    if (!isRead(path, options.method) && !path.includes('/auth/')) {
      throw new ApiError(0, '连接中断，操作结果待核实。请先刷新查看，勿重复提交。')
    }
    throw new ApiError(0, friendlyError(err?.message || 'NetworkError'))
  } finally {
    trackInflight(-1)
  }

  if (resp.status === 401 && !path.includes('/api/auth/login') && !path.startsWith('/api/public/')) {
    // Finish the small error body even when redirecting. Don't hold up the
    // login screen on a slow or interrupted response stream.
    void resp.text().catch(() => {})
    if (revision === authRevision) {
      authRevision++
      onUnauthorized?.()
    }
    throw new ApiError(401, '未登录或会话已过期，请重新登录')
  }

  if (!resp.ok) {
    let msg = resp.status >= 500 ? '服务暂时无法响应，请稍后重试' : '请求未完成，请检查输入'
    const raw = await resp.text().catch(() => '')
    try {
      const data = JSON.parse(raw)
      const detail = data.detail ?? data.message
      if (typeof detail === 'string') msg = detail
      if (Array.isArray(detail)) msg = '部分字段格式不正确，请检查后重新提交'
    } catch {
      if (raw && !raw.includes('<') && raw.length < 100 && resp.status < 500) msg = raw
    }
    const delay = readDelay(resp)
    if (resp.status === 429 && org && delay) {
      cooldowns.set(org, Math.max(cooldowns.get(org) || 0, Date.now() + delay * 1000))
    }
    throw new ApiError(resp.status, friendlyError(msg), delay)
  }

  return resp
}

async function send<T>(path: string, options: RequestInit): Promise<T> {
  const resp = await fetchResponse(path, options)
  if (resp.status === 204) return {} as T
  try {
    return await resp.json() as T
  } catch (err: any) {
    if (err?.name === 'AbortError') throw err
    if (!isRead(path, options.method) && !path.includes('/auth/')) {
      throw new ApiError(0, '未收到完整结果。请先核实操作是否生效，勿重复提交。')
    }
    throw new ApiError(0, '读取结果不完整，请刷新后重试。')
  }
}

export async function requestText(path: string, options: RequestInit = {}): Promise<string> {
  const resp = await fetchResponse(path, options)
  return resp.text().catch(() => { throw new ApiError(0, '内容未读完，请重新获取。') })
}

export async function downloadFile(path: string, fallbackName: string, extra: RequestInit = {}) {
  const resp = await fetchResponse(path, extra)
  const blob = await resp.blob().catch(() => { throw new ApiError(0, '文件未下载完整，请重新下载。') })
  const disposition = resp.headers.get('Content-Disposition') || ''
  let filename = fallbackName
  const utf8Match = disposition.match(/filename\*\s*=\s*UTF-8''([^;]+)/i)
  if (utf8Match && utf8Match[1]) {
    try {
      filename = decodeURIComponent(utf8Match[1].trim().replace(/^"|"$/g, ''))
    } catch {
      filename = utf8Match[1].trim().replace(/^"|"$/g, '')
    }
  } else {
    const match = disposition.match(/filename="?([^";]+)"?/i)
    if (match && match[1]) filename = match[1]
  }

  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
  return resp.headers
}

export const api = {
  // Auth
  login: async (username: string, password: string) => {
    const user = await request<AuthUser>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    })
    authRevision++
    return user
  },
  logout: () => {
    authRevision++
    return request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' })
  },
  me: () => request<AuthUser>('/api/auth/me'),
  changePassword: (current_password: string, new_password: string, confirm_password: string) =>
    request<{ ok: boolean; is_default_password: boolean }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password, confirm_password }),
    }),

  // Dashboard
  dashboard: async (signal?: AbortSignal): Promise<DashboardData> => {
    const { overview_index, ...data } = await request<DashboardData & { overview_index: OverviewIndexRow[] }>(
      '/api/dashboard?compact=true', { signal },
    )
    for (const [id, checked, stale, users, alerts, renewal, pending, incomplete, retry] of overview_index) {
      data.overview.push({
        id, checked_at: checked ? new Date(checked * 1000).toISOString() : null, stale: !!stale,
        total_users: users, alerts: alerts ?? undefined, renewal_days: renewal, pending, incomplete, retry_at: retry,
        indexed: true,
      })
    }
    return data
  },
  activity: (signal?: AbortSignal) =>
    request<Pick<DashboardData, 'task_stats' | 'recent_tasks'>>('/api/dashboard/activity', { signal }),

  // Organizations
  listOrgs: async (signal?: AbortSignal): Promise<Organization[]> => {
    const { columns, rows } = await request<{ columns: (keyof Organization)[]; rows: unknown[][] }>('/api/orgs/index', { signal })
    return rows.map(row => {
      const org = Object.fromEntries(columns.map((field, i) => [field, row[i]])) as unknown as Organization
      return {
        ...org, cloud_env_label: org.cloud_env === 'china' ? '世纪互联' : '国际版',
        api_checked_at: null, api_last_error: null, updated_at: null, created_at: null,
      }
    })
  },
  createOrg: (body: {
    name: string
    cloud_env: 'global' | 'china'
    tenant_id: string
    client_id: string
    client_secret: string
    notes?: string
    allow_duplicate_tenant?: boolean
  }) => request<Organization>('/api/orgs', { method: 'POST', body: JSON.stringify(body) }),
  updateOrg: (
    orgId: string,
    body: {
      name?: string
      cloud_env?: 'global' | 'china'
      tenant_id?: string
      client_id?: string
      client_secret?: string
      notes?: string
      allow_duplicate_tenant?: boolean
    },
  ) => request<Organization>(`/api/orgs/${orgId}`, { method: 'PUT', body: JSON.stringify(body) }),
  deleteOrg: (orgId: string) => request<{ ok: boolean }>(`/api/orgs/${orgId}`, { method: 'DELETE' }),
  testOrg: (orgId: string) => request<Organization>(`/api/orgs/${orgId}/test`, { method: 'POST' }),
  testAllOrgs: () =>
    request<{ total: number; ok: number; error: number; results: Organization[] }>('/api/orgs/test-all', {
      method: 'POST',
    }),
  checkOrgPermissions: (orgId: string) =>
    request<OrgPermissionCheckResult>(`/api/orgs/${orgId}/check-permissions`, {
      method: 'POST',
    }),
  checkAllOrgsPermissions: () =>
    request<BatchPermissionCheckResult>('/api/orgs/check-permissions-all', {
      method: 'POST',
    }),
  overview: (ids: string[], signal: AbortSignal) =>
    request<{ items: Overview[]; scans: Scan[] }>(`/api/orgs/overview?ids=${ids.join(',')}`, { signal }),
  impact: (orgId: string, signal: AbortSignal) =>
    request<{ campaigns: number; pending: number; tasks: number }>(`/api/orgs/${orgId}/impact`, { signal }),
  startScan: (kind: ScanKind) => request<Scan>(`/api/orgs/scans/${kind}`, { method: 'POST' }),
  scanStatus: (kind: ScanKind, signal: AbortSignal) => request<Scan>(`/api/orgs/scans/${kind}`, { signal }),
  cancelScan: (scan: Scan) => request<Scan>(`/api/orgs/scans/${scan.kind}?run_id=${scan.id}`, { method: 'DELETE' }),
  importOrgs: (file: File, preview = false) => {
    const fd = new FormData()
    fd.append('file', file)
    return request<{ added: number; errors: string[]; names?: string[] }>(preview ? '/api/orgs/import?preview=true' : '/api/orgs/import', { method: 'POST', body: fd })
  },
  getCard: (orgId: string, signal: AbortSignal) =>
    request<{ overview: Overview; organization?: Organization }>('/api/orgs/' + orgId + '/summary?background=true&compact=true', { signal }),
  getOrgSummary: (orgId: string, refresh = false, signal?: AbortSignal, background = false) => {
    const qs = new URLSearchParams()
    if (refresh) qs.set('refresh', 'true')
    if (background) qs.set('background', 'true')
    return request<TenantSummary>(`/api/orgs/${orgId}/summary?${qs}`, { signal })
  },
  getOrgDomains: (orgId: string, refresh = false) =>
    request<{ domains: DomainInfo[]; default_domain: string | null }>(
      `/api/orgs/${orgId}/domains${refresh ? '?refresh=true' : ''}`,
    ),
  getOrgSkus: (orgId: string, refresh = false) =>
    request<SkuInfo[]>(`/api/orgs/${orgId}/skus${refresh ? '?refresh=true' : ''}`),
  getOrgRoles: (orgId: string, activatedOnly = false, refresh = false) => {
    const qs = new URLSearchParams({ activated_only: String(activatedOnly) })
    if (refresh) qs.set('refresh', 'true')
    return request<RoleSummary[]>(`/api/orgs/${orgId}/roles?${qs.toString()}`)
  },
  getOrgMeta: (orgId: string, refresh = false, signal?: AbortSignal) =>
    request<OrgMeta>(`/api/orgs/${orgId}/meta${refresh ? '?refresh=true' : ''}`, { signal }),
  testCredentials: (body: {
    cloud_env: 'global' | 'china'
    tenant_id: string
    client_id: string
    client_secret?: string
    org_id?: string
  }) =>
    request<TestCredentialsResult>('/api/orgs/test-credentials', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  // Users
  userBadges: (orgId: string, ids: string[], refresh: boolean, signal: AbortSignal) =>
    request<{ roles: Record<string, UserRow['roles']>; roles_unknown: boolean; sku_names: Record<string, string> }>(
      '/api/orgs/' + orgId + '/users/badges', { method: 'POST', body: JSON.stringify({ ids, refresh }), signal },
    ),
  listUsers: (
    orgId: string,
    params: {
      search?: string
      role_id?: string
      domain?: string
      account_enabled?: string
      page?: number
      page_size?: number
      refresh?: boolean
      expanded?: boolean
    },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    qs.set('defer_badges', 'true')
    qs.set('expanded', String(!!params.expanded))
    if (params.search) qs.set('search', params.search)
    if (params.role_id) qs.set('role_id', params.role_id)
    if (params.domain) qs.set('domain', params.domain)
    if (params.account_enabled === 'true' || params.account_enabled === 'false') {
      qs.set('account_enabled', params.account_enabled)
    }
    if (params.refresh) qs.set('refresh', 'true')
    qs.set('page', String(params.page || 1))
    qs.set('page_size', String(params.page_size || 50))
    return request<PaginatedResponse<UserRow>>(`/api/orgs/${orgId}/users?${qs.toString()}`, { signal })
  },
  verifyUsers: (orgId: string, ids: string[], signal?: AbortSignal) =>
    request<UserRow[]>(`/api/orgs/${orgId}/users/verify?ids=${encodeURIComponent(ids.join(','))}`, { signal }),
  createUser: (orgId: string, body: Record<string, any>) =>
    request<{ id: string; user_principal_name: string; password: string; usage_location: string; warnings: string[]; license_status: string; role_status: string; status: string }>(
      `/api/orgs/${orgId}/users`,
      { method: 'POST', body: JSON.stringify(body) },
    ),
  getUserDetail: (orgId: string, userId: string) => request<UserDetail>(`/api/orgs/${orgId}/users/${userId}`),
  updateUser: (
    orgId: string,
    userId: string,
    body: {
      display_name?: string
      given_name?: string
      surname?: string
      usage_location?: string
      account_enabled?: boolean
      new_password?: string
      force_change_password?: boolean
      target_upn?: string
      original?: Record<string, string | boolean>
    },
  ) =>
    request<{ updated: boolean }>(`/api/orgs/${orgId}/users/${userId}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),
  updateUserLicenses: (orgId: string, userId: string, target_sku_ids: string[], original_sku_ids?: string[]) =>
    request<{ added: string[]; removed: string[] }>(`/api/orgs/${orgId}/users/${userId}/licenses`, {
      method: 'PUT',
      body: JSON.stringify({ target_sku_ids, original_sku_ids }),
    }),
  updateUserRoles: (orgId: string, userId: string, role_definition_ids: string[], original_role_ids?: string[]) =>
    request<{ added: string[]; removed: string[] }>(`/api/orgs/${orgId}/users/${userId}/roles`, {
      method: 'PUT',
      body: JSON.stringify({ role_definition_ids, original_role_ids }),
    }),
  revokeUserSessions: (orgId: string, userId: string) =>
    request<{ revoked: boolean }>(`/api/orgs/${orgId}/users/${userId}/revoke-sessions`, { method: 'POST' }),
  deleteUser: (orgId: string, userId: string) =>
    request<{ deleted: boolean }>(`/api/orgs/${orgId}/users/${userId}`, { method: 'DELETE' }),
  quickBatchUsers: (
    orgId: string,
    body: { user_ids: string[]; action: string; sku_ids?: string[]; revoke_sessions?: boolean },
  ) =>
    request<{ total: number; success: number; fail: number; pending: number; results: any[] }>(
      `/api/orgs/${orgId}/users/quick-batch`,
      { method: 'POST', body: JSON.stringify(body) },
    ),

  // Recycle Bin
  listDeletedUsers: (orgId: string, signal?: AbortSignal, refresh = false) =>
    request<DeletedUser[]>(`/api/orgs/${orgId}/deleted-users${refresh ? '?refresh=true' : ''}`, { signal }),
  restoreDeletedUser: (orgId: string, userId: string) =>
    request<{ restored: boolean }>(`/api/orgs/${orgId}/deleted-users/${userId}/restore`, { method: 'POST' }),
  permanentDeleteUser: (orgId: string, userId: string) =>
    request<{ deleted: boolean }>(`/api/orgs/${orgId}/deleted-users/${userId}`, { method: 'DELETE' }),
  batchDeletedUsers: (orgId: string, user_ids: string[], action: 'restore' | 'permanent_delete') =>
    request<{ total: number; success: number; fail: number; pending: number; results?: { id: string; success: boolean; message?: string; pending?: boolean }[] }>(
      `/api/orgs/${orgId}/deleted-users/batch`,
      {
        method: 'POST',
        body: JSON.stringify({ user_ids, action }),
      },
    ),

  // Tasks
  listTasks: (
    params: { page: number; org_id?: string; status?: string; task_type?: string; search?: string },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    if (params?.org_id) qs.set('org_id', params.org_id)
    if (params?.status) qs.set('status', params.status)
    qs.set('page', String(params.page))
    qs.set('limit', '25')
    if (params?.task_type) qs.set('task_type', params.task_type)
    if (params?.search) qs.set('search', params.search)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<PaginatedResponse<BatchTask>>(`/api/tasks${suffix}`, { signal })
      .then(data => ({ ...data, items: data.items.map(t => withDeadline(t)) }))
  },
  getDeletionTargets: (id: number, retry: boolean, signal: AbortSignal) =>
    request<string[]>('/api/tasks/' + id + '/deletion-targets?retry=' + retry, { signal }),
  getTaskDetail: (
    taskId: number,
    signal?: AbortSignal,
    filter: TaskItemFilter = 'all',
    page = 1,
  ) => {
    const qs = new URLSearchParams({ item_page: String(page), item_limit: '100' })
    if (filter !== 'all') qs.set('item_status', filter === 'failed' ? 'retryable' : filter)
    return request<BatchTaskDetail>(`/api/tasks/${taskId}?${qs.toString()}`, { signal }).then(t => withDeadline(t))
  },
  createTask: (body: Record<string, any>) =>
    request<BatchTask>('/api/tasks', { method: 'POST', body: JSON.stringify(body) }),
  updateTask: (taskId: number, body: Record<string, any>) =>
    request<BatchTask>(`/api/tasks/${taskId}`, { method: 'PUT', body: JSON.stringify(body) }),
  startTask: (taskId: number) => request<{ ok: boolean }>(`/api/tasks/${taskId}/start`, { method: 'POST' }),
  pauseTask: (taskId: number) => request<{ ok: boolean }>(`/api/tasks/${taskId}/pause`, { method: 'POST' }),
  resumeTask: (taskId: number) => request<{ ok: boolean }>(`/api/tasks/${taskId}/resume`, { method: 'POST' }),
  cancelTask: (taskId: number) => request<{ ok: boolean }>(`/api/tasks/${taskId}/cancel`, { method: 'POST' }),
  retryFailedTask: (taskId: number) =>
    request<{ ok: boolean; retried: number }>(`/api/tasks/${taskId}/retry-failed`, { method: 'POST' }),
  deleteTask: (taskId: number) => request<{ ok: boolean }>(`/api/tasks/${taskId}`, { method: 'DELETE' }),
  previewCsv: (file: File, defaultDomain: string, defaultSkuIds: string[]) => {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('default_domain', defaultDomain)
    fd.append('default_sku_ids', defaultSkuIds.join(','))
    return request<CsvPreviewResult>('/api/tasks/preview-csv', { method: 'POST', body: fd })
  },
  previewTargets: (org_id: string, upn_text: string, expected_ids?: Record<string, string>) =>
    request<TargetPreview>('/api/tasks/preview-targets', {
      method: 'POST', body: JSON.stringify({ org_id, upn_text, expected_ids }),
    }),
  previewDelete: (org_id: string, exclude_upns: string[], upn_text?: string, expected_ids?: Record<string, string>) =>
    request<TargetPreview>('/api/tasks/preview-delete', {
      method: 'POST', body: JSON.stringify({ org_id, exclude_upns, upn_text, expected_ids }),
    }),
  recheckTask: (id: number, signal?: AbortSignal) =>
    request<TargetPreview>(`/api/tasks/${id}/recheck`, { method: 'POST', body: '{}', signal }),
  confirmTargets: (id: number, review_token: string) =>
    request<{ ok: boolean }>(`/api/tasks/${id}/recheck`, { method: 'POST', body: JSON.stringify({ review_token }) }),
  checkTaskItem: (id: number, item: number, signal: AbortSignal) =>
    request<{ message: string; can_apply: boolean; can_retry: boolean }>(`/api/tasks/${id}/items/${item}/check`, { signal }),
  resolveTaskItem: (id: number, item: number, outcome: TaskOutcome, note: string) =>
    request<{ ok: boolean }>(`/api/tasks/${id}/items/${item}/resolve`, {
      method: 'POST', body: JSON.stringify({ outcome, note }),
    }),

  // Settings, SKUs, Audit
  getSettings: () => request<Record<string, string>>('/api/settings'),
  updateSettings: (settings: Record<string, string>) =>
    request<Record<string, string>>('/api/settings', { method: 'PUT', body: JSON.stringify({ settings }) }),
  getTurnstileSettings: () => request<TurnstileSettings>('/api/settings/turnstile'),
  updateTurnstileSettings: (body: { site_key: string; secret_key?: string; clear_secret?: boolean }) =>
    request<TurnstileSettings>('/api/settings/turnstile', { method: 'PUT', body: JSON.stringify(body) }),
  selfRegister: {
    listCampaigns: (signal?: AbortSignal) =>
      request<RegistrationCampaign[]>('/api/self-register/campaigns', { signal }),
    createCampaign: (body: RegistrationCampaignPayload) =>
      request<RegistrationCampaign>('/api/self-register/campaigns', { method: 'POST', body: JSON.stringify(body) }),
    updateCampaign: (campaignId: string, body: RegistrationCampaignPayload) =>
      request<RegistrationCampaign>(`/api/self-register/campaigns/${campaignId}`, {
        method: 'PUT',
        body: JSON.stringify(body),
      }),
    cloneCampaign: (campaignId: string) =>
      request<RegistrationCampaign>(`/api/self-register/campaigns/${campaignId}/clone`, { method: 'POST' }),
    deleteCampaign: (campaignId: string) =>
      request<{ ok: boolean }>(`/api/self-register/campaigns/${campaignId}`, { method: 'DELETE' }),
    listCodes: (
      campaignId: string,
      params: { status?: string; code_type?: string; search?: string; page?: number; page_size?: number },
      signal?: AbortSignal,
    ) => {
      const qs = new URLSearchParams()
      if (params.status) qs.set('status', params.status)
      if (params.code_type) qs.set('code_type', params.code_type)
      if (params.search) qs.set('search', params.search)
      qs.set('page', String(params.page || 1))
      qs.set('page_size', String(params.page_size || 50))
      return request<PaginatedResponse<RegistrationCode>>(
        `/api/self-register/campaigns/${campaignId}/codes?${qs.toString()}`,
        { signal },
      )
    },
    createSharedCode: (
      campaignId: string,
      body: { code: string; max_uses?: number | null; expires_at?: string | null; batch_note?: string },
    ) =>
      request<RegistrationCode>(`/api/self-register/campaigns/${campaignId}/codes/shared`, {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    updateCode: (
      campaignId: string,
      codeId: number,
      body: {
        add_uses?: number
        max_uses?: number | null
        clear_max_uses?: boolean
        expires_at?: string | null
        clear_expires_at?: boolean
        batch_note?: string
        version?: string
      },
    ) =>
      request<RegistrationCode>(`/api/self-register/campaigns/${campaignId}/codes/${codeId}`, {
        method: 'PATCH',
        body: JSON.stringify(body),
      }),
    batchGenerateCodes: (
      campaignId: string,
      body: {
        count: number
        prefix?: string
        code_length?: number
        max_uses?: number
        expires_at?: string | null
        batch_note?: string
      },
    ) =>
      request<{ created: number; codes: string[] }>(`/api/self-register/campaigns/${campaignId}/codes/batch`, {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    revokeCodes: (campaignId: string, code_ids: number[], versions: Record<number, string>, revoked = true) =>
      request<{ ok: boolean; updated: number }>(`/api/self-register/campaigns/${campaignId}/codes/revoke`, {
        method: 'POST',
        body: JSON.stringify({ code_ids, versions, revoked }),
      }),
    deleteCodes: (campaignId: string, code_ids: number[], versions: Record<number, string>) =>
      request<{ ok: boolean; deleted: number }>(`/api/self-register/campaigns/${campaignId}/codes/delete`, {
        method: 'POST',
        body: JSON.stringify({ code_ids, versions }),
      }),
    review: (id: number, action: 'check' | 'repair' | 'release' | 'confirm', confirmation = '', object_id = '') =>
      request<{ status: string; message: string }>(`/api/self-register/records/${id}/review`, {
        method: 'POST', body: JSON.stringify({ action, confirmation, object_id }),
      }),
    listRecords: (
      params: { campaign_id?: string; status?: string; search?: string; page?: number; page_size?: number },
      signal?: AbortSignal,
    ) => {
      const qs = new URLSearchParams()
      if (params.campaign_id) qs.set('campaign_id', params.campaign_id)
      if (params.status) qs.set('status', params.status)
      if (params.search) qs.set('search', params.search)
      qs.set('page', String(params.page || 1))
      qs.set('page_size', String(params.page_size || 50))
      return request<PaginatedResponse<RegistrationRecord>>(`/api/self-register/records?${qs.toString()}`, {
        signal,
      })
    },
  },
  publicRegister: {
    getConfig: (slug: string, signal?: AbortSignal) =>
      request<PublicRegisterConfig>(`/api/public/register/${encodeURIComponent(slug)}`, { signal }),
    checkAvailability: (slug: string, body: { code: string; prefix: string; domain: string }) =>
      request<PublicAvailabilityResult>(
        `/api/public/register/${encodeURIComponent(slug)}/check-availability`,
        { method: 'POST', body: JSON.stringify(body) },
      ),
    submit: (
      slug: string,
      body: {
        code: string
        prefix: string
        domain: string
        display_name?: string
        password?: string
        turnstile_token?: string
      },
    ) =>
      request<PublicRegisterSubmitResult>(`/api/public/register/${encodeURIComponent(slug)}/submit`, {
        method: 'POST',
        body: JSON.stringify(body),
      }),
  },
  listSkuMappings: (
    params: { search?: string; custom_only?: boolean; page?: number; page_size?: number },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    if (params.search) qs.set('search', params.search)
    if (params.custom_only) qs.set('custom_only', 'true')
    qs.set('page', String(params.page || 1))
    qs.set('page_size', String(params.page_size || 50))
    return request<PaginatedResponse<SkuMappingItem>>(`/api/skus?${qs.toString()}`, { signal })
  },
  saveSkuMapping: (sku_part_number: string, product_name: string) =>
    request<SkuMappingItem>('/api/skus', {
      method: 'POST',
      body: JSON.stringify({ sku_part_number, product_name }),
    }),
  deleteSkuMapping: (sku_part_number: string) =>
    request<{ ok: boolean; action?: string }>(`/api/skus/${encodeURIComponent(sku_part_number)}`, { method: 'DELETE' }),
  importSkuMappings: (file: File) => {
    const fd = new FormData()
    fd.append('file', file)
    return request<{ added: number; updated: number; skipped: number }>('/api/skus/import', {
      method: 'POST',
      body: fd,
    })
  },
  listAuditLogs: (
    params: { category?: string; org_id?: string; status?: string; search?: string; page?: number },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams()
    if (params.category) qs.set('category', params.category)
    if (params.org_id) qs.set('org_id', params.org_id)
    if (params.status) qs.set('status', params.status)
    if (params.search) qs.set('search', params.search)
    qs.set('page', String(params.page || 1))
    qs.set('page_size', '50')
    return request<PaginatedResponse<AuditLogItem>>(`/api/audit-logs?${qs.toString()}`, { signal })
  },
}
