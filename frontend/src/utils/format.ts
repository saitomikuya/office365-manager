let defaultTimeZone = 'Asia/Shanghai'

export function setDefaultTimeZone(tz?: string | null): void {
  if (tz && tz.trim()) {
    defaultTimeZone = tz.trim()
  }
}

export function getDefaultTimeZone(): string {
  return defaultTimeZone
}

/** Parse ISO timestamps; append 'Z' if the backend ever returns a naive timestamp. */
function parseUtcDate(iso: string): Date {
  const s = iso.trim()
  if (/(?:Z|[+-]\d{2}:\d{2})$/i.test(s)) {
    return new Date(s)
  }
  if (/^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}/.test(s)) {
    return new Date(s.replace(' ', 'T') + 'Z')
  }
  return new Date(s)
}

export function formatDateTime(iso: string | null | undefined, timeZone?: string): string {
  if (!iso) return '—'
  try {
    const dt = parseUtcDate(iso)
    if (Number.isNaN(dt.getTime())) return iso
    return new Intl.DateTimeFormat('zh-CN', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      timeZone: timeZone || defaultTimeZone || 'Asia/Shanghai',
    }).format(dt)
  } catch {
    return iso
  }
}

export function formatDateOnly(iso: string | null | undefined, timeZone?: string): string {
  const full = formatDateTime(iso, timeZone)
  return full === '—' ? '未知' : full.split(' ')[0]
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return '从未'
  try {
    const dt = parseUtcDate(iso)
    if (Number.isNaN(dt.getTime())) return '—'
    const diffSec = Math.round((Date.now() - dt.getTime()) / 1000)
    if (diffSec < 10) return '刚刚'
    if (diffSec < 60) return `${diffSec} 秒前`
    const diffMin = Math.floor(diffSec / 60)
    if (diffMin < 60) return `${diffMin} 分钟前`
    const diffHour = Math.floor(diffMin / 60)
    if (diffHour < 24) return `${diffHour} 小时前`
    const diffDay = Math.floor(diffHour / 24)
    if (diffDay < 30) return `${diffDay} 天前`
    return formatDateOnly(iso)
  } catch {
    return '—'
  }
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || seconds < 0) return '—'
  if (seconds < 60) return `${seconds} 秒`
  const m = Math.floor(seconds / 60)
  const s = seconds % 60
  if (m < 60) return s > 0 ? `${m} 分 ${s} 秒` : `${m} 分钟`
  const h = Math.floor(m / 60)
  const rm = m % 60
  return `${h} 小时 ${rm} 分`
}

export function generateRandomPassword(length = 14): string {
  const lower = 'abcdefghijkmnopqrstuvwxyz'
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
  const digits = '23456789'
  const symbols = '!@#$%^&*()-_=+'
  const all = lower + upper + digits + symbols
  const randomIndex = (n: number) => {
    const bytes = new Uint32Array(1)
    const max = 0x100000000 - (0x100000000 % n)
    do crypto.getRandomValues(bytes)
    while (bytes[0] >= max)
    return bytes[0] % n
  }
  const pick = (pool: string) => pool[randomIndex(pool.length)]
  const chars = [pick(lower), pick(upper), pick(digits), pick(symbols)]
  for (let i = 4; i < length; i++) chars.push(pick(all))
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1)
    ;[chars[i], chars[j]] = [chars[j], chars[i]]
  }
  return chars.join('')
}

export async function copyToClipboard(text: string): Promise<boolean> {
  if (!text) return false
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    // fallback for HTTP origins
  }
  try {
    const textarea = document.createElement('textarea')
    textarea.value = text
    textarea.style.position = 'fixed'
    textarea.style.left = '-9999px'
    textarea.style.top = '0'
    const host = document.querySelector('dialog[open]:last-of-type') || document.body
    host.appendChild(textarea)
    textarea.focus()
    textarea.select()
    const ok = document.execCommand('copy')
    textarea.remove()
    return ok
  } catch {
    return false
  }
}

export function getPasswordStrength(pw: string): { score: number; label: string; color: string } {
  if (!pw) return { score: 0, label: '', color: 'bg-slate-200' }
  let score = 0
  if (pw.length >= 6) score += 1
  if (pw.length >= 10) score += 1
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score += 1
  if (/\d/.test(pw)) score += 1
  if (/[^a-zA-Z0-9]/.test(pw)) score += 1

  if (score <= 2) return { score: 1, label: '较弱', color: 'bg-rose-500' }
  if (score === 3) return { score: 2, label: '一般', color: 'bg-amber-500' }
  if (score === 4) return { score: 3, label: '较强', color: 'bg-blue-500' }
  return { score: 4, label: '强', color: 'bg-emerald-500' }
}

export const AUDIT_CATEGORY_LABELS: Record<string, string> = {
  auth: '登录认证',
  organization: '组织管理',
  user: '用户管理',
  recycle_bin: '回收站',
  task: '批量任务',
  self_register: '自助注册',
  sku: 'SKU 映射',
  settings: '系统设置',
}

export const AUDIT_STATUS_LABELS: Record<string, string> = {
  success: '成功',
  warning: '警告',
  failed: '失败',
}

const FREE_OR_VIRAL_EXACT = new Set([
  'FLOW_FREE',
  'POWER_BI_STANDARD',
  'POWER_BI_STANDARD_FACULTY',
  'POWER_BI_STANDARD_STUDENT',
  'WINDOWS_STORE',
  'POWERAPPS_DEV',
  'TEAMS_FREE',
  'TEAMS_EXPLORATORY',
  'SMB_APPS',
  'RMS_S_BASIC',
  'CLIPCHAMP_STANDARD',
  'STREAM',
  'MICROSOFT_BUSINESS_CENTER',
])

const CORE_SKU_PREFIXES = [
  'DEVELOPERPACK',
  'ENTERPRISEPACK',
  'ENTERPRISEPREMIUM',
  'SPE_E',
  'SPE_F',
  'SPB',
  'O365_BUSINESS',
  'STANDARDPACK',
  'STANDARDWOFFPACK',
  'EXCHANGESTANDARD',
  'EXCHANGEENTERPRISE',
  'M365_',
  'OFFICE365_',
]

export function isFreeOrViralSku(sku: {
  sku_part_number?: string
  product_name?: string
  is_free_or_viral?: boolean
}): boolean {
  if (typeof sku.is_free_or_viral === 'boolean') return sku.is_free_or_viral
  const part = (sku.sku_part_number || '').trim().toUpperCase()
  const name = (sku.product_name || '').trim()
  if (part && CORE_SKU_PREFIXES.some((p) => part.startsWith(p))) return false
  if (part && FREE_OR_VIRAL_EXACT.has(part)) return true
  if (part && ['_FREE', '_VIRAL', '_TRIAL', '_DEV', '_IW'].some((tok) => part.includes(tok))) return true
  if (name && ['免费', '试用版', '病毒试用', '自助试用', '开发人员版'].some((tok) => name.includes(tok))) return true
  return false
}

export function isUnlimitedSkuCap(total: number): boolean {
  return total >= 100_000
}

export function formatSeatSummary(used: number, available: number, total: number): string {
  return `${used.toLocaleString('zh-CN')} / ${total.toLocaleString('zh-CN')} · 剩 ${available.toLocaleString('zh-CN')}`
}

export function formatSeatRemaining(available: number, _total?: number): string {
  return `剩 ${available.toLocaleString('zh-CN')}`
}

const UPCOMING_RENEWAL_ALERT_RE = /^将在\s*\d+\s*天后到期\/续订$/

export function isUpcomingRenewalAlert(alert: string): boolean {
  return UPCOMING_RENEWAL_ALERT_RE.test((alert || '').trim())
}

export function classifyLicenseAlerts(
  licenses: Array<{ alerts?: string[]; days_until_renewal?: number | null }>,
): { seriousCount: number; renewalCount: number; soonestRenewalDays: number | null } {
  let seriousCount = 0
  let renewalCount = 0
  let soonestRenewalDays: number | null = null
  for (const lic of licenses) {
    for (const a of lic.alerts || []) {
      if (isUpcomingRenewalAlert(a)) {
        renewalCount += 1
        const days = lic.days_until_renewal
        if (typeof days === 'number' && days >= 0 && (soonestRenewalDays === null || days < soonestRenewalDays)) {
          soonestRenewalDays = days
        }
      } else {
        seriousCount += 1
      }
    }
  }
  return { seriousCount, renewalCount, soonestRenewalDays }
}

export function sortCoreSkusFirst<
  T extends { product_name: string; sku_part_number?: string; is_free_or_viral?: boolean },
>(list: T[]): T[] {
  return [...list].sort((a, b) => Number(isFreeOrViralSku(a)) - Number(isFreeOrViralSku(b)))
}

export function localInputToIso(val: string): string | null {
  const s = val.trim()
  if (!s) return null
  const dt = new Date(s)
  if (Number.isNaN(dt.getTime())) return null
  return dt.toISOString()
}
