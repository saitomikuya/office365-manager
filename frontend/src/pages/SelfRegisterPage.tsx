import React, { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import {
  Ban,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  CopyPlus,
  Download,
  ExternalLink,
  History,
  KeyRound,
  Link2,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  RotateCcw,
  Search,
  Sparkles,
  Trash2,
} from 'lucide-react'
import { api, downloadFile } from '../api/client'
import type {
  OrgMeta,
  PaginatedResponse,
  RegistrationCampaign,
  RegistrationCampaignPayload,
  RegistrationCode,
  RegistrationDisplayNameMode,
  RegistrationPasswordMode,
  RegistrationRecord,
} from '../api/types'
import { useToast } from '../components/Toast'
import { useOrg } from '../context/OrgContext'
import { useDebouncedValue } from '../lib/hooks'
import { invalidate, useQuery } from '../lib/query'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  EmptyState,
  Field,
  IconButton,
  InlineProgress,
  Input,
  Modal,
  Notice,
  PageHeader,
  Select,
  TableSkeleton,
  Tabs,
  Textarea,
} from '../ui'
import { copyToClipboard, formatDateTime, formatSeatRemaining, sortCoreSkusFirst } from '../utils/format'

type TabKey = 'campaigns' | 'codes' | 'records'

const DEFAULT_RESERVED_WORDS = [
  'admin',
  'administrator',
  'root',
  'postmaster',
  'hostmaster',
  'webmaster',
  'abuse',
  'support',
  'system',
  'sysadmin',
  'noreply',
  'no-reply',
  'security',
  'info',
  'help',
  'service',
  'billing',
  'hr',
  'it',
  'office',
  'microsoft',
  'azure',
  'entra',
]

function normalizeTab(raw: string | null): TabKey {
  if (raw === 'codes' || raw === 'records') return raw
  return 'campaigns'
}

function isoToLocalInput(iso: string | null | undefined): string {
  if (!iso) return ''
  try {
    const dt = new Date(iso)
    if (Number.isNaN(dt.getTime())) return ''
    const pad = (n: number) => String(n).padStart(2, '0')
    return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`
  } catch {
    return ''
  }
}

function localInputToIso(val: string): string | null {
  const s = val.trim()
  if (!s) return null
  const dt = new Date(s)
  if (Number.isNaN(dt.getTime())) return null
  return dt.toISOString()
}

function campaignStatusTone(status: string): 'success' | 'warning' | 'danger' | 'neutral' {
  if (status === 'active') return 'success'
  if (status === 'not_started') return 'warning'
  if (status === 'exhausted' || status === 'expired' || status === 'org_missing') return 'danger'
  return 'neutral'
}

function codeStatusTone(status: string): 'success' | 'primary' | 'warning' | 'danger' | 'neutral' {
  if (status === 'unused') return 'success'
  if (status === 'active') return 'primary'
  if (status === 'revoked' || status === 'expired') return 'danger'
  return 'neutral'
}

function publicUrlFor(slug: string): string {
  if (typeof window === 'undefined') return `/r/${slug}`
  return `${window.location.origin}/r/${slug}`
}

interface CampaignFormState {
  name: string
  slug: string
  org_id: string
  enabled: boolean
  allowed_domains: string[]
  default_domain: string
  sku_ids: string[]
  check_license_quota: boolean
  usage_location: string
  password_mode: RegistrationPasswordMode
  force_change_password: boolean
  display_name_mode: RegistrationDisplayNameMode
  prefix_min_len: string
  prefix_max_len: string
  reserved_text: string
  max_registrations: string
  starts_at: string
  expires_at: string
  turnstile_enabled: boolean
  public_title: string
  public_description: string
  success_message: string
}

function emptyCampaignForm(defaultOrgId: string): CampaignFormState {
  return {
    name: '',
    slug: '',
    org_id: defaultOrgId,
    enabled: true,
    allowed_domains: [],
    default_domain: '',
    sku_ids: [],
    check_license_quota: true,
    usage_location: '',
    password_mode: 'auto_generate',
    force_change_password: true,
    display_name_mode: 'optional',
    prefix_min_len: '3',
    prefix_max_len: '32',
    reserved_text: DEFAULT_RESERVED_WORDS.join(', '),
    max_registrations: '',
    starts_at: '',
    expires_at: '',
    turnstile_enabled: false,
    public_title: '',
    public_description: '',
    success_message: '',
  }
}

function campaignToForm(c: RegistrationCampaign): CampaignFormState {
  return {
    name: c.name,
    slug: c.slug,
    org_id: c.org_id || '',
    enabled: c.enabled,
    allowed_domains: c.allowed_domains || [],
    default_domain: c.default_domain || '',
    sku_ids: c.sku_ids || [],
    check_license_quota: c.check_license_quota,
    usage_location: c.usage_location || '',
    password_mode: c.password_mode,
    force_change_password: c.force_change_password,
    display_name_mode: c.display_name_mode,
    prefix_min_len: String(c.prefix_min_len),
    prefix_max_len: String(c.prefix_max_len),
    reserved_text: (c.reserved_prefixes || []).join(', '),
    max_registrations: c.max_registrations == null ? '' : String(c.max_registrations),
    starts_at: isoToLocalInput(c.starts_at),
    expires_at: isoToLocalInput(c.expires_at),
    turnstile_enabled: c.turnstile_enabled,
    public_title: c.public_title || '',
    public_description: c.public_description || '',
    success_message: c.success_message || '',
  }
}

function CampaignModal({
  open,
  editing,
  onClose,
  onSaved,
}: {
  open: boolean
  editing: RegistrationCampaign | null
  onClose: () => void
  onSaved: () => void
}) {
  const { orgs, activeOrgId } = useOrg()
  const { showToast } = useToast()
  const [form, setForm] = useState<CampaignFormState>(() => emptyCampaignForm(activeOrgId || orgs[0]?.id || ''))
  const [orgMeta, setOrgMeta] = useState<OrgMeta | null>(null)
  const [metaLoading, setMetaLoading] = useState(false)
  const [metaError, setMetaError] = useState('')
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    if (!open) return
    if (editing) {
      setForm(campaignToForm(editing))
    } else {
      setForm(emptyCampaignForm(activeOrgId || orgs[0]?.id || ''))
    }
  }, [open, editing, activeOrgId, orgs])

  useEffect(() => {
    if (!open || !form.org_id) {
      setOrgMeta(null)
      setMetaError('')
      return
    }
    let alive = true
    setMetaLoading(true)
    setMetaError('')
    api
      .getOrgMeta(form.org_id, false)
      .then((meta) => {
        if (!alive) return
        setOrgMeta(meta)
        const partialErrs = [
          meta.errors?.domains ? `域名读取失败：${meta.errors.domains}` : '',
          meta.errors?.skus ? `许可读取失败：${meta.errors.skus}` : '',
        ].filter(Boolean)
        if (partialErrs.length > 0) {
          setMetaError(partialErrs.join('；'))
        }
        if (meta.errors?.domains) {
          // Do not wipe saved domain selections when domain loading fails transiently
          return
        }
        const verified = meta.domains.filter((d) => d.is_verified !== false).map((d) => d.id.toLowerCase())
        setForm((prev) => {
          const validSelected = prev.allowed_domains.filter((d) => verified.includes(d.toLowerCase()))
          if (validSelected.length > 0) {
            const def = validSelected.includes(prev.default_domain.toLowerCase())
              ? prev.default_domain
              : validSelected[0]
            return { ...prev, allowed_domains: validSelected, default_domain: def }
          }
          const fallback =
            (meta.default_domain && verified.includes(meta.default_domain.toLowerCase())
              ? meta.default_domain.toLowerCase()
              : verified[0]) || ''
          return { ...prev, allowed_domains: fallback ? [fallback] : [], default_domain: fallback }
        })
      })
      .catch((err: any) => {
        if (!alive) return
        setMetaError(err?.message || '读取组织域名与许可失败')
        setOrgMeta(null)
      })
      .finally(() => {
        if (alive) setMetaLoading(false)
      })
    return () => {
      alive = false
    }
  }, [open, form.org_id])

  const verifiedDomains = useMemo(
    () => (orgMeta?.domains || []).filter((d) => d.is_verified !== false),
    [orgMeta],
  )
  const sortedSkus = useMemo(() => sortCoreSkusFirst(orgMeta?.skus || []), [orgMeta])

  const toggleDomain = (domainId: string) => {
    const low = domainId.toLowerCase()
    setForm((prev) => {
      const exists = prev.allowed_domains.includes(low)
      const next = exists
        ? prev.allowed_domains.filter((d) => d !== low)
        : [...prev.allowed_domains, low]
      const nextDef = next.includes(prev.default_domain) ? prev.default_domain : next[0] || ''
      return { ...prev, allowed_domains: next, default_domain: nextDef }
    })
  }

  const toggleSku = (skuId: string) => {
    setForm((prev) => {
      const exists = prev.sku_ids.includes(skuId)
      return {
        ...prev,
        sku_ids: exists ? prev.sku_ids.filter((s) => s !== skuId) : [...prev.sku_ids, skuId],
      }
    })
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (saving) return
    if (!form.name.trim()) {
      showToast('请填写入口名称', 'error')
      return
    }
    if (!form.org_id) {
      showToast('请选择目标组织', 'error')
      return
    }
    if (form.allowed_domains.length === 0) {
      showToast('请至少选择一个允许注册的域名', 'error')
      return
    }

    const minLen = Number(form.prefix_min_len.trim())
    const maxLen = Number(form.prefix_max_len.trim())
    if (!Number.isInteger(minLen) || minLen < 1 || minLen > 64) {
      showToast('邮箱前缀最小长度需为 1–64 的整数', 'error')
      return
    }
    if (!Number.isInteger(maxLen) || maxLen < minLen || maxLen > 64) {
      showToast('邮箱前缀最大长度需大于等于最小长度且不超过 64', 'error')
      return
    }
    const maxRegRaw = form.max_registrations.trim()
    let maxReg: number | null = null
    if (maxRegRaw) {
      const parsed = Number(maxRegRaw)
      if (!Number.isInteger(parsed) || parsed < 1) {
        showToast('总注册人数上限需为大于 0 的整数', 'error')
        return
      }
      maxReg = parsed
    }

    const reserved = form.reserved_text
      .split(/[\s,，;；\n]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)

    const payload: RegistrationCampaignPayload = {
      name: form.name.trim(),
      slug: form.slug.trim().toLowerCase() || undefined,
      org_id: form.org_id,
      enabled: form.enabled,
      allowed_domains: form.allowed_domains,
      default_domain: form.default_domain || form.allowed_domains[0],
      sku_ids: form.sku_ids,
      check_license_quota: form.check_license_quota,
      usage_location: form.usage_location.trim().toUpperCase(),
      password_mode: form.password_mode,
      force_change_password: form.force_change_password,
      display_name_mode: form.display_name_mode,
      prefix_min_len: minLen,
      prefix_max_len: maxLen,
      reserved_prefixes: reserved,
      max_registrations: maxReg,
      starts_at: localInputToIso(form.starts_at),
      expires_at: localInputToIso(form.expires_at),
      turnstile_enabled: form.turnstile_enabled,
      public_title: form.public_title.trim(),
      public_description: form.public_description.trim(),
      success_message: form.success_message.trim(),
    }

    setSaving(true)
    try {
      if (editing) {
        await api.selfRegister.updateCampaign(editing.id, payload)
        showToast('注册入口已更新', 'success')
      } else {
        await api.selfRegister.createCampaign(payload)
        showToast('注册入口已创建', 'success')
      }
      onSaved()
      onClose()
    } catch (err: any) {
      showToast(err?.message || '保存失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal
      open={open}
      size="xl"
      busy={saving}
      title={editing ? `编辑注册入口 · ${editing.name}` : '新建自助注册入口'}
      subtitle="配置绑定租户、允许域名、默认许可、密码策略与公开页规则"
      onClose={onClose}
      footer={
        <div className="flex items-center justify-end gap-2">
          <Button variant="secondary" onClick={onClose} disabled={saving}>
            取消
          </Button>
          <Button variant="primary" loading={saving} type="submit" form="campaign-modal-form">
            {editing ? '保存修改' : '创建入口'}
          </Button>
        </div>
      }
    >
      <form id="campaign-modal-form" onSubmit={handleSubmit}>
        <fieldset disabled={saving} className="space-y-6">
        {/* Base */}
        <section className="space-y-3">
          <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider">基础配置</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <Field label="入口名称" required>
              <Input
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="例如：2026 团队自助开通"
                required
              />
            </Field>
            <Field label="链接短码 (slug)" hint="留空将自动生成，访问路径为 /r/{slug}">
              <Input
                value={form.slug}
                onChange={(e) => setForm({ ...form, slug: e.target.value })}
                placeholder="例如：team-2026"
                className="font-mono"
              />
            </Field>
            <Field label="目标组织（租户）" required>
              <Select
                value={form.org_id}
                onChange={(e) =>
                  setForm({
                    ...form,
                    org_id: e.target.value,
                    allowed_domains: [],
                    default_domain: '',
                    sku_ids: [],
                  })
                }
              >
                <option value="">请选择组织</option>
                {orgs.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}（{o.cloud_env === 'china' ? '世纪互联' : '国际版'}）
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="总注册人数上限" hint="留空表示不限制（受注册码本身限制）">
              <Input
                type="number"
                min={1}
                value={form.max_registrations}
                onChange={(e) => setForm({ ...form, max_registrations: e.target.value })}
                placeholder="不限"
              />
            </Field>
            <Field label="生效开始时间（可选）">
              <Input
                type="datetime-local"
                value={form.starts_at}
                onChange={(e) => setForm({ ...form, starts_at: e.target.value })}
              />
            </Field>
            <Field label="过期结束时间（可选）">
              <Input
                type="datetime-local"
                value={form.expires_at}
                onChange={(e) => setForm({ ...form, expires_at: e.target.value })}
              />
            </Field>
          </div>
          <div className="flex flex-wrap gap-6 pt-1">
            <label className="inline-flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
              <Checkbox
                checked={form.enabled}
                onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
              />
              启用该注册入口
            </label>
            <label className="inline-flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
              <Checkbox
                checked={form.check_license_quota}
                onChange={(e) => setForm({ ...form, check_license_quota: e.target.checked })}
              />
              注册前预检默认许可余量（不足则提前拦截）
            </label>
            <label className="inline-flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
              <Checkbox
                checked={form.turnstile_enabled}
                onChange={(e) => setForm({ ...form, turnstile_enabled: e.target.checked })}
              />
              开启 Cloudflare Turnstile 验证
            </label>
          </div>
        </section>

        {/* Domains & SKUs */}
        <section className="space-y-3 pt-2 border-t border-slate-100">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider">域名与默认许可</h3>
            {metaLoading && <span className="text-xs text-slate-400">正在加载组织信息…</span>}
          </div>
          {metaError && <Notice tone="danger">{metaError}</Notice>}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Field label="允许注册的已验证域名" required hint="选 1 个则固定展示，选多个则用户可下拉选择">
              <div className="max-h-40 overflow-y-auto rounded-xl border border-slate-200 p-2 space-y-1 bg-slate-50/40">
                {verifiedDomains.length === 0 ? (
                  <div className="text-xs text-slate-400 py-4 text-center">
                    {form.org_id ? (metaLoading ? '加载中…' : '未读取到已验证域名') : '请先选择目标组织'}
                  </div>
                ) : (
                  verifiedDomains.map((d) => {
                    const low = d.id.toLowerCase()
                    const checked = form.allowed_domains.includes(low)
                    return (
                      <label
                        key={d.id}
                        className="flex items-center gap-2 px-2 py-1.5 rounded-lg hover:bg-white cursor-pointer text-xs font-mono"
                      >
                        <Checkbox checked={checked} onChange={() => toggleDomain(d.id)} />
                        <span className="truncate flex-1">{d.id}</span>
                        {d.is_default && <Badge tone="primary">默认</Badge>}
                      </label>
                    )
                  })
                )}
              </div>
            </Field>

            <Field label="默认选中域名" hint="多域名时作为公开页下拉框默认项">
              <Select
                value={form.default_domain}
                onChange={(e) => setForm({ ...form, default_domain: e.target.value })}
                disabled={form.allowed_domains.length === 0}
              >
                {form.allowed_domains.length === 0 ? (
                  <option value="">请先勾选允许域名</option>
                ) : (
                  form.allowed_domains.map((d) => (
                    <option key={d} value={d}>
                      {d}
                    </option>
                  ))
                )}
              </Select>
              <div className="mt-3">
                <Field label="默认 usageLocation（可选）" hint="2 位国家代码（如 US/CN），留空自动取租户地区">
                  <Input
                    value={form.usage_location}
                    onChange={(e) => setForm({ ...form, usage_location: e.target.value.toUpperCase().slice(0, 2) })}
                    placeholder="自动"
                    className="font-mono uppercase"
                  />
                </Field>
              </div>
            </Field>
          </div>

          <Field
            label={`默认分配许可（已选 ${form.sku_ids.length} 项）`}
            hint="留空表示仅创建账号不分配许可；若任一所选许可分配失败，将自动撤销刚创建的账号并退回注册码"
          >
            <div className="max-h-48 overflow-y-auto rounded-xl border border-slate-200 p-2 grid grid-cols-1 sm:grid-cols-2 gap-1 bg-slate-50/40">
              {sortedSkus.length === 0 ? (
                <div className="text-xs text-slate-400 py-4 text-center sm:col-span-2">
                  {form.org_id ? (metaLoading ? '加载中…' : '未读取到可用订阅许可') : '请先选择目标组织'}
                </div>
              ) : (
                sortedSkus.map((s) => {
                  const checked = form.sku_ids.includes(s.sku_id)
                  return (
                    <label
                      key={s.sku_id}
                      className="flex items-start gap-2 px-2 py-1.5 rounded-lg hover:bg-white cursor-pointer"
                    >
                      <Checkbox
                        className="mt-0.5"
                        checked={checked}
                        onChange={() => toggleSku(s.sku_id)}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="text-xs font-medium text-slate-800 truncate">{s.product_name}</div>
                        <div className="text-[11px] text-slate-500">
                          {formatSeatRemaining(s.available, s.total)}
                          {s.capability_status !== 'Enabled' ? ` · ${s.status_label}` : ''}
                        </div>
                      </div>
                    </label>
                  )
                })
              )}
            </div>
          </Field>
        </section>

        {/* Password & Prefix rules */}
        <section className="space-y-3 pt-2 border-t border-slate-100">
          <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider">密码与前缀规则</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <Field label="密码策略">
              <Select
                value={form.password_mode}
                onChange={(e) => setForm({ ...form, password_mode: e.target.value as RegistrationPasswordMode })}
              >
                <option value="auto_generate">系统自动生成强密码（成功页一次性展示）</option>
                <option value="user_defined">用户自行设置密码（校验复杂度）</option>
              </Select>
            </Field>
            <Field label="显示名称字段">
              <Select
                value={form.display_name_mode}
                onChange={(e) =>
                  setForm({ ...form, display_name_mode: e.target.value as RegistrationDisplayNameMode })
                }
              >
                <option value="optional">可选（留空默认使用邮箱前缀）</option>
                <option value="required">必填</option>
                <option value="hidden">隐藏（默认使用邮箱前缀）</option>
              </Select>
            </Field>
            <Field label="邮箱前缀最小长度">
              <Input
                type="number"
                min={1}
                max={64}
                value={form.prefix_min_len}
                onChange={(e) => setForm({ ...form, prefix_min_len: e.target.value })}
              />
            </Field>
            <Field label="邮箱前缀最大长度">
              <Input
                type="number"
                min={1}
                max={64}
                value={form.prefix_max_len}
                onChange={(e) => setForm({ ...form, prefix_max_len: e.target.value })}
              />
            </Field>
          </div>
          <label className="inline-flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
            <Checkbox
              checked={form.force_change_password}
              onChange={(e) => setForm({ ...form, force_change_password: e.target.checked })}
            />
            要求用户首次登录 Microsoft 365 时强制修改密码
          </label>
          <Field
            label="保留词黑名单"
            hint="用逗号、空格或换行分隔；不区分大小写"
          >
            <div className="space-y-1.5">
              <Textarea
                rows={2}
                value={form.reserved_text}
                onChange={(e) => setForm({ ...form, reserved_text: e.target.value })}
                className="font-mono text-xs"
              />
              <button
                type="button"
                onClick={() => setForm({ ...form, reserved_text: DEFAULT_RESERVED_WORDS.join(', ') })}
                className="text-xs text-blue-600 hover:underline cursor-pointer"
              >
                恢复默认保留词列表
              </button>
            </div>
          </Field>
        </section>

        {/* Public copy */}
        <section className="space-y-3 pt-2 border-t border-slate-100">
          <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider">公开页文案</h3>
          <Field label="页面标题" hint="留空则使用入口名称">
            <Input
              value={form.public_title}
              onChange={(e) => setForm({ ...form, public_title: e.target.value })}
              placeholder="例如：Office 365 账号自助开通"
            />
          </Field>
          <Field label="说明 / 公告文案（可选）">
            <Textarea
              rows={2}
              value={form.public_description}
              onChange={(e) => setForm({ ...form, public_description: e.target.value })}
              placeholder="填写使用说明、注意事项等"
            />
          </Field>
          <Field label="注册成功页补充提示（可选）">
            <Textarea
              rows={2}
              value={form.success_message}
              onChange={(e) => setForm({ ...form, success_message: e.target.value })}
              placeholder="例如：登录后请及时绑定双因素验证或联系群管理员"
            />
          </Field>
        </section>
        </fieldset>
      </form>
    </Modal>
  )
}

export function SelfRegisterPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const { showToast } = useToast()

  const tab = normalizeTab(searchParams.get('tab'))
  const selectedCampaignParam = searchParams.get('campaign') || ''

  const {
    data: campaigns = [],
    error: campaignsError,
    loading: campaignsLoading,
    fetching: campaignsFetching,
    refetch: refetchCampaigns,
  } = useQuery<RegistrationCampaign[]>('sr:campaigns', (sig) => api.selfRegister.listCampaigns(sig), {
    staleTime: 15_000,
  })

  const activeCampaignId = useMemo(() => {
    if (selectedCampaignParam && campaigns.some((c) => c.id === selectedCampaignParam)) {
      return selectedCampaignParam
    }
    return campaigns[0]?.id || ''
  }, [selectedCampaignParam, campaigns])

  const activeCampaign = useMemo(
    () => campaigns.find((c) => c.id === activeCampaignId) || null,
    [campaigns, activeCampaignId],
  )

  // Modals state
  const [campaignModalOpen, setCampaignModalOpen] = useState(false)
  const [editingCampaign, setEditingCampaign] = useState<RegistrationCampaign | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<RegistrationCampaign | null>(null)
  const [deletingCampaign, setDeletingCampaign] = useState(false)

  // Codes tab state
  const [codeStatus, setCodeStatus] = useState('')
  const [codeType, setCodeType] = useState('')
  const [codeSearchInput, setCodeSearchInput] = useState('')
  const codeSearch = useDebouncedValue(codeSearchInput.trim(), 250)
  const [codePage, setCodePage] = useState(1)
  const [selectedCodeIds, setSelectedCodeIds] = useState<number[]>([])

  const [sharedModalOpen, setSharedModalOpen] = useState(false)
  const [sharedForm, setSharedForm] = useState({ code: '', max_uses: '', expires_at: '', batch_note: '' })
  const [savingShared, setSavingShared] = useState(false)

  const [batchModalOpen, setBatchModalOpen] = useState(false)
  const [batchForm, setBatchForm] = useState({
    count: '20',
    prefix: '',
    code_length: '10',
    max_uses: '1',
    expires_at: '',
    batch_note: '',
  })
  const [generatingBatch, setGeneratingBatch] = useState(false)
  const [generatedCodes, setGeneratedCodes] = useState<string[] | null>(null)

  const codesKey =
    tab === 'codes' && activeCampaignId
      ? `sr:codes:${activeCampaignId}:${codeStatus}:${codeType}:${codeSearch}:${codePage}`
      : null
  const {
    data: codesData,
    error: codesError,
    loading: codesLoading,
    fetching: codesFetching,
    refetch: refetchCodes,
  } = useQuery<PaginatedResponse<RegistrationCode>>(
    codesKey,
    (sig) =>
      api.selfRegister.listCodes(
        activeCampaignId,
        {
          status: codeStatus || undefined,
          code_type: codeType || undefined,
          search: codeSearch || undefined,
          page: codePage,
          page_size: 50,
        },
        sig,
      ),
    { staleTime: 10_000, keepPrevious: true },
  )

  useEffect(() => {
    if (codesData && codePage > Math.max(1, codesData.total_pages)) {
      setCodePage(Math.max(1, codesData.total_pages))
    }
  }, [codesData, codePage])

  // Records tab state
  const [recCampaignId, setRecCampaignId] = useState('')
  const [recStatus, setRecStatus] = useState('')
  const [recSearchInput, setRecSearchInput] = useState('')
  const recSearch = useDebouncedValue(recSearchInput.trim(), 250)
  const [recPage, setRecPage] = useState(1)

  const recKey =
    tab === 'records' ? `sr:records:${recCampaignId}:${recStatus}:${recSearch}:${recPage}` : null
  const {
    data: recData,
    error: recError,
    loading: recLoading,
    fetching: recFetching,
    refetch: refetchRecords,
  } = useQuery<PaginatedResponse<RegistrationRecord>>(
    recKey,
    (sig) =>
      api.selfRegister.listRecords(
        {
          campaign_id: recCampaignId || undefined,
          status: recStatus || undefined,
          search: recSearch || undefined,
          page: recPage,
          page_size: 50,
        },
        sig,
      ),
    { staleTime: 10_000, keepPrevious: true },
  )

  useEffect(() => {
    if (recData && recPage > Math.max(1, recData.total_pages)) {
      setRecPage(Math.max(1, recData.total_pages))
    }
  }, [recData, recPage])

  useEffect(() => {
    if (recCampaignId && campaigns.length > 0 && !campaigns.some((c) => c.id === recCampaignId)) {
      setRecCampaignId('')
      setRecPage(1)
    }
  }, [campaigns, recCampaignId])

  const switchTab = (next: TabKey, extraCampaignId?: string) => {
    const params: Record<string, string> = { tab: next }
    const cid = extraCampaignId || (next === 'codes' ? activeCampaignId : '')
    if (cid) params.campaign = cid
    setSearchParams(params)
    setSelectedCodeIds([])
    setCodePage(1)
  }

  const refreshAll = () => {
    invalidate('sr:')
    refetchCampaigns()
    if (tab === 'codes' && activeCampaignId) refetchCodes()
    if (tab === 'records') refetchRecords()
  }

  const handleCopyUrl = async (slug: string) => {
    const ok = await copyToClipboard(publicUrlFor(slug))
    showToast(ok ? '已复制公开注册链接' : '复制失败，请手动复制', ok ? 'success' : 'error')
  }

  const handleToggleEnabled = async (c: RegistrationCampaign) => {
    try {
      await api.selfRegister.updateCampaign(c.id, { enabled: !c.enabled })
      showToast(c.enabled ? '已停用入口' : '已启用入口', 'success')
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '操作失败', 'error')
    }
  }

  const handleCloneCampaign = async (c: RegistrationCampaign) => {
    try {
      await api.selfRegister.cloneCampaign(c.id)
      showToast('已克隆入口（默认处于停用状态）', 'success')
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '克隆失败', 'error')
    }
  }

  const handleDeleteCampaign = async () => {
    if (!deleteTarget) return
    const deletedId = deleteTarget.id
    setDeletingCampaign(true)
    try {
      await api.selfRegister.deleteCampaign(deletedId)
      showToast('入口已删除（历史记录已保留快照）', 'success')
      if (recCampaignId === deletedId) {
        setRecCampaignId('')
        setRecPage(1)
      }
      setDeleteTarget(null)
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '删除失败', 'error')
    } finally {
      setDeletingCampaign(false)
    }
  }

  const handleCreateSharedCode = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeCampaignId || savingShared) return
    const cleanCode = sharedForm.code.trim()
    if (cleanCode.length < 3) {
      showToast('通用口令长度至少为 3 位', 'error')
      return
    }
    const maxUsesRaw = sharedForm.max_uses.trim()
    let maxUses: number | null = null
    if (maxUsesRaw) {
      const parsed = Number(maxUsesRaw)
      if (!Number.isInteger(parsed) || parsed < 1) {
        showToast('可用总次数上限需为大于 0 的整数', 'error')
        return
      }
      maxUses = parsed
    }
    setSavingShared(true)
    try {
      await api.selfRegister.createSharedCode(activeCampaignId, {
        code: cleanCode,
        max_uses: maxUses,
        expires_at: localInputToIso(sharedForm.expires_at),
        batch_note: sharedForm.batch_note.trim(),
      })
      showToast('通用口令已创建', 'success')
      setSharedModalOpen(false)
      setSharedForm({ code: '', max_uses: '', expires_at: '', batch_note: '' })
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '创建失败', 'error')
    } finally {
      setSavingShared(false)
    }
  }

  const handleBatchGenerate = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeCampaignId || generatingBatch) return
    const count = Number(batchForm.count.trim())
    const codeLen = Number(batchForm.code_length.trim())
    const maxUses = Number(batchForm.max_uses.trim())
    if (!Number.isInteger(count) || count < 1 || count > 500) {
      showToast('生成数量需为 1–500 的整数', 'error')
      return
    }
    if (!Number.isInteger(codeLen) || codeLen < 6 || codeLen > 24) {
      showToast('随机部分长度需为 6–24 的整数', 'error')
      return
    }
    if (!Number.isInteger(maxUses) || maxUses < 1) {
      showToast('单码可用次数需为大于 0 的整数', 'error')
      return
    }
    setGeneratingBatch(true)
    try {
      const res = await api.selfRegister.batchGenerateCodes(activeCampaignId, {
        count,
        prefix: batchForm.prefix.trim(),
        code_length: codeLen,
        max_uses: maxUses,
        expires_at: localInputToIso(batchForm.expires_at),
        batch_note: batchForm.batch_note.trim(),
      })
      setGeneratedCodes(res.codes)
      showToast(`已生成 ${res.created} 个独立邀请码`, 'success')
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '批量生成失败', 'error')
    } finally {
      setGeneratingBatch(false)
    }
  }

  const handleRevokeCodes = async (ids: number[], revoked: boolean) => {
    if (!activeCampaignId || ids.length === 0) return
    try {
      await api.selfRegister.revokeCodes(activeCampaignId, ids, revoked)
      showToast(revoked ? `已作废 ${ids.length} 个注册码` : `已恢复 ${ids.length} 个注册码`, 'success')
      setSelectedCodeIds([])
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '操作失败', 'error')
    }
  }

  const handleDeleteCodes = async (ids: number[]) => {
    if (!activeCampaignId || ids.length === 0) return
    try {
      await api.selfRegister.deleteCodes(activeCampaignId, ids)
      showToast(`已删除 ${ids.length} 个注册码`, 'success')
      setSelectedCodeIds([])
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '删除失败', 'error')
    }
  }

  const handleExportCodes = async (fmt: 'csv' | 'txt') => {
    if (!activeCampaignId) return
    const qs = new URLSearchParams({ format: fmt })
    if (codeStatus) qs.set('status', codeStatus)
    if (codeType) qs.set('code_type', codeType)
    if (codeSearch) qs.set('search', codeSearch)
    try {
      await downloadFile(
        `/api/self-register/campaigns/${activeCampaignId}/codes/export?${qs.toString()}`,
        `codes.${fmt}`,
      )
    } catch (err: any) {
      showToast(err?.message || '导出失败', 'error')
    }
  }

  const handleExportRecords = async () => {
    const qs = new URLSearchParams()
    if (recCampaignId) qs.set('campaign_id', recCampaignId)
    if (recStatus) qs.set('status', recStatus)
    if (recSearch) qs.set('search', recSearch)
    try {
      await downloadFile(`/api/self-register/records/export?${qs.toString()}`, 'self-register-records.csv')
    } catch (err: any) {
      showToast(err?.message || '导出失败', 'error')
    }
  }

  const codeItems = codesData?.items || []
  const allPageCodesSelected = codeItems.length > 0 && codeItems.every((c) => selectedCodeIds.includes(c.id))

  return (
    <div className="space-y-4">
      <PageHeader
        title="自助注册"
        meta={campaigns.length > 0 ? `${campaigns.length} 个入口` : undefined}
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={refreshAll}>
              <RefreshCw className="w-3.5 h-3.5" />
              刷新
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setEditingCampaign(null)
                setCampaignModalOpen(true)
              }}
            >
              <Plus className="w-3.5 h-3.5" />
              新建注册入口
            </Button>
          </>
        }
      />

      <Tabs<TabKey>
        value={tab}
        onChange={(k) => switchTab(k)}
        items={[
          { key: 'campaigns', label: '注册入口', count: campaigns.length, icon: <Link2 className="w-4 h-4" /> },
          { key: 'codes', label: '注册码管理', icon: <KeyRound className="w-4 h-4" /> },
          { key: 'records', label: '注册记录', icon: <History className="w-4 h-4" /> },
        ]}
      />

      {/* Campaigns Tab */}
      {tab === 'campaigns' && (
        <Card padding={false} className="relative overflow-hidden">
          <InlineProgress active={campaignsFetching} />
          {campaignsError && campaigns.length === 0 ? (
            <div className="p-4">
              <Notice
                tone="danger"
                action={
                  <Button size="xs" variant="secondary" onClick={() => refetchCampaigns(true)}>
                    重试
                  </Button>
                }
              >
                {campaignsError}
              </Notice>
            </div>
          ) : campaignsLoading && campaigns.length === 0 ? (
            <TableSkeleton rows={4} cols={5} />
          ) : campaigns.length === 0 ? (
            <EmptyState
              icon={<Link2 className="w-6 h-6" />}
              title="暂无自助注册入口"
              description="创建一个注册入口并配置租户、域名和默认许可，即可生成公开注册页链接。"
              actions={
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => {
                    setEditingCampaign(null)
                    setCampaignModalOpen(true)
                  }}
                >
                  <Plus className="w-3.5 h-3.5" />
                  新建注册入口
                </Button>
              }
            />
          ) : (
            <div className="divide-y divide-slate-100">
              {campaigns.map((c) => (
                <div
                  key={c.id}
                  className="p-3 sm:p-3.5 flex flex-col lg:flex-row lg:items-center gap-3 hover:bg-slate-50/60 transition-colors"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-slate-900">{c.name}</span>
                      <Badge tone={campaignStatusTone(c.status_code)}>{c.status_label}</Badge>
                      {c.turnstile_enabled && <Badge tone="primary">Turnstile</Badge>}
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500">
                      <span className="inline-flex items-center gap-1 font-mono text-slate-700 bg-slate-100 px-2 py-0.5 rounded-md">
                        /r/{c.slug}
                        <button
                          type="button"
                          onClick={() => handleCopyUrl(c.slug)}
                          title="复制公开链接"
                          className="text-slate-400 hover:text-blue-600 cursor-pointer ml-1"
                        >
                          <Copy className="w-3 h-3" />
                        </button>
                        <a
                          href={`/r/${c.slug}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          title="新窗口打开"
                          className="text-slate-400 hover:text-blue-600"
                        >
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      </span>
                      <span>组织：{c.org_name || '已删除'}</span>
                      <span>域名：{c.allowed_domains.length} 个</span>
                      <span>许可：{c.sku_ids.length} 项</span>
                      <span>
                        已注册：{c.used_count}
                        {c.max_registrations != null ? ` / ${c.max_registrations}` : '（不限）'}
                      </span>
                      <span>可用码：{c.active_codes} / {c.total_codes}</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => switchTab('codes', c.id)}
                    >
                      <KeyRound className="w-3.5 h-3.5" />
                      管理注册码
                    </Button>
                    <IconButton
                      label={c.enabled ? '停用入口' : '启用入口'}
                      onClick={() => handleToggleEnabled(c)}
                    >
                      <Power className={`w-4 h-4 ${c.enabled ? 'text-emerald-600' : 'text-slate-400'}`} />
                    </IconButton>
                    <IconButton
                      label="编辑入口"
                      onClick={() => {
                        setEditingCampaign(c)
                        setCampaignModalOpen(true)
                      }}
                    >
                      <Pencil className="w-4 h-4" />
                    </IconButton>
                    <IconButton label="克隆入口" onClick={() => handleCloneCampaign(c)}>
                      <CopyPlus className="w-4 h-4" />
                    </IconButton>
                    <IconButton
                      label="删除入口"
                      className="hover:text-rose-600"
                      onClick={() => setDeleteTarget(c)}
                    >
                      <Trash2 className="w-4 h-4" />
                    </IconButton>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {/* Codes Tab */}
      {tab === 'codes' && (
        <div className="space-y-4">
          {campaigns.length === 0 ? (
            <Card>
              <EmptyState
                icon={<KeyRound className="w-6 h-6" />}
                title="请先创建注册入口"
                description="注册码归属于具体的注册入口，请先新建一个入口。"
              />
            </Card>
          ) : (
            <Card padding={false} className="relative overflow-hidden">
              <InlineProgress active={codesFetching} />
              <div className="p-3 sm:p-4 border-b border-slate-200/80 bg-surface space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Select
                      value={activeCampaignId}
                      onChange={(e) => {
                        setCodePage(1)
                        setSelectedCodeIds([])
                        setSearchParams({ tab: 'codes', campaign: e.target.value })
                      }}
                      className="text-xs min-w-[200px]"
                    >
                      {campaigns.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name}（/r/{c.slug}）
                        </option>
                      ))}
                    </Select>
                    <Select
                      value={codeType}
                      onChange={(e) => {
                        setCodePage(1)
                        setSelectedCodeIds([])
                        setCodeType(e.target.value)
                      }}
                      className="text-xs w-auto"
                    >
                      <option value="">全部类型</option>
                      <option value="unique">独立邀请码</option>
                      <option value="shared">通用口令</option>
                    </Select>
                    <Select
                      value={codeStatus}
                      onChange={(e) => {
                        setCodePage(1)
                        setSelectedCodeIds([])
                        setCodeStatus(e.target.value)
                      }}
                      className="text-xs w-auto"
                    >
                      <option value="">全部状态</option>
                      <option value="unused">未使用</option>
                      <option value="active">使用中</option>
                      <option value="exhausted">已用完</option>
                      <option value="revoked">已作废</option>
                      <option value="expired">已过期</option>
                    </Select>
                    <div className="relative w-48">
                      <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                      <Input
                        value={codeSearchInput}
                        onChange={(e) => {
                          setCodePage(1)
                          setSelectedCodeIds([])
                          setCodeSearchInput(e.target.value)
                        }}
                        placeholder="搜索注册码或备注…"
                        className="pl-8 text-xs"
                      />
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <Button variant="secondary" size="sm" onClick={() => setSharedModalOpen(true)}>
                      <Plus className="w-3.5 h-3.5" />
                      通用口令
                    </Button>
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => {
                        setGeneratedCodes(null)
                        setBatchModalOpen(true)
                      }}
                    >
                      <Sparkles className="w-3.5 h-3.5" />
                      批量生成
                    </Button>
                    <Button variant="secondary" size="sm" onClick={() => handleExportCodes('csv')}>
                      <Download className="w-3.5 h-3.5" />
                      CSV
                    </Button>
                    <Button variant="secondary" size="sm" onClick={() => handleExportCodes('txt')}>
                      <Download className="w-3.5 h-3.5" />
                      TXT
                    </Button>
                  </div>
                </div>

                {selectedCodeIds.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2 bg-blue-50/70 border border-blue-200/70 rounded-xl px-3 py-2 text-xs">
                    <span className="font-medium text-blue-700">已选 {selectedCodeIds.length} 项</span>
                    <Button variant="secondary" size="sm" onClick={() => handleRevokeCodes(selectedCodeIds, true)}>
                      <Ban className="w-3.5 h-3.5" />
                      批量作废
                    </Button>
                    <Button variant="secondary" size="sm" onClick={() => handleRevokeCodes(selectedCodeIds, false)}>
                      <RotateCcw className="w-3.5 h-3.5" />
                      恢复有效
                    </Button>
                    <Button variant="secondary" size="sm" onClick={() => handleDeleteCodes(selectedCodeIds)}>
                      <Trash2 className="w-3.5 h-3.5 text-rose-600" />
                      删除
                    </Button>
                    <button
                      type="button"
                      onClick={() => setSelectedCodeIds([])}
                      className="text-slate-500 hover:text-slate-800 ml-auto cursor-pointer"
                    >
                      取消选择
                    </button>
                  </div>
                )}
              </div>

              {codesError && codeItems.length === 0 ? (
                <div className="p-4">
                  <Notice
                    tone="danger"
                    action={
                      <Button size="xs" variant="secondary" onClick={() => refetchCodes(true)}>
                        重试
                      </Button>
                    }
                  >
                    {codesError}
                  </Notice>
                </div>
              ) : codesLoading && codeItems.length === 0 ? (
                <TableSkeleton rows={5} cols={6} />
              ) : codeItems.length === 0 ? (
                <EmptyState
                  icon={<KeyRound className="w-6 h-6" />}
                  title="当前入口暂无注册码"
                  description="可新增一个通用口令，或批量生成独立邀请码用于分发。"
                />
              ) : (
                <>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 text-slate-500 bg-slate-50/60">
                          <th className="py-2.5 pl-4 pr-2 w-8">
                            <Checkbox
                              checked={allPageCodesSelected}
                              onChange={(e) => {
                                if (e.target.checked) {
                                  setSelectedCodeIds(Array.from(new Set([...selectedCodeIds, ...codeItems.map((i) => i.id)])))
                                } else {
                                  const pageSet = new Set(codeItems.map((i) => i.id))
                                  setSelectedCodeIds(selectedCodeIds.filter((id) => !pageSet.has(id)))
                                }
                              }}
                            />
                          </th>
                          <th className="py-2.5 px-3 font-medium">注册码</th>
                          <th className="py-2.5 px-3 font-medium">类型</th>
                          <th className="py-2.5 px-3 font-medium">状态</th>
                          <th className="py-2.5 px-3 font-medium">已用 / 上限</th>
                          <th className="py-2.5 px-3 font-medium">关联账号</th>
                          <th className="py-2.5 px-3 font-medium">备注 / 过期</th>
                          <th className="py-2.5 pl-3 pr-4 text-right font-medium">操作</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {codeItems.map((item) => (
                          <tr key={item.id} className="hover:bg-slate-50/60">
                            <td className="py-2.5 pl-4 pr-2">
                              <Checkbox
                                checked={selectedCodeIds.includes(item.id)}
                                onChange={(e) => {
                                  if (e.target.checked) setSelectedCodeIds([...selectedCodeIds, item.id])
                                  else setSelectedCodeIds(selectedCodeIds.filter((id) => id !== item.id))
                                }}
                              />
                            </td>
                            <td className="py-2.5 px-3">
                              <div className="inline-flex items-center gap-1.5 font-mono font-medium text-slate-900">
                                {item.code}
                                <button
                                  type="button"
                                  onClick={async () => {
                                    const ok = await copyToClipboard(item.code)
                                    showToast(ok ? '已复制注册码' : '复制失败', ok ? 'success' : 'error')
                                  }}
                                  className="text-slate-400 hover:text-blue-600 cursor-pointer"
                                >
                                  <Copy className="w-3 h-3" />
                                </button>
                              </div>
                            </td>
                            <td className="py-2.5 px-3 text-slate-600">{item.code_type_label}</td>
                            <td className="py-2.5 px-3">
                              <Badge tone={codeStatusTone(item.status)}>{item.status_label}</Badge>
                            </td>
                            <td className="py-2.5 px-3 tabular-nums text-slate-700">
                              {item.used_count} / {item.max_uses == null ? '不限' : item.max_uses}
                            </td>
                            <td className="py-2.5 px-3 max-w-[200px]">
                              {item.used_upns.length > 0 ? (
                                <div className="truncate font-mono text-[11px] text-slate-600" title={item.used_upns.join('\n')}>
                                  {item.used_upns.slice(0, 2).join(', ')}
                                  {item.used_upns.length > 2 ? ` 等${item.used_upns.length}个` : ''}
                                </div>
                              ) : (
                                <span className="text-slate-400">—</span>
                              )}
                            </td>
                            <td className="py-2.5 px-3 text-slate-500">
                              <div>{item.batch_note || '—'}</div>
                              {item.expires_at && (
                                <div className="text-[11px] text-slate-400">至 {formatDateTime(item.expires_at)}</div>
                              )}
                            </td>
                            <td className="py-2.5 pl-3 pr-4 text-right whitespace-nowrap">
                              <div className="inline-flex items-center gap-1">
                                <IconButton
                                  label={item.is_revoked ? '恢复有效' : '作废'}
                                  onClick={() => handleRevokeCodes([item.id], !item.is_revoked)}
                                >
                                  {item.is_revoked ? (
                                    <RotateCcw className="w-3.5 h-3.5 text-emerald-600" />
                                  ) : (
                                    <Ban className="w-3.5 h-3.5 text-amber-600" />
                                  )}
                                </IconButton>
                                <IconButton
                                  label="删除"
                                  className="hover:text-rose-600"
                                  onClick={() => handleDeleteCodes([item.id])}
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </IconButton>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {codesData && codesData.total_pages > 1 && (
                    <div className="px-4 py-3 border-t border-slate-100 flex items-center justify-between text-xs text-slate-500">
                      <span>共 {codesData.total} 条，第 {codesData.page} / {codesData.total_pages} 页</span>
                      <div className="flex items-center gap-1">
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={codePage <= 1}
                          onClick={() => setCodePage((p) => Math.max(1, p - 1))}
                        >
                          <ChevronLeft className="w-3.5 h-3.5" />
                        </Button>
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={codePage >= codesData.total_pages}
                          onClick={() => setCodePage((p) => p + 1)}
                        >
                          <ChevronRight className="w-3.5 h-3.5" />
                        </Button>
                      </div>
                    </div>
                  )}
                </>
              )}
            </Card>
          )}
        </div>
      )}

      {/* Records Tab */}
      {tab === 'records' && (
        <Card padding={false} className="relative overflow-hidden">
          <InlineProgress active={recFetching} />
          <div className="p-3 sm:p-4 border-b border-slate-200/80 bg-surface flex flex-wrap items-center gap-2">
            <div className="relative w-56">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <Input
                value={recSearchInput}
                onChange={(e) => {
                  setRecPage(1)
                  setRecSearchInput(e.target.value)
                }}
                placeholder="搜索账号、注册码、IP 或原因…"
                className="pl-8 text-xs"
              />
            </div>
            <Select
              value={recCampaignId}
              onChange={(e) => {
                setRecPage(1)
                setRecCampaignId(e.target.value)
              }}
              className="text-xs w-auto"
            >
              <option value="">全部入口</option>
              {campaigns.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </Select>
            <Select
              value={recStatus}
              onChange={(e) => {
                setRecPage(1)
                setRecStatus(e.target.value)
              }}
              className="text-xs w-auto"
            >
              <option value="">全部状态</option>
              <option value="success">成功</option>
              <option value="failed">失败</option>
            </Select>
            <div className="ml-auto">
              <Button variant="secondary" size="sm" onClick={handleExportRecords}>
                <Download className="w-3.5 h-3.5" />
                导出 CSV
              </Button>
            </div>
          </div>

          {recError && !recData?.items?.length ? (
            <div className="p-4">
              <Notice
                tone="danger"
                action={
                  <Button size="xs" variant="secondary" onClick={() => refetchRecords(true)}>
                    重试
                  </Button>
                }
              >
                {recError}
              </Notice>
            </div>
          ) : recLoading && !recData?.items?.length ? (
            <TableSkeleton rows={5} cols={6} />
          ) : !recData?.items?.length ? (
            <EmptyState
              icon={<History className="w-6 h-6" />}
              title="暂无注册记录"
              description="终端用户通过公开页提交注册后，记录会显示在这里（不含密码）。"
            />
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500 bg-slate-50/60">
                      <th className="py-2.5 pl-4 pr-3 font-medium">时间</th>
                      <th className="py-2.5 px-3 font-medium">入口 / 组织</th>
                      <th className="py-2.5 px-3 font-medium">账号 (UPN)</th>
                      <th className="py-2.5 px-3 font-medium">注册码</th>
                      <th className="py-2.5 px-3 font-medium">状态</th>
                      <th className="py-2.5 px-3 font-medium">说明</th>
                      <th className="py-2.5 pl-3 pr-4 font-medium">来源 IP</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {recData.items.map((r) => (
                      <tr key={r.id} className="hover:bg-slate-50/60">
                        <td className="py-2.5 pl-4 pr-3 whitespace-nowrap text-slate-500 tabular-nums">
                          {formatDateTime(r.created_at)}
                        </td>
                        <td className="py-2.5 px-3">
                          <div className="font-medium text-slate-800">{r.campaign_name || '—'}</div>
                          <div className="text-[11px] text-slate-400">{r.org_name || '—'}</div>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-800">
                          <div>{r.user_principal_name}</div>
                          {r.display_name && r.display_name !== r.user_principal_name.split('@')[0] && (
                            <div className="text-[11px] font-sans text-slate-400">{r.display_name}</div>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-600">{r.code || '—'}</td>
                        <td className="py-2.5 px-3">
                          <Badge tone={r.status === 'success' ? 'success' : 'danger'}>{r.status_label}</Badge>
                        </td>
                        <td className="py-2.5 px-3 text-slate-600 max-w-[260px]">
                          <div className="line-clamp-2" title={r.message}>
                            {r.message || '—'}
                          </div>
                        </td>
                        <td className="py-2.5 pl-3 pr-4 font-mono text-slate-500">{r.ip_address || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {recData.total_pages > 1 && (
                <div className="px-4 py-3 border-t border-slate-100 flex items-center justify-between text-xs text-slate-500">
                  <span>共 {recData.total} 条，第 {recData.page} / {recData.total_pages} 页</span>
                  <div className="flex items-center gap-1">
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={recPage <= 1}
                      onClick={() => setRecPage((p) => Math.max(1, p - 1))}
                    >
                      <ChevronLeft className="w-3.5 h-3.5" />
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={recPage >= recData.total_pages}
                      onClick={() => setRecPage((p) => p + 1)}
                    >
                      <ChevronRight className="w-3.5 h-3.5" />
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </Card>
      )}

      {/* Modals */}
      <CampaignModal
        open={campaignModalOpen}
        editing={editingCampaign}
        onClose={() => setCampaignModalOpen(false)}
        onSaved={refreshAll}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="删除自助注册入口"
        message={
          deleteTarget
            ? `确定删除入口「${deleteTarget.name}」（/r/${deleteTarget.slug}）吗？关联的注册码将一并删除，历史注册记录会保留快照。`
            : ''
        }
        confirmText="确认删除"
        danger
        loading={deletingCampaign}
        onConfirm={handleDeleteCampaign}
        onCancel={() => setDeleteTarget(null)}
      />

      <Modal
        open={sharedModalOpen}
        size="sm"
        title={`新增通用口令${activeCampaign ? ` · ${activeCampaign.name}` : ''}`}
        busy={savingShared}
        onClose={() => setSharedModalOpen(false)}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setSharedModalOpen(false)} disabled={savingShared}>
              取消
            </Button>
            <Button variant="primary" loading={savingShared} type="submit" form="shared-code-form">
              创建口令
            </Button>
          </div>
        }
      >
        <form id="shared-code-form" onSubmit={handleCreateSharedCode}>
          <fieldset disabled={savingShared} className="space-y-4">
          <Field label="通用口令" required hint="至少 3 位，不区分大小写匹配">
            <Input
              value={sharedForm.code}
              onChange={(e) => setSharedForm({ ...sharedForm, code: e.target.value })}
              placeholder="例如：TEAM2026"
              className="font-mono"
              minLength={3}
              required
            />
          </Field>
          <Field label="可用总次数上限" hint="留空表示不限次数">
            <Input
              type="number"
              min={1}
              value={sharedForm.max_uses}
              onChange={(e) => setSharedForm({ ...sharedForm, max_uses: e.target.value })}
              placeholder="不限"
            />
          </Field>
          <Field label="过期时间（可选）">
            <Input
              type="datetime-local"
              value={sharedForm.expires_at}
              onChange={(e) => setSharedForm({ ...sharedForm, expires_at: e.target.value })}
            />
          </Field>
          <Field label="备注（可选）">
            <Input
              value={sharedForm.batch_note}
              onChange={(e) => setSharedForm({ ...sharedForm, batch_note: e.target.value })}
              placeholder="例如：内部群口令"
            />
          </Field>
          </fieldset>
        </form>
      </Modal>

      <Modal
        open={batchModalOpen}
        size="md"
        title={`批量生成独立邀请码${activeCampaign ? ` · ${activeCampaign.name}` : ''}`}
        busy={generatingBatch}
        onClose={() => setBatchModalOpen(false)}
        footer={
          generatedCodes ? (
            <div className="flex justify-end gap-2">
              <Button
                variant="secondary"
                onClick={async () => {
                  const ok = await copyToClipboard(generatedCodes.join('\n'))
                  showToast(ok ? '已复制全部邀请码' : '复制失败', ok ? 'success' : 'error')
                }}
              >
                <Check className="w-3.5 h-3.5" />
                复制全部
              </Button>
              <Button variant="primary" onClick={() => setBatchModalOpen(false)}>
                完成
              </Button>
            </div>
          ) : (
            <div className="flex justify-end gap-2">
              <Button variant="secondary" onClick={() => setBatchModalOpen(false)} disabled={generatingBatch}>
                取消
              </Button>
              <Button variant="primary" loading={generatingBatch} type="submit" form="batch-generate-form">
                立即生成
              </Button>
            </div>
          )
        }
      >
        {generatedCodes ? (
          <div className="space-y-3">
            <Notice tone="success">已成功生成 {generatedCodes.length} 个独立邀请码，可直接复制分发或稍后导出。</Notice>
            <Textarea
              readOnly
              rows={Math.min(12, Math.max(5, generatedCodes.length))}
              value={generatedCodes.join('\n')}
              className="font-mono text-xs"
            />
          </div>
        ) : (
          <form id="batch-generate-form" onSubmit={handleBatchGenerate}>
            <fieldset disabled={generatingBatch} className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <Field label="生成数量 (1–500)" required>
                <Input
                  type="number"
                  min={1}
                  max={500}
                  value={batchForm.count}
                  onChange={(e) => setBatchForm({ ...batchForm, count: e.target.value })}
                  required
                />
              </Field>
              <Field label="单码可用次数" required>
                <Input
                  type="number"
                  min={1}
                  value={batchForm.max_uses}
                  onChange={(e) => setBatchForm({ ...batchForm, max_uses: e.target.value })}
                  required
                />
              </Field>
              <Field label="前缀（可选）">
                <Input
                  value={batchForm.prefix}
                  onChange={(e) => setBatchForm({ ...batchForm, prefix: e.target.value })}
                  placeholder="例如：VIP-"
                  className="font-mono"
                />
              </Field>
              <Field label="随机部分长度 (6–24)" required>
                <Input
                  type="number"
                  min={6}
                  max={24}
                  value={batchForm.code_length}
                  onChange={(e) => setBatchForm({ ...batchForm, code_length: e.target.value })}
                  required
                />
              </Field>
            </div>
            <Field label="过期时间（可选）">
              <Input
                type="datetime-local"
                value={batchForm.expires_at}
                onChange={(e) => setBatchForm({ ...batchForm, expires_at: e.target.value })}
              />
            </Field>
            <Field label="批次备注（可选）">
              <Input
                value={batchForm.batch_note}
                onChange={(e) => setBatchForm({ ...batchForm, batch_note: e.target.value })}
                placeholder="例如：2026-12 首批发放"
              />
            </Field>
            </fieldset>
          </form>
        )}
      </Modal>
    </div>
  )
}
