import React, { useEffect, useMemo, useRef, useState } from 'react'
import { api } from '../api/client'
import type {
  OrgMeta, RegistrationCampaign, RegistrationCampaignPayload, RegistrationDisplayNameMode, RegistrationPasswordMode,
} from '../api/types'
import { useToast } from '../components/Toast'
import { UsageLocationSelect } from '../components/UsageLocationSelect'
import { useOrg } from '../context/OrgContext'
import { useLeaveGuard, useUnsaved } from '../context/LeaveGuard'
import { useQuery } from '../lib/query'
import { Badge, Button, Checkbox, ConfirmDialog, Field, Input, Modal, Notice, Select, Textarea } from '../ui'
import { formatSeatRemaining, sortCoreSkusFirst, localInputToIso } from '../utils/format'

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

export function CampaignModal({
  open,
  editing,
  initialOrgId,
  onClose,
  onSaved,
}: {
  open: boolean
  editing: RegistrationCampaign | null
  initialOrgId: string
  onClose: () => void
  onSaved: () => void
}) {
  const { orgs } = useOrg()
  const leave = useLeaveGuard()
  const [review, setReview] = useState<RegistrationCampaignPayload>()
  const { showToast } = useToast()

  const [form, updateForm] = useState<CampaignFormState>(() =>
    editing ? campaignToForm(editing) : emptyCampaignForm(initialOrgId))
  const [saving, setSaving] = useState(false)
  const [dirty, setDirty] = useState(false)
  const setForm: React.Dispatch<React.SetStateAction<CampaignFormState>> = changes => {
    setDirty(true)
    setSaveError('')
    updateForm(changes)
  }
  const close = useUnsaved(dirty, onClose)
  const [saveError, setSaveError] = useState('')
  const { data: orgMeta, error, fetching: metaLoading, refetch } = useQuery<OrgMeta>(
    form.org_id ? `meta:${form.org_id}` : null,
    (sig, refresh) => api.getOrgMeta(form.org_id, refresh, sig),
    { staleTime: 60_000 },
  )
  const metaError = error || [orgMeta?.errors?.domains, orgMeta?.errors?.skus].filter(Boolean).join('。')
  const verifiedDomains = useMemo(() => (orgMeta?.domains || []).filter(d => d.is_verified === true), [orgMeta])
  const sortedSkus = useMemo(() => sortCoreSkusFirst(orgMeta?.skus || []), [orgMeta])
  const initialized = useRef(editing?.org_id || '')
  useEffect(() => {
    if (initialized.current === form.org_id || !verifiedDomains.length || orgMeta?.errors?.domains) return
    initialized.current = form.org_id
    const domain = (verifiedDomains.find(d => d.id === orgMeta?.default_domain) || verifiedDomains[0]).id.toLowerCase()
    updateForm(prev => prev.org_id !== form.org_id || prev.allowed_domains.length ? prev :
      { ...prev, allowed_domains: [domain], default_domain: domain })
  }, [form.org_id, orgMeta, verifiedDomains])
  const invalidDomains = form.allowed_domains.filter(d => !verifiedDomains.some(item => item.id.toLowerCase() === d))
  const invalidSkus = form.sku_ids.filter(s => !sortedSkus.some(item => item.sku_id === s))
  const outdated = orgMeta && !metaError && !metaLoading && (invalidDomains.length + invalidSkus.length > 0)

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
    if (saving || review) return
    if (!form.name.trim()) {
      showToast('请填写入口名称', 'error')
      return
    }
    if (!orgs.some(org => org.id === form.org_id)) {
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
      ...(editing ? { expected_updated_at: editing.updated_at } : {}),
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

    if ((editing?.enabled || false) !== form.enabled || (editing?.enabled && (
      editing.org_id !== form.org_id || editing.slug !== form.slug.trim() ||
      editing.allowed_domains.join() !== form.allowed_domains.join() || editing.sku_ids.join() !== form.sku_ids.join()
    ))) {
      setReview(payload)
    } else await save(payload)
  }

  const save = async (payload: RegistrationCampaignPayload) => {
    if (saving) return
    setSaving(true)
    setSaveError('')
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
      setSaveError(err?.message || '保存失败，请重试')
    } finally {
      setReview(undefined)
      setSaving(false)
    }
  }

  return (
    <>
    <Modal
      open={open}
      size="xl"
      busy={saving}
      title={editing ? `编辑注册入口 · ${editing.name}` : '新建自助注册入口'}
      onClose={close}
      footer={
        <div className="grid gap-2 w-full">
          {saveError && <p role="alert" className="text-sm text-red-700 break-words">{saveError}</p>}
          <div className="flex flex-wrap items-center justify-end gap-2">
          {saveError && form.enabled && <Button variant="ghost" disabled={saving}
            onClick={() => { setForm({ ...form, enabled: false }); setDirty(true); setSaveError('') }}>改为停用</Button>}
          <Button variant="secondary" onClick={close} disabled={saving}>
            取消
          </Button>
          <Button variant="primary" loading={saving}
            disabled={!form.org_id || !form.allowed_domains.length || (form.enabled && (metaLoading || !!outdated))}
            type="submit" form="campaign-modal-form">
            {form.enabled ? (editing ? '保存修改' : '核对并启用') : '保存为停用'}
          </Button>
          </div>
        </div>
      }
    >
      <form id="campaign-modal-form" onSubmit={handleSubmit}>
        <fieldset disabled={saving} className="min-w-0 space-y-4">

        <section className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <Field label="目标组织" required>
              <Select
                value={form.org_id}
                onChange={e => {
                  const org_id = e.target.value
                  if (org_id === form.org_id) return
                  const change = () => {
                    initialized.current = ''
                    setForm({ ...form, org_id, allowed_domains: [], default_domain: '', sku_ids: [], usage_location: '' })
                  }
                  if (dirty || editing) leave(change, true)
                  else change()
                }}
              >
                <option value="">请选择组织</option>
                {orgs.map((o) => (
                  <option key={o.id} value={o.id} data-search={[o.default_domain, o.notes, o.tenant_id, o.client_id].join(' ')}>
                    {o.name}（{o.cloud_env === 'china' ? '世纪互联' : '国际版'}）
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="入口名称" required>
              <Input
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="例如 团队自助开通"
                required
              />
            </Field>
        </section>
        <section className="space-y-3 pt-2 border-t border-slate-100">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider">注册域名</h3>

            <Button size="sm" variant="ghost" loading={metaLoading} disabled={!form.org_id} onClick={() => void refetch()}>重新读取</Button>
          </div>
          {metaError && <Notice tone="danger">{metaError}</Notice>}


          {outdated && <Notice tone="warning">
            以下配置已不可用，请核实后移除。
            {[...invalidDomains, ...invalidSkus].map(value => (
              <Button key={value} size="sm" variant="secondary" className="break-all"
                onClick={() => { setDirty(true); invalidDomains.includes(value) ? toggleDomain(value) : toggleSku(value) }}>
                移除 {value}
              </Button>))}
          </Notice>}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Field label="允许注册的已验证域名" required hint="可多选">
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

            <div><Field label="默认域名">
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
              </Field>
              <div className="mt-3">
                <Field label="使用地区">
                  <UsageLocationSelect
                    value={form.usage_location}
                    onChange={(val) => setForm({ ...form, usage_location: val })}
                    emptyLabel="自动（读取组织地区）"
                  />
                </Field>
              </div>
            </div>
          </div>
        </section>

        <details className="sr-options">
          <summary>名额与许可 <span>· {form.max_registrations ? '限 ' + form.max_registrations + ' 人' : '名额不限'} · {form.sku_ids.length ? form.sku_ids.length + ' 项许可' : '仅创建账号'}</span></summary>
          <div className="flex flex-wrap gap-x-6 gap-y-2 items-end">
            <Field label="人数上限">
              <Input type="number" min={1} value={form.max_registrations}
                onChange={e => setForm({ ...form, max_registrations: e.target.value })} placeholder="不限" />
            </Field>
            <Checkbox checked={form.check_license_quota} label="许可不足时暂停注册"
              onChange={e => setForm({ ...form, check_license_quota: e.target.checked })} />
          </div>
          <Field
            label={`默认分配许可（已选 ${form.sku_ids.length} 项）`}
            hint="不选则仅创建账号。分配未完成时保留账号和名额，转入待核实。"
          >
            <div role="region" tabIndex={0} aria-label="可分配的许可" className="max-h-48 overflow-y-auto rounded-xl border border-slate-200 p-2 grid grid-cols-1 sm:grid-cols-2 gap-1 bg-slate-50/40">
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
        </details>

        <details className="sr-options">
          <summary>密码与验证 <span>· {form.password_mode === 'auto_generate' ? '自动生成' : '用户设置'}{form.force_change_password && ' · 首次改密'}{form.turnstile_enabled && ' · 人机验证'}</span></summary>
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
          </div>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            <Checkbox checked={form.force_change_password} label="首次登录须改密"
              onChange={e => setForm({ ...form, force_change_password: e.target.checked })} />
            <Checkbox checked={form.turnstile_enabled} label="Turnstile 人机验证"
              onChange={e => setForm({ ...form, turnstile_enabled: e.target.checked })} />
          </div>
        </details>

        <details className="sr-options">
          <summary>链接与开放时间</summary>
          <div className="grid sm:grid-cols-2 gap-3">
            <Field label="链接短码" hint="留空自动生成">
              <Input
                value={form.slug}
                onChange={(e) => setForm({ ...form, slug: e.target.value })}
                placeholder="例如：team-2026"
                className="font-mono"
              />
            </Field>
            <Field label="开始时间">
              <Input
                type="datetime-local"
                value={form.starts_at}
                onChange={(e) => setForm({ ...form, starts_at: e.target.value })}
              />
            </Field>
            <Field label="结束时间">
              <Input
                type="datetime-local"
                value={form.expires_at}
                onChange={(e) => setForm({ ...form, expires_at: e.target.value })}
              />
            </Field>
          </div>
        </details>
        <details className="sr-options">
          <summary>前缀长度与保留词</summary>
          <div className="grid sm:grid-cols-2 gap-3">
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
          <Field
            label="保留前缀"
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
                onClick={() => { setDirty(true); setForm({ ...form, reserved_text: DEFAULT_RESERVED_WORDS.join(', ') }) }}
                className="text-xs text-blue-600 hover:underline cursor-pointer"
              >
                恢复默认保留词
              </button>
            </div>
          </Field>
        </details>
        <details className="sr-options">
          <summary>公开页文案</summary>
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
          <Field label="注册成功页补充提示">
            <Textarea
              rows={2}
              value={form.success_message}
              onChange={(e) => setForm({ ...form, success_message: e.target.value })}
              placeholder="例如：登录后请及时绑定双因素验证或联系群管理员"
            />
          </Field>
        </details>
        <div className="border-t border-slate-100 pt-2">
          <Checkbox checked={form.enabled} label="启用入口"
            onChange={e => setForm({ ...form, enabled: e.target.checked })} />
        </div>
        </fieldset>
      </form>
    </Modal>
    {review && <ConfirmDialog open title={review.enabled ? '核对注册范围' : '停用入口'}
      message={<div className="space-y-2 break-all">
        <strong>{orgs.find(o => o.id === review.org_id)?.name} · {review.name}</strong>
        <div>{review.allowed_domains?.join('、')}</div>
        {review.enabled ? <>
          <p>持有效注册码的用户可在开放时间内创建账号。{review.max_registrations ? '限 ' + review.max_registrations + ' 人。' : '名额不限。'}</p>
          <p>{review.sku_ids?.length ? '默认分配 ' + review.sku_ids.length + ' 项许可。' : '仅创建账号。'}</p>
        </> : <p>停止接受新注册，已注册账号不受影响。</p>}
      </div>}
      danger={!review.enabled} loading={saving} onCancel={() => setReview(undefined)}
      onConfirm={() => save(review)} cancelText="继续编辑"
      confirmText={review.enabled ? editing?.enabled ? '确认保存' : '确认启用' : '确认停用'} />}
    </>
  )
}
