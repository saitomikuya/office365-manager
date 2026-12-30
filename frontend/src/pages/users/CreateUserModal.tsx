import React, { useEffect, useMemo, useState } from 'react'
import { Copy, Eye, EyeOff } from 'lucide-react'
import { useUnsaved } from '../../context/LeaveGuard'
import { usePasswordPolicy } from '../../lib/passwordPolicy'
import { api, uncertainWrite } from '../../api/client'
import type { DomainInfo, RoleSummary, SkuInfo } from '../../api/types'
import { CollapsibleSection } from '../../components/CollapsibleSection'
import { PasswordGeneratorInput } from '../../components/PasswordGeneratorInput'
import { useToast } from '../../components/Toast'
import { Badge, Button, Checkbox, Field, Input, Modal, Notice, Select } from '../../ui'
import { copyToClipboard, formatSeatRemaining, generateRandomPassword, isFreeOrViralSku } from '../../utils/format'

function splitAsciiName(displayName: string): { given: string; surname: string } {
  const parts = displayName
    .trim()
    .split(/\s+/)
    .filter((p) => /^[A-Za-z][A-Za-z'-]*$/.test(p))
  if (parts.length >= 2) return { given: parts[0], surname: parts.slice(1).join(' ') }
  return { given: '', surname: '' }
}

function makeFallbackUsername(): string {
  const num = Math.floor(1000 + Math.random() * 9000)
  return `user${num}`
}

export function CreateUserModal({
  open,
  orgId,
  orgName,
  domains,
  defaultDomain,
  skus,
  allRoles,
  ensureAllRoles,
  onClose,
  onCreated,
}: {
  open: boolean
  orgId: string
  orgName: string
  domains: DomainInfo[]
  defaultDomain: string
  skus: SkuInfo[]
  allRoles: RoleSummary[]
  ensureAllRoles: () => void
  onClose: () => void
  onCreated: (created?: {
    id: string
    user_principal_name: string
    display_name: string
    usage_location?: string
    sku_ids: string[]
    licensePending: boolean
    rolePending: boolean
    roles: RoleSummary[]
  }) => void
}) {
  const { showToast } = useToast()
  const [creating, setCreating] = useState(false)
  const [localTouched, setLocalTouched] = useState(false)
  const [skuSearch, setSkuSearch] = useState('')
  const [roleSearch, setRoleSearch] = useState('')
  const [result, setResult] = useState<(Awaited<ReturnType<typeof api.createUser>> & { upn: string }) | null>(null)
  const [pending, setPending] = useState(false)
  const policy = usePasswordPolicy(open)
  const [reveal, setReveal] = useState(false)
  const [formError, setFormError] = useState('')

  const makeInitial = () => ({
    display_name: '',
    given_name: '',
    surname: '',
    local_part: '',
    domain: defaultDomain,
    password: generateRandomPassword(14),
    usage_location: '',
    sku_ids: [] as string[],
    role_definition_ids: [] as string[],
  })

  const [form, setForm] = useState(makeInitial)

  const [baseline, setBaseline] = useState(form)
  const close = useUnsaved(open && !result && !pending && (JSON.stringify(form) !== JSON.stringify(baseline) || policy.overridden), onClose)

  useEffect(() => {
    if (!result || !reveal) return
    const timer = window.setTimeout(() => setReveal(false), 20_000)
    return () => window.clearTimeout(timer)
  }, [result, reveal])

  const filteredSkus = useMemo(() => {
    const q = skuSearch.trim().toLowerCase()
    return skus.filter((s) => !q || s.product_name.toLowerCase().includes(q) || s.sku_part_number.toLowerCase().includes(q))
  }, [skus, skuSearch])

  const filteredRoles = useMemo(() => {
    const q = roleSearch.trim().toLowerCase()
    return allRoles.filter((r) => !q || r.display_name.toLowerCase().includes(q))
  }, [allRoles, roleSearch])

  const resetForAnother = () => {
    setResult(null)
    setReveal(false)
    setLocalTouched(false)
    setFormError('')
    const next = {
      ...makeInitial(), domain: form.domain, usage_location: form.usage_location,
      sku_ids: form.sku_ids.filter(id => skus.some(s => s.sku_id === id && s.available > 0)),
    }
    setForm(next)
    setBaseline(next)
    policy.setChoice(undefined)
    setRoleSearch('')
    setSkuSearch('')
  }

  const publish = (res: Awaited<ReturnType<typeof api.createUser>>) => {
    onCreated({
      id: res.id,
      user_principal_name: res.user_principal_name,
      display_name: form.display_name.trim(),
      usage_location: res.usage_location,
      sku_ids: res.license_status === 'success' ? [...form.sku_ids] : [],
      licensePending: res.license_status === 'pending',
      rolePending: ['pending', 'failed'].includes(res.role_status),
      roles: res.role_status === 'success' ? allRoles.filter(role => form.role_definition_ids.includes(role.id)) : [],
    })
    setResult({ ...res, upn: res.user_principal_name })
  }
  const retryLicense = async () => {
    if (!result || result.license_status !== 'failed' || creating) return
    setCreating(true)
    setFormError('')
    let writing = false
    try {
      const current = await api.getUserDetail(orgId, result.id)
      if (current.licenses_unknown || current.user_principal_name.toLowerCase() !== result.upn.toLowerCase()) {
        setFormError('账号或许可未能核实，请在用户详情确认。')
        return
      }
      const before = current.licenses.map(l => l.sku_id)
      const after = Array.from(new Set([...before, ...form.sku_ids]))
      if (before.length !== after.length) {
        writing = true
        await api.updateUserLicenses(orgId, result.id, after, before)
      }
      publish({ ...result, license_status: 'success', warnings: result.warnings.filter(w => !w.startsWith('许可')) })
      showToast('许可已分配', 'success')
    } catch (err: any) {
      if (writing && uncertainWrite(err)) {
        setResult({ ...result, license_status: 'pending', warnings: result.warnings.filter(w => !w.startsWith('许可')) })
      }
      setFormError(err.message || '未能补配许可')
    } finally { setCreating(false) }
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (creating || result || pending || policy.loading || !domains.some(d => d.id === form.domain)) return
    setFormError('')
    setCreating(true)
    try {
      const res = await api.createUser(orgId, { ...form, force_change_password: policy.required })
      publish(res)
    } catch (err: any) {
      if (uncertainWrite(err)) {
        setPending(true)
        onCreated()
      }
      setFormError(err.message || '创建失败')
    } finally {
      setCreating(false)
    }
  }

  return (
    <Modal
      open={open}
      title={pending ? '账号待核实' : result ? '账号已创建' : '新建用户'}
      subtitle={orgName}
      busy={creating}
      closeOnBackdrop={false}
      onClose={close}
      size="lg"
      footer={
        pending ? <Button variant="primary" disabled={creating} onClick={onClose}>返回名单核实</Button> : result ? (
          <>
            <Button variant="secondary" disabled={creating} onClick={resetForAnother}>
              再建一个
            </Button>
            <Button variant="primary" disabled={creating} onClick={onClose}>
              完成
            </Button>
          </>
        ) : (
          <div className="flex items-center gap-2">
              <Button variant="secondary" onClick={close} disabled={creating}>
                取消
              </Button>
              <Button variant="primary" loading={creating} disabled={policy.loading || !domains.some(d => d.id === form.domain)} type="submit" form="create-user-form">
                创建用户
              </Button>
          </div>
        )
      }
    >
      {pending ? <Notice tone="warning"><div className="break-all">{form.local_part}@{form.domain}</div>
        {formError} 请先查询此账号，勿重复创建。未取得密码时可单独重置。</Notice> : result ? (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <Badge tone="success">账号已创建</Badge>
            {result.license_status !== 'skipped' && <Badge tone={result.license_status === 'success' ? 'success' : 'warning'}>
              {result.license_status === 'success' ? '许可已分配' : result.license_status === 'pending' ? '许可待核实' : '许可未分配'}</Badge>}
            {result.role_status !== 'skipped' && <Badge tone={result.role_status === 'success' ? 'success' : 'warning'}>
              {result.role_status === 'success' ? '角色已分配' : result.role_status === 'pending' ? '角色待核实' : '角色未全部分配'}</Badge>}
          </div>
          <p className="text-xs text-slate-500">请保存初始密码，关闭后不再显示。</p>
          <div className="bg-slate-50 border border-slate-200 rounded-xl p-4 space-y-2 text-xs font-mono">
            <div className="text-slate-800 break-all">{result.upn}</div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-900 break-all">{reveal ? result.password : '••••••••••••'}</span>
              <button
                type="button"
                onClick={() => setReveal((v) => !v)}
                className="inline-flex items-center gap-1 text-blue-600 font-sans hover:underline cursor-pointer"
              >
                {reveal ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                {reveal ? '隐藏' : '显示'}
              </button>
            </div>
          </div>
          <Button
            variant="primary"
            size="sm"
            icon={<Copy className="w-3.5 h-3.5" />}
            onClick={async () => {
              const ok = await copyToClipboard(`${result.upn} ---- ${result.password}`)
              showToast(ok ? '已复制账密' : '复制失败', ok ? 'success' : 'error')
            }}
          >
            复制账密
          </Button>
          {result.license_status === 'failed' && <Button size="sm" className="ml-2" loading={creating} onClick={retryLicense}>仅重试许可</Button>}
          {formError && <Notice tone="warning">{formError}</Notice>}
          {result.warnings.length > 0 && (
            <Notice tone="warning">
              <ul className="list-disc pl-4 space-y-0.5 text-xs">
                {result.warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </Notice>
          )}
        </div>
      ) : (
        <form id="create-user-form" onSubmit={handleSubmit} className="space-y-4">
          {formError && <Notice tone="danger">{formError}</Notice>}

          <div className="space-y-3.5">
            <Field label="显示名称" required>
              <Input
                required
                value={form.display_name}
                placeholder="例如：Zhang San 或 张三"
                onChange={(e) => {
                  const val = e.target.value
                  const suggested = val
                    .trim()
                    .toLowerCase()
                    .replace(/\s+/g, '.')
                    .replace(/[^a-z0-9._-]/g, '')
                    .replace(/\.{2,}/g, '.')
                    .replace(/^[._-]+|[._-]+$/g, '')
                  const split = splitAsciiName(val)
                  const before = splitAsciiName(form.display_name)
                  setForm((prev) => ({
                    ...prev,
                    display_name: val,
                    local_part: localTouched ? prev.local_part : suggested,
                    given_name: prev.given_name === before.given ? split.given : prev.given_name,
                    surname: prev.surname === before.surname ? split.surname : prev.surname,
                  }))
                }}
              />
            </Field>
            <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)] gap-3 items-start">
              <Field
                label="用户名"
                required
                hint={
                  /[\u4e00-\u9fff]/.test(form.display_name) && !form.local_part ? (
                    <span className="inline-flex items-center gap-1.5">
                      中文名需填英文/拼音前缀，
                      <button
                        type="button"
                        onClick={() => {
                          setLocalTouched(true)
                          setForm((prev) => ({ ...prev, local_part: makeFallbackUsername() }))
                        }}
                        className="text-blue-600 hover:underline font-medium cursor-pointer"
                      >
                        随机生成
                      </button>
                    </span>
                  ) : undefined
                }
              >
                <Input
                  required
                  className="font-mono"
                  value={form.local_part}
                  placeholder="zhang.san / 英文或拼音前缀"
                  onChange={(e) => {
                    setLocalTouched(true)
                    setForm({ ...form, local_part: e.target.value })
                  }}
                />
              </Field>
              <Field label="域名" required>
                <Select
                  required
                  title={form.domain ? `@${form.domain}` : undefined}
                  value={form.domain}
                  onChange={(e) => setForm({ ...form, domain: e.target.value })}
                >
                  {domains.map((d) => (
                    <option key={d.id} value={d.id}>
                      @{d.id}
                    </option>
                  ))}
                </Select>
              </Field>
            </div>
          </div>

          <PasswordGeneratorInput
            label="初始密码"
            required
            value={form.password}
            onChange={(val) => setForm({ ...form, password: val })}
          />

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-700 shrink-0 whitespace-nowrap">
                分配许可 {form.sku_ids.length > 0 && `(${form.sku_ids.length})`}
              </span>
              {skus.length > 5 && (
                <Input
                  value={skuSearch}
                  onChange={(e) => setSkuSearch(e.target.value)}
                  placeholder="筛选许可…"
                  className="h-7 w-40 text-xs"
                />
              )}
            </div>
            {(() => {
              const searching = Boolean(skuSearch.trim())
              const primarySkus = searching
                ? filteredSkus
                : filteredSkus.filter((s) => form.sku_ids.includes(s.sku_id) || !isFreeOrViralSku(s))
              const foldedFreeSkus = searching
                ? []
                : filteredSkus.filter((s) => !form.sku_ids.includes(s.sku_id) && isFreeOrViralSku(s))
              const renderSkuRow = (s: SkuInfo) => (
                <label
                  key={s.sku_id}
                  className="flex items-center justify-between px-3 py-2 text-xs hover:bg-slate-50 cursor-pointer gap-2"
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <Checkbox
                      disabled={!form.sku_ids.includes(s.sku_id) && s.available === 0}
                      checked={form.sku_ids.includes(s.sku_id)}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          sku_ids: e.target.checked
                            ? [...prev.sku_ids, s.sku_id]
                            : prev.sku_ids.filter((id) => id !== s.sku_id),
                        }))
                      }
                    />
                    <span className="truncate text-slate-800">{s.product_name}</span>
                  </span>
                  <Badge
                    tone={s.available > 0 ? 'success' : 'neutral'}
                    className="shrink-0 tabular-nums"
                    title={`已用 ${s.used.toLocaleString('zh-CN')} / 总计 ${s.total.toLocaleString('zh-CN')} · 剩 ${s.available.toLocaleString('zh-CN')}`}
                  >
                    {formatSeatRemaining(s.available, s.total)}
                  </Badge>
                </label>
              )
              if (filteredSkus.length === 0) {
                return (
                  <div className="border border-slate-200 rounded-xl py-4 text-xs text-slate-400 text-center">
                    无可用许可证
                  </div>
                )
              }
              return (
                <div className="space-y-2.5">
                  {primarySkus.length > 0 && (
                    <div className="max-h-36 overflow-y-auto border border-slate-200 rounded-xl divide-y divide-slate-100 scrollbar-thin">
                      {primarySkus.map(renderSkuRow)}
                    </div>
                  )}
                  {foldedFreeSkus.length > 0 && (
                    <CollapsibleSection
                      title={`免费与自助试用附带订阅 (${foldedFreeSkus.length})`}
                      defaultOpen={primarySkus.length === 0}
                    >
                      <div className="-mx-3.5 -my-3 divide-y divide-slate-100 max-h-36 overflow-y-auto scrollbar-thin">
                        {foldedFreeSkus.map(renderSkuRow)}
                      </div>
                    </CollapsibleSection>
                  )}
                </div>
              )
            })()}
          </div>

          {policy.error && <Notice tone="warning">默认策略未读取，请核对下方选项。</Notice>}
          <Checkbox checked={policy.required} onChange={e => policy.setChoice(e.target.checked)} label="首次登录须修改密码" />
          <CollapsibleSection
            title="更多选项与角色"
            onExpand={ensureAllRoles}
            summary={[
              form.usage_location ? `地区 ${form.usage_location}` : '自动地区',
              form.role_definition_ids.length ? `${form.role_definition_ids.length} 个角色` : '',
            ]
              .filter(Boolean)
              .join(' · ')}
          >
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <Field label="姓">
                <Input value={form.surname} onChange={(e) => setForm({ ...form, surname: e.target.value })} />
              </Field>
              <Field label="名">
                <Input value={form.given_name} onChange={(e) => setForm({ ...form, given_name: e.target.value })} />
              </Field>
              <Field label="地区代码">
                <Input
                  maxLength={2}
                  placeholder="自动"
                  className="uppercase font-mono"
                  value={form.usage_location}
                  onChange={(e) => setForm({ ...form, usage_location: e.target.value.toUpperCase() })}
                />
              </Field>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-3">
                <span className="text-xs font-medium text-slate-700 shrink-0 whitespace-nowrap">
                  目录角色 {form.role_definition_ids.length > 0 && `(${form.role_definition_ids.length})`}
                </span>
                {allRoles.length > 6 && (
                  <Input
                    value={roleSearch}
                    onChange={(e) => setRoleSearch(e.target.value)}
                    placeholder="搜索角色…"
                    className="h-8 w-44 text-xs"
                  />
                )}
              </div>
              {allRoles.length === 0 ? (
                <div className="border border-dashed border-slate-200 rounded-lg py-3 text-center text-xs text-slate-400">
                  正在读取目录角色…
                </div>
              ) : (
                <div className="max-h-36 overflow-y-auto border border-slate-200 rounded-lg grid grid-cols-1 sm:grid-cols-2 p-1.5 gap-0.5 scrollbar-thin">
                  {filteredRoles.map((r) => (
                    <label
                      key={r.id}
                      className="flex items-center gap-2 px-2 py-1.5 text-xs rounded hover:bg-slate-50 cursor-pointer min-w-0"
                    >
                      <Checkbox
                        checked={form.role_definition_ids.includes(r.id)}
                        onChange={(e) =>
                          setForm((prev) => ({
                            ...prev,
                            role_definition_ids: e.target.checked
                              ? [...prev.role_definition_ids, r.id]
                              : prev.role_definition_ids.filter((id) => id !== r.id),
                          }))
                        }
                      />
                      <span className="truncate">{r.display_name}</span>
                    </label>
                  ))}
                </div>
              )}
            </div>
          </CollapsibleSection>
        </form>
      )}
    </Modal>
  )
}
