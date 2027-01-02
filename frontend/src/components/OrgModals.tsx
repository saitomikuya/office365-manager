import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Eye,
  EyeOff,
  FileDown,
  RefreshCw,
  ShieldCheck,
  Upload,
  Users,
  XCircle,
} from 'lucide-react'
import { api, downloadFile } from '../api/client'
import type { Organization, OrgPermissionCheckResult, TenantSummary, TestCredentialsResult } from '../api/types'
import { useUnsaved } from '../context/LeaveGuard'
import { useOrg } from '../context/OrgContext'
import { markSummaryFailure } from '../lib/inventory'
import { getQueryData, invalidate, prefetchQuery, setQueryData, useQuery } from '../lib/query'
import {
  Badge,
  Button,
  Checkbox,
  ConfirmDialog,
  CopyButton,
  DetailSkeleton,
  Field,
  Input,
  Modal,
  Notice,
  ProgressBar,
  Select,
  StatusDot,
  Textarea,
} from '../ui'
import {
  classifyLicenseAlerts,
  formatDateOnly,
  formatDateTime,
  formatSeatSummary,
  isFreeOrViralSku,
  isUpcomingRenewalAlert,
} from '../utils/format'
import { CollapsibleSection } from './CollapsibleSection'
import { useToast } from './Toast'

interface OrgFormState {
  name: string
  cloud_env: 'global' | 'china'
  tenant_id: string
  client_id: string
  client_secret: string
  notes: string
}

const EMPTY_FORM: OrgFormState = {
  name: '',
  cloud_env: 'global',
  tenant_id: '',
  client_id: '',
  client_secret: '',
  notes: '',
}

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export function OrgFormModal({
  open,
  editingOrg,
  orgs,
  onClose,
  onSaved,
}: {
  open: boolean
  editingOrg: Organization | null
  orgs: Organization[]
  onClose: () => void
  onSaved?: (saved: Organization, opts: { isCreate: boolean; testAfter: boolean }) => void
}) {
  const { showToast } = useToast()
  const { setActiveOrgId, refreshOrgs } = useOrg()

  const [form, setForm] = useState<OrgFormState>(EMPTY_FORM)
  const [formErrors, setFormErrors] = useState<Partial<Record<keyof OrgFormState, string>>>({})
  const [saving, setSaving] = useState(false)
  const [testAfter, setTestAfter] = useState(true)
  const [credTesting, setCredTesting] = useState(false)
  const [credResult, setCredResult] = useState<TestCredentialsResult | null>(null)
  const [showSecret, setShowSecret] = useState(false)
  const [confirmSameTenant, setConfirmSameTenant] = useState(false)
  const [changing, setChanging] = useState(false)
  const impact = useQuery(changing && editingOrg ? 'impact:' + editingOrg.id : null,
    signal => api.impact(editingOrg!.id, signal), { staleTime: 0 })
  const counts = impact.data
  const newIdentity = !!editingOrg && (editingOrg.cloud_env !== form.cloud_env ||
    editingOrg.tenant_id !== form.tenant_id || editingOrg.client_id !== form.client_id)
  const dirty = !!form.client_secret || (Object.keys(EMPTY_FORM) as (keyof OrgFormState)[]).some(k =>
    k !== 'client_secret' && form[k] !== (editingOrg || EMPTY_FORM)[k])
  const close = useUnsaved(open && dirty, onClose)

  useEffect(() => {
    if (!open) return
    if (editingOrg) {
      setForm({
        name: editingOrg.name,
        cloud_env: editingOrg.cloud_env,
        tenant_id: editingOrg.tenant_id,
        client_id: editingOrg.client_id,
        client_secret: '',
        notes: editingOrg.notes || '',
      })
    } else {
      setForm(EMPTY_FORM)
      setTestAfter(true)
    }
    setFormErrors({})
    setCredResult(null)
    setChanging(false)
    setShowSecret(false)
    setConfirmSameTenant(false)
  }, [open, editingOrg])

  const { dupApiOrg, sameTenantOrgs } = useMemo(() => {
    const tid = form.tenant_id.trim().toLowerCase()
    const cid = form.client_id.trim().toLowerCase()
    if (!tid) return { dupApiOrg: null as Organization | null, sameTenantOrgs: [] as Organization[] }
    const candidates = orgs.filter(
      (o) =>
        o.id !== editingOrg?.id &&
        o.cloud_env === form.cloud_env &&
        o.tenant_id.trim().toLowerCase() === tid,
    )
    const exact = cid ? candidates.find((o) => o.client_id.trim().toLowerCase() === cid) || null : null
    return {
      dupApiOrg: exact,
      sameTenantOrgs: exact ? [] : candidates,
    }
  }, [orgs, editingOrg?.id, form.cloud_env, form.tenant_id, form.client_id])

  const validateForm = (forTest = false) => {
    const errs: Partial<Record<keyof OrgFormState, string>> = {}
    if (!forTest && !form.name.trim()) errs.name = '请填写组织名称'
    if (!GUID_RE.test(form.tenant_id.trim())) errs.tenant_id = '请输入有效的 GUID 格式'
    if (!GUID_RE.test(form.client_id.trim())) errs.client_id = '请输入有效的 GUID 格式'
    if (!editingOrg && !form.client_secret.trim()) errs.client_secret = '请填写应用密钥值'
    if (!forTest && dupApiOrg) {
      errs.client_id = `该 API 配置已存在于组织「${dupApiOrg.name}」，请勿重复添加`
    }
    setFormErrors(errs)
    if (!forTest && !dupApiOrg && sameTenantOrgs.length > 0 && !confirmSameTenant) {
      showToast('检测到相同租户已存在，请先勾选下方确认后再保存', 'warning')
      return false
    }
    return Object.keys(errs).length === 0
  }

  const handleTestCredentials = async () => {
    if (!validateForm(true)) return
    setCredTesting(true)
    setCredResult(null)
    try {
      const res = await api.testCredentials({
        cloud_env: form.cloud_env,
        tenant_id: form.tenant_id.trim(),
        client_id: form.client_id.trim(),
        client_secret: form.client_secret.trim() || undefined,
        org_id: editingOrg?.id,
      })
      setCredResult(res)
    } catch (err: any) {
      setCredResult({ ok: false, latency_ms: null, error: err.message || '检测失败' })
    } finally {
      setCredTesting(false)
    }
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    if (saving || credTesting || !validateForm(false)) return
    if (newIdentity || (editingOrg && form.client_secret.trim())) {
      setChanging(true)
      return
    }
    await save()
  }

  const save = async () => {
    if (saving) return
    setSaving(true)
    try {
      const allowDupTenant = sameTenantOrgs.length > 0 && confirmSameTenant
      let saved: Organization
      const isCreate = !editingOrg
      if (editingOrg) {
        const body: Record<string, any> = {
          name: form.name.trim(),
          cloud_env: form.cloud_env,
          tenant_id: form.tenant_id.trim(),
          client_id: form.client_id.trim(),
          notes: form.notes,
          allow_duplicate_tenant: allowDupTenant,
        }
        if (form.client_secret.trim()) body.client_secret = form.client_secret.trim()
        saved = await api.updateOrg(editingOrg.id, body)
        for (const key of ['summary', 'meta', 'users', 'recycle', 'badges', 'roles']) invalidate(`${key}:${editingOrg.id}`, true)
        showToast('已更新', 'success')
      } else {
        saved = await api.createOrg({
          name: form.name.trim(),
          cloud_env: form.cloud_env,
          tenant_id: form.tenant_id.trim(),
          client_id: form.client_id.trim(),
          client_secret: form.client_secret.trim(),
          notes: form.notes,
          allow_duplicate_tenant: allowDupTenant,
        })
        setActiveOrgId(saved.id)
        showToast('已添加组织', 'success')
      }
      onClose()
      invalidate('overview:', true)
      invalidate('sr:', true)
      invalidate('dashboard:')
      await refreshOrgs()
      onSaved?.(saved, { isCreate, testAfter })
    } catch (err: any) {
      showToast(err.message || '保存失败', 'error')
    } finally {
      setSaving(false)
      setChanging(false)
    }
  }

  return <>
    <Modal
      open={open}
      title={editingOrg ? '编辑组织' : '新增组织'}
      subtitle="应用密钥加密存储，保存后不再回显。"
      busy={saving || credTesting}
      closeOnBackdrop={false}
      onClose={close}
      size="md"
      footer={
        <div className="w-full flex flex-col-reverse sm:flex-row sm:items-center sm:justify-between gap-2">
          <Button
            variant="secondary"
            size="sm"
            className="w-full sm:w-auto"
            loading={credTesting}
            disabled={saving}
            icon={<RefreshCw className="w-3.5 h-3.5" />}
            onClick={handleTestCredentials}
          >
            {credTesting ? '检测中…' : '测试连接'}
          </Button>
          <div className="grid grid-cols-2 sm:flex sm:items-center gap-2">
            <Button variant="secondary" onClick={close} disabled={saving || credTesting}>
              取消
            </Button>
            <Button
              variant="primary"
              loading={saving}
              disabled={credTesting || Boolean(dupApiOrg) || (sameTenantOrgs.length > 0 && !confirmSameTenant)}
              type="submit"
              form="org-form"
            >
              保存
            </Button>
          </div>
        </div>
      }
    >
      <form id="org-form" onSubmit={handleSave} className="space-y-4">
        <fieldset disabled={saving || credTesting} className="min-w-0 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <Field label="组织名称" required error={formErrors.name}>
              <Input
                value={form.name}
                invalid={Boolean(formErrors.name)}
                placeholder="例如：主租户"
                onChange={(e) => {
                  setForm({ ...form, name: e.target.value })
                  setFormErrors((prev) => ({ ...prev, name: undefined }))
                }}
              />
            </Field>
            <Field label="云环境" required>
              <Select
                value={form.cloud_env}
                onChange={(e) => {
                  setForm({ ...form, cloud_env: e.target.value as 'global' | 'china' })
                  setConfirmSameTenant(false)
                  setCredResult(null)
                }}
              >
                <option value="global">国际版 (Global)</option>
                <option value="china">世纪互联 (21Vianet)</option>
              </Select>
            </Field>
          </div>

          <Field label="目录 (Tenant) ID" required error={formErrors.tenant_id}>
            <Input
              className="font-mono"
              invalid={Boolean(formErrors.tenant_id)}
              placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
              value={form.tenant_id}
              onChange={(e) => {
                setForm({ ...form, tenant_id: e.target.value.trim() })
                setFormErrors((prev) => ({ ...prev, tenant_id: undefined }))
                setConfirmSameTenant(false)
                setCredResult(null)
              }}
            />
          </Field>

          <Field label="应用程序 (Client) ID" required error={formErrors.client_id}>
            <Input
              className="font-mono"
              invalid={Boolean(formErrors.client_id)}
              placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
              value={form.client_id}
              onChange={(e) => {
                setForm({ ...form, client_id: e.target.value.trim() })
                setFormErrors((prev) => ({ ...prev, client_id: undefined }))
                setCredResult(null)
              }}
            />
          </Field>

          {dupApiOrg ? (
            <Notice tone="danger">
              该 API 配置（Tenant ID + Client ID）已存在于组织「{dupApiOrg.name}」，不允许重复添加。
            </Notice>
          ) : sameTenantOrgs.length > 0 ? (
            <div className="space-y-2">
              <Notice tone="warning">
                相同租户（Tenant ID）已存在于组织「{sameTenantOrgs.map((o) => o.name).join('、')}」，请确认是否避免重复添加同一租户。
              </Notice>
              <Checkbox
                checked={confirmSameTenant}
                onChange={(e) => setConfirmSameTenant(e.target.checked)}
                label="我已确认该租户已存在，仍要使用不同应用凭证继续保存"
              />
            </div>
          ) : null}

          <Field
            label={editingOrg ? '客户端密钥（留空保留原密钥）' : '客户端密钥 (Client Secret)'}
            required={!editingOrg}
            error={formErrors.client_secret}
          >
            <div className="relative">
              <Input
                type={showSecret ? 'text' : 'password'}
                className="font-mono pr-10"
                invalid={Boolean(formErrors.client_secret)}
                placeholder={editingOrg ? '••••••••' : '输入 Entra 应用密钥值'}
                value={form.client_secret}
                onChange={(e) => {
                  setForm({ ...form, client_secret: e.target.value })
                  setFormErrors((prev) => ({ ...prev, client_secret: undefined }))
                  setCredResult(null)
                }}
              />
              <button
                type="button"
                onClick={() => setShowSecret((v) => !v)}
                aria-label={showSecret ? '隐藏密钥' : '显示密钥'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                {showSecret ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </Field>

          <Field label="备注">
            <Textarea
              rows={2}
              value={form.notes}
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
            />
          </Field>

          {!editingOrg && (
            <Checkbox
              checked={testAfter}
              onChange={(e) => setTestAfter(e.target.checked)}
              label="保存后自动检测连接"
            />
          )}

          {credResult && (
            <Notice tone={credResult.ok ? 'success' : 'danger'}>
              {credResult.ok ? (
                <span className="font-medium">
                  连接测试通过{credResult.latency_ms ? `（延迟 ${credResult.latency_ms}ms）` : ''}
                </span>
              ) : (
                <span className="break-words">
                  {credResult.error || '连接失败，请核对凭证与云环境'}
                </span>
              )}
            </Notice>
          )}

          <CollapsibleSection title="如何获取凭证？">
            <div className="text-xs text-slate-600 space-y-2 leading-relaxed">
              <p>1. 在 Microsoft Entra 管理中心注册应用，添加以下 <strong>Microsoft Graph 应用程序权限</strong> 并授予管理员同意：</p>
              <ul className="list-disc pl-4 space-y-0.5 font-mono text-[12.5px] text-slate-700">
                <li>User.ReadWrite.All</li>
                <li>Directory.ReadWrite.All</li>
                <li>RoleManagement.ReadWrite.Directory</li>
                <li>Organization.Read.All</li>
                <li>Domain.Read.All</li>
              </ul>
              <p>2. 在「角色和管理员」中为该应用的企业应用程序（Service Principal）分配以下目录角色：</p>
              <ul className="list-disc pl-4 space-y-0.5 text-[12.5px] text-slate-700">
                <li><code className="font-mono">User Administrator</code>（用户管理员，<strong>重置密码必填</strong>）</li>
                <li><code className="font-mono">Privileged Role Administrator</code>（特权角色管理员，管理角色推荐）</li>
              </ul>
              <p className="text-slate-500">中国版租户请选择「世纪互联」。</p>
            </div>
          </CollapsibleSection>
        </fieldset>
      </form>
    </Modal>
    <ConfirmDialog open={open && changing} title={newIdentity ? '确认更换租户或应用' : '确认更新应用密钥'}
      message={<><strong className="break-all">{editingOrg?.name}</strong> 将使用新凭证，旧概况会失效。
        {newIdentity && <div className="break-all mt-2">目标租户 {form.tenant_id}<br />应用 {form.client_id}</div>}</>}
      extra={!counts ? <p role="status">{impact.error || '正在核对关联数据…'}</p> : <Notice tone="warning">
        关联入口 {counts.campaigns} 个 · 未结束任务 {counts.tasks} 个 · 待核实注册 {counts.pending} 条
        {newIdentity && !!counts.campaigns && <div>关联入口将暂停。请核实域名、许可后重新开放。</div>}
        {!!(counts.tasks || (newIdentity && counts.pending)) && <div>请先处理未完成的任务或注册。</div>}
      </Notice>}
      danger={newIdentity} requireText={newIdentity ? editingOrg?.name : undefined} confirmText="确认更换"
      disabled={impact.fetching || !!impact.error || !counts || !!counts.tasks || (newIdentity && !!counts.pending)}
      loading={saving} onConfirm={save} onCancel={() => setChanging(false)} />
  </>
}

export function OrgImportModal({
  open,
  onClose,
  onImported,
}: {
  open: boolean
  onClose: () => void
  onImported?: () => void
}) {
  const { showToast } = useToast()
  const { refreshOrgs } = useOrg()
  const fileRef = useRef<HTMLInputElement>(null)

  const [dragging, setDragging] = useState(false)
  const [importFile, setImportFile] = useState<File | null>(null)
  const [importing, setImporting] = useState(false)
  const [importResult, setImportResult] = useState<{ added: number; errors: string[]; names?: string[] } | null>(null)

  useEffect(() => {
    if (!open) return
    setDragging(false)
    setImportFile(null)
    setImportResult(null)
    if (fileRef.current) fileRef.current.value = ''
  }, [open])

  const chooseFile = (file: File) => {
    if (importing) return
    setImportResult(null)
    setImportFile(null)
    if (fileRef.current) fileRef.current.value = ''
    if (!/\.(csv|json)$/i.test(file.name) || file.size > 10 * 1024 * 1024 || !file.size) {
      showToast('请选择非空的 CSV 或 JSON 文件，最大 10 MB。', 'warning')
      return
    }
    setImportFile(file)
  }

  const processImportFile = async (file: File) => {
    if (importing) return
    setImporting(true)
    setImportResult(null)
    try {
      const preview = !importResult
      const res = await api.importOrgs(file, preview)
      setImportResult(res)
      if (preview) return
      setImportFile(null)
      invalidate('overview:', true)
      invalidate('sr:', true)
      invalidate('dashboard:')
      await refreshOrgs()
      if (res.added > 0) {
        onImported?.()
        if (res.errors.length === 0) {
          showToast(`已导入 ${res.added} 个组织`, 'success')
        }
      }
    } catch (err: any) {
      showToast(err.message || '导入失败', 'error')
    } finally {
      setImporting(false)
      if (fileRef.current) fileRef.current.value = ''
    }
  }

  return (
    <Modal
      open={open}
      title="导入组织配置"
      subtitle="先预览再导入，重复配置将跳过。"
      onClose={() => {
        setImportFile(null)
        onClose()
      }}
      busy={importing}
      size="md"
      footer={
        <div className="w-full flex flex-wrap items-center justify-between gap-2">
          <Button
            size="sm"
            variant="ghost"
            icon={<FileDown className="w-3.5 h-3.5" />}
            onClick={() =>
              downloadFile('/api/orgs/template', 'organizations_template.csv').catch((e) =>
                showToast(e.message, 'error'),
              )
            }
          >
            下载模板
          </Button>
          <div className="flex items-center gap-2">
            <Button
              onClick={() => {
                setImportFile(null)
                onClose()
              }}
              disabled={importing}
            >
              关闭
            </Button>
            <Button
              variant="primary"
              loading={importing}
              disabled={!importFile || importResult?.added === 0}
              onClick={() => importFile && processImportFile(importFile)}
            >
              {importFile && importResult ? '确认导入 ' + importResult.added + ' 个' : '预览导入'}
            </Button>
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        <input
          ref={fileRef}
          type="file"
          accept=".csv,.json"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0]
            if (f) chooseFile(f)
          }}
        />
        <button
          type="button"
          disabled={importing}
          onDragOver={(e) => {
            e.preventDefault()
            setDragging(true)
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault()
            setDragging(false)
            const f = e.dataTransfer.files?.[0]
            if (f) chooseFile(f)
          }}
          onClick={() => !importing && fileRef.current?.click()}
          className={`w-full border-2 border-dashed break-all rounded-xl p-8 text-center transition-colors cursor-pointer ${
            dragging ? 'border-blue-500 bg-blue-50' : 'border-slate-200 hover:border-slate-300 bg-slate-50/50'
          }`}
        >
          <Upload className="w-6 h-6 text-slate-400 mx-auto mb-2" />
          <div className="text-sm font-medium text-slate-800">
            {importing ? '正在处理…' : importFile?.name || '选择文件或拖到这里'}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {importFile ? '点击可重新选择' : 'CSV 或 JSON，最大 10 MB'}
          </div>
        </button>

        {importResult && (
          <div className="space-y-2.5">
            <Notice tone={importResult.errors.length ? 'warning' : 'success'}>
              {importFile ? '预计新增' : '已导入'} {importResult.added} 个组织
              {importResult.errors.length ? `，${importResult.errors.length} 条异常` : ''}
            </Notice>
            {importFile && !!importResult.names?.length && <div className="text-sm max-h-32 overflow-y-auto break-all">
              {importResult.names.join('、')}
            </div>}
            {importResult.errors.length > 0 && (
              <div className="max-h-44 overflow-y-auto border border-amber-200 rounded-xl p-3 bg-amber-50/40 text-xs text-amber-900 space-y-1 scrollbar-thin">
                {importResult.errors.map((m, i) => (
                  <div key={i}>{m}</div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  )
}

export function OrgSummaryModal({
  open,
  org,
  initialData,
  checkingPermissions = false,
  onClose,
  onCheckPermissions,
  onManageUsers,
  onRefreshed,
}: {
  open: boolean
  org: Organization | null
  initialData?: TenantSummary | null
  checkingPermissions?: boolean
  onClose: () => void
  onCheckPermissions?: (org: Organization) => void
  onManageUsers: (org: Organization) => void
  onRefreshed?: (org: Organization, summary: TenantSummary) => void
}) {
  const { showToast } = useToast()
  const { mergeOrgStatus, refreshOrgs } = useOrg()

  const [loading, setLoading] = useState(false)
  const [data, setData] = useState<TenantSummary | null>(null)
  const [outdated, setOutdated] = useState(false)
  const seqRef = useRef(0)

  const load = async (target: Organization, forceRefresh = false) => {
    const seq = ++seqRef.current
    setLoading(true)
    const cacheKey = `summary:${target.id}`
    if (!forceRefresh) {
      setOutdated(false)
      setData(initialData ?? getQueryData<TenantSummary>(cacheKey) ?? null)
    }
    try {
      const res = forceRefresh
        ? await api.getOrgSummary(target.id, true)
        : await prefetchQuery(cacheKey, () => api.getOrgSummary(target.id), 120_000)
      if (!res) throw new Error('概况读取失败，请检查组织连接后重试。')
      if (seq !== seqRef.current) return
      setOutdated(false)
      setData(res)
      if (res.organization) mergeOrgStatus({ ...res.organization, default_domain: res.overview.default_domain })
      onRefreshed?.(target, res)
      if (forceRefresh) {
        setQueryData(cacheKey, res)
        showToast('已刷新', 'success')
        void refreshOrgs()
      }
    } catch (err: any) {
      if (seq === seqRef.current) {
        showToast(err.message || '获取概况失败', 'error')
        const canKeep = forceRefresh ? !!data : !!(initialData ?? getQueryData<TenantSummary>(cacheKey))
        setOutdated(true)
        markSummaryFailure(target.id, err)
        if (!canKeep) onClose()
      }
    } finally {
      if (seq === seqRef.current) setLoading(false)
    }
  }

  useEffect(() => {
    if (!open || !org) return
    void load(org, false)
    return () => {
      ++seqRef.current
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, org?.id])

  return (
    <Modal
      open={open}
      title={org ? org.name : '租户概况'}
      subtitle={data ? [data.tenant_display_name, data.country_code].filter(Boolean).join(' · ') : org?.cloud_env_label}
      onClose={() => {
        ++seqRef.current
        onClose()
      }}
      size="lg"
      footer={
        org && (
          <div className="w-full grid grid-cols-2 sm:flex sm:items-center sm:justify-between gap-2">
            <div className="contents sm:flex sm:items-center sm:gap-2">
              {onCheckPermissions && (
                <Button
                  size="sm"
                  variant="secondary"
                  className="w-full sm:w-auto sm:min-w-[88px]"
                  loading={checkingPermissions}
                  icon={<ShieldCheck className="w-3.5 h-3.5" />}
                  onClick={() => onCheckPermissions(org)}
                >
                  检测权限
                </Button>
              )}
              <Button
                size="sm"
                variant="secondary"
                className={`${onCheckPermissions ? '' : 'col-span-2 sm:col-span-1 '}w-full sm:w-auto sm:min-w-[88px]`}
                loading={loading}
                icon={<RefreshCw className="w-3.5 h-3.5" />}
                onClick={() => void load(org, true)}
              >
                刷新
              </Button>
            </div>
            <Button
              size="sm"
              variant="primary"
              className="col-span-2 sm:col-span-1 w-full sm:w-auto sm:min-w-[96px]"
              icon={<Users className="w-3.5 h-3.5" />}
              onClick={() => onManageUsers(org)}
            >
              管理用户
            </Button>
          </div>
        )
      }
    >
      <div className="space-y-3.5">
        {org && (
          <div className="bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1 text-xs text-slate-500">
            <span className="inline-flex items-center gap-1 min-w-0">
              <span className="shrink-0">Tenant ID:</span>
              <code className="font-mono text-slate-700 truncate">{org.tenant_id}</code>
              <CopyButton value={org.tenant_id} label="复制 Tenant ID" />
            </span>
            <span className="inline-flex items-center gap-1 min-w-0">
              <span className="shrink-0">Client ID:</span>
              <code className="font-mono text-slate-700 truncate">{org.client_id}</code>
              <CopyButton value={org.client_id} label="复制 Client ID" />
            </span>
          </div>
        )}

        {loading && !data ? (
          <DetailSkeleton />
        ) : data ? (
          <div className="space-y-3.5">
            {outdated && <Notice tone="warning">更新失败，以下为 {formatDateTime(data.overview.checked_at)} 的概况。</Notice>}
            {!!data.incomplete.length && <Notice tone="warning">{data.incomplete.join('、')}未核实。可检测权限或稍后刷新。</Notice>}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              <div className="bg-slate-50 rounded-xl p-3 border border-slate-200">
                <div className="text-xs text-slate-500">总用户数</div>
                <div className="text-xl font-semibold text-slate-900 mt-0.5 tabular-nums">
                  {data.total_users ?? '—'}
                </div>
              </div>
              <div className="bg-slate-50 rounded-xl p-3 border border-slate-200">
                <div className="text-xs text-slate-500">全局管理员</div>
                <div className="text-xl font-semibold text-rose-600 mt-0.5 tabular-nums">
                  {data.global_admin_count ?? '—'}
                </div>
              </div>
              <div className="bg-slate-50 rounded-xl p-3 border border-slate-200">
                <div className="text-xs text-slate-500">特权管理员</div>
                <div className="text-xl font-semibold text-amber-600 mt-0.5 tabular-nums">
                  {data.privileged_admin_count ?? '—'}
                </div>
              </div>
              <div className="bg-slate-50 rounded-xl p-3 border border-slate-200">
                <div className="text-xs text-slate-500">地区 / 预警</div>
                <div className="text-xl font-semibold text-slate-900 mt-0.5 flex items-center gap-2">
                  <span>{data.country_code || '—'}</span>
                  {(() => {
                    const { seriousCount, renewalCount } = classifyLicenseAlerts(data.licenses)
                    if (seriousCount > 0) {
                      return (
                        <Badge tone="warning">
                          <AlertTriangle className="w-3 h-3" />
                          {seriousCount}
                        </Badge>
                      )
                    }
                    if (renewalCount > 0) {
                      return (
                        <span className="text-[11.5px] font-normal text-slate-400 bg-slate-100 px-2 py-0.5 rounded-full whitespace-nowrap">
                          近期续期
                        </span>
                      )
                    }
                    return null
                  })()}
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <h4 className="text-xs font-semibold text-slate-600">已验证域名</h4>
              <div className="flex flex-wrap gap-1.5">
                {data.verified_domains.map((d) => (
                  <Badge key={d.id} tone={d.is_default ? 'primary' : 'neutral'}>
                    {d.id}
                    {d.is_default ? ' (默认)' : ''}
                  </Badge>
                ))}
              </div>
            </div>

            <div className="space-y-1.5">
              <h4 className="text-xs font-semibold text-slate-600">订阅许可证</h4>
              {data.licenses.length === 0 ? (
                <div className="border border-slate-200 rounded-xl py-6 text-center text-xs text-slate-400">
                  无订阅信息
                </div>
              ) : (
                (() => {
                  const hasSerious = (l: TenantSummary['licenses'][number]) =>
                    l.alerts.some((a) => !isUpcomingRenewalAlert(a))
                  const coreLics = data.licenses.filter((l) => !isFreeOrViralSku(l) || hasSerious(l))
                  const freeLics = data.licenses.filter((l) => isFreeOrViralSku(l) && !hasSerious(l))
                  const renderLicRow = (lic: TenantSummary['licenses'][number]) => {
                    const seriousAlerts = lic.alerts.filter((a) => !isUpcomingRenewalAlert(a))
                    const hasUpcomingRenewal = lic.alerts.some(isUpcomingRenewalAlert)
                    const hasHighlight = seriousAlerts.length > 0 || lic.suspended > 0 || lic.warning > 0
                    return (
                      <div key={lic.sku_id} className={`p-3 space-y-1.5 ${hasHighlight ? 'bg-amber-50/35' : ''}`}>
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="text-sm font-medium text-slate-900">{lic.product_name}</div>
                            <div className="text-[12.5px] font-mono text-slate-400">{lic.sku_part_number}</div>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <Badge
                              tone={
                                lic.capability_status === 'Enabled'
                                  ? 'success'
                                  : lic.capability_status === 'Warning'
                                    ? 'warning'
                                    : 'danger'
                              }
                            >
                              {lic.status_label}
                            </Badge>
                            {lic.renewal_date && (
                              <span className="text-[12.5px] text-slate-500 tabular-nums">
                                {formatDateOnly(lic.renewal_date)}
                                {hasUpcomingRenewal &&
                                  lic.days_until_renewal !== null &&
                                  lic.days_until_renewal >= 0 && (
                                    <span
                                      className={
                                        lic.days_until_renewal <= 3
                                          ? 'ml-1 text-amber-600/80'
                                          : 'ml-1 text-slate-400'
                                      }
                                    >
                                      ({lic.days_until_renewal === 0 ? '今日续期' : `${lic.days_until_renewal} 天后续期`})
                                    </span>
                                  )}
                              </span>
                            )}
                          </div>
                        </div>
                        <div className="flex flex-col sm:flex-row sm:items-center gap-1.5 sm:gap-3">
                          <ProgressBar
                            value={lic.usage_percent}
                            tone={lic.is_low_stock ? 'warning' : 'primary'}
                            className="flex-1"
                          />
                          <span className="self-end sm:self-auto text-xs text-slate-600 tabular-nums shrink-0">
                            {formatSeatSummary(lic.used, lic.available, lic.total)}
                          </span>
                        </div>
                        {(seriousAlerts.length > 0 || lic.suspended > 0 || lic.warning > 0) && (
                          <div className="flex flex-wrap gap-1.5">
                            {!!(lic.suspended || lic.warning) && (
                              <Badge tone="warning">
                                暂停 {lic.suspended} · 警告 {lic.warning}
                              </Badge>
                            )}
                            {seriousAlerts.map((a, i) => (
                              <Badge key={i} tone="warning">
                                {a}
                              </Badge>
                            ))}
                          </div>
                        )}
                      </div>
                    )
                  }
                  return (
                    <div className="space-y-3">
                      {coreLics.length > 0 && (
                        <div className="border border-slate-200 rounded-xl overflow-hidden divide-y divide-slate-100">
                          {coreLics.map(renderLicRow)}
                        </div>
                      )}
                      {freeLics.length > 0 && (
                        <CollapsibleSection
                          title={`免费与自助试用附带订阅 (${freeLics.length})`}
                          summary="点击展开"
                          defaultOpen={coreLics.length === 0}
                        >
                          <div className="-mx-3.5 -my-3 divide-y divide-slate-100">
                            {freeLics.map(renderLicRow)}
                          </div>
                        </CollapsibleSection>
                      )}
                    </div>
                  )
                })()
              )}
            </div>
          </div>
        ) : null}
      </div>
    </Modal>
  )
}

export function OrgPermissionModal({
  open,
  title,
  results,
  onClose,
  onRecheck,
  rechecking = false,
}: {
  open: boolean
  title: string
  results: OrgPermissionCheckResult[]
  onClose: () => void
  onRecheck?: (orgId: string) => void
  rechecking?: boolean
}) {
  const isSingle = results.length === 1
  const [expandedPermIds, setExpandedPermIds] = useState<Record<string, boolean>>({})

  useEffect(() => {
    if (!open) return
    if (results.length === 1) {
      setExpandedPermIds({ [results[0].org_id]: true })
      return
    }
    const next: Record<string, boolean> = {}
    for (const r of results) {
      if (r.ok && r.status !== 'full') next[r.org_id] = true
    }
    setExpandedPermIds(next)
  }, [open, results])

  return (
    <Modal
      open={open}
      title={title}
      subtitle="校验 Microsoft Graph 连通性、活跃正式订阅、JWT 应用程序权限与 Entra ID 目录角色。"
      size="lg"
      onClose={onClose}
      footer={
        <div className="w-full flex items-center justify-between gap-2">
          {!isSingle && results.some((r) => r.ok) ? (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                const okIds = results.filter((r) => r.ok).map((r) => r.org_id)
                const allOpen = okIds.every((id) => expandedPermIds[id])
                if (allOpen) {
                  setExpandedPermIds({})
                } else {
                  const next: Record<string, boolean> = {}
                  for (const id of okIds) next[id] = true
                  setExpandedPermIds(next)
                }
              }}
            >
              {results.filter((r) => r.ok).every((r) => expandedPermIds[r.org_id])
                ? '全部折叠'
                : '全部展开'}
            </Button>
          ) : isSingle && onRecheck ? (
            <Button
              size="sm"
              variant="secondary"
              loading={rechecking}
              icon={<RefreshCw className="w-3.5 h-3.5" />}
              onClick={() => onRecheck(results[0].org_id)}
            >
              重新检测
            </Button>
          ) : (
            <span />
          )}
          <Button variant="primary" size="sm" onClick={onClose}>
            关闭
          </Button>
        </div>
      }
    >
      <div className="space-y-3">
        {results.map((res) => {
          const canToggle = res.ok && !isSingle
          const isExpanded = res.ok && (isSingle || Boolean(expandedPermIds[res.org_id]))
          const coreLics = res.active_core_licenses || []
          const hasActiveCore = Boolean(res.has_active_core_licenses ?? coreLics.length > 0)
          const toggleExpand = () => {
            if (!canToggle) return
            setExpandedPermIds((prev) => ({ ...prev, [res.org_id]: !prev[res.org_id] }))
          }
          return (
            <div key={res.org_id} className="border border-slate-200 rounded-xl overflow-hidden bg-slate-50/40">
              <div className="p-3.5 space-y-2.5">
                <div
                  role={canToggle ? 'button' : undefined}
                  tabIndex={canToggle ? 0 : undefined}
                  aria-expanded={canToggle ? isExpanded : undefined}
                  onClick={canToggle ? toggleExpand : undefined}
                  onKeyDown={
                    canToggle
                      ? (e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault()
                            toggleExpand()
                          }
                        }
                      : undefined
                  }
                  className={`flex flex-wrap items-center justify-between gap-2 ${canToggle ? 'cursor-pointer select-none' : ''}`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    {canToggle &&
                      (isExpanded ? (
                        <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
                      ))}
                    <StatusDot status={res.ok ? 'ok' : 'error'} />
                    <span className="font-semibold text-slate-900 truncate">{res.org_name}</span>
                    {res.latency_ms !== null && (
                      <span className="text-xs text-slate-500 tabular-nums">{res.latency_ms} ms</span>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {res.ok && (
                      <Badge tone={hasActiveCore ? 'primary' : 'warning'}>
                        {hasActiveCore ? `活跃订阅 ${coreLics.length}` : '无活跃订阅'}
                      </Badge>
                    )}
                    <Badge
                      tone={res.status === 'full' ? 'success' : res.status === 'partial' ? 'warning' : 'danger'}
                    >
                      {res.status === 'full'
                        ? '授权完整'
                        : res.status === 'partial'
                          ? res.directory_roles_unknown
                            ? '角色未核实'
                            : `缺 ${res.missing_required.length} 项必填`
                          : '连接异常'}
                    </Badge>
                  </div>
                </div>

                {!res.ok && res.error && <Notice tone="danger">{res.error}</Notice>}

                {res.ok && (
                  <div className={`${canToggle ? 'pl-6' : ''} flex flex-wrap items-center gap-1.5 text-xs`}>
                    {hasActiveCore ? (
                      coreLics.map((lic) => (
                        <span
                          key={lic.sku_id || lic.sku_part_number}
                          title={`已用 ${lic.used.toLocaleString('zh-CN')} / 总计 ${lic.total.toLocaleString('zh-CN')} · 剩 ${lic.available.toLocaleString('zh-CN')}`}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-white border border-slate-200 text-slate-700 tabular-nums"
                        >
                          <span className="font-medium text-slate-800">{lic.product_name}</span>
                          <span className="text-slate-400">·</span>
                          <span>
                            {lic.used.toLocaleString('zh-CN')} / {lic.total.toLocaleString('zh-CN')}
                          </span>
                          {lic.capability_status === 'Warning' && (
                            <span className="text-amber-600 ml-0.5">({lic.status_label})</span>
                          )}
                        </span>
                      ))
                    ) : (
                      <span className="text-slate-500">暂无活跃正式订阅</span>
                    )}
                  </div>
                )}
              </div>

              {isExpanded && (
                <div className="px-3.5 pb-3.5 pt-3 border-t border-slate-200 bg-white grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <div className="space-y-1.5">
                    <div className="font-medium text-slate-700">Graph 应用程序权限 (5)</div>
                    <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
                      {res.app_permissions.map((p) => (
                        <div key={p.name} className="px-2.5 py-1.5 flex items-center justify-between gap-2">
                          <div className="min-w-0">
                            <div className="font-mono text-[12px] text-slate-800 truncate">{p.name}</div>
                            <div className="text-[11.5px] text-slate-500 truncate">{p.label}</div>
                          </div>
                          {p.granted ? (
                            <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                          ) : (
                            <XCircle className="w-4 h-4 text-rose-600 shrink-0" />
                          )}
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="font-medium text-slate-700">Entra ID 目录角色 (2)</div>
                    <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
                      {res.directory_roles.map((r) => (
                        <div key={r.name} className="px-2.5 py-1.5 flex items-center justify-between gap-2">
                          <div className="min-w-0">
                            <div className="font-mono text-[12px] text-slate-800 truncate">
                              {r.name}
                              {!r.required && <span className="font-sans text-slate-400 ml-1">(推荐)</span>}
                            </div>
                            <div className="text-[11.5px] text-slate-500 truncate">{r.label}</div>
                          </div>
                          {r.unknown ? (
                            <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0" />
                          ) : r.granted ? (
                            <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                          ) : (
                            <XCircle className={`w-4 h-4 shrink-0 ${r.required ? 'text-rose-600' : 'text-amber-500'}`} />
                          )}
                        </div>
                      ))}
                    </div>
                    {res.directory_roles_unknown && res.directory_roles_error && (
                      <div className="text-[11.5px] text-amber-700 break-words">
                        无法核实目录角色：{res.directory_roles_error}
                      </div>
                    )}
                    {!res.directory_roles_unknown && res.missing_required.length > 0 && (
                      <div className="text-[11.5px] text-rose-700">
                        请在 Entra「API 权限」授予管理员同意，并在「角色和管理员」为企业应用分配 User Administrator。
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )
        })}
      </div>
    </Modal>
  )
}
