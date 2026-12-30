import React, { useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import {
  AlertTriangle,
  BarChart3,
  Building2,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileDown,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
  Users,
  XCircle,
} from 'lucide-react'
import { api, downloadFile } from '../api/client'
import type { Organization, OrgPermissionCheckResult, TenantSummary, TestCredentialsResult } from '../api/types'
import { CollapsibleSection } from '../components/CollapsibleSection'
import { useToast } from '../components/Toast'
import { useOrg } from '../context/OrgContext'
import { OrgMark } from '../components/OrgMark'
import { invalidate, getQueryData, setQueryData, prefetchQuery, useQuery } from '../lib/query'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  CopyButton,
  DetailSkeleton,
  EmptyState,
  Field,
  IconButton,
  Input,
  Menu,
  Modal,
  Notice,
  PageHeader,
  ProgressBar,
  Select,
  StatusDot,
  Textarea,
  TableSkeleton,
} from '../ui'
import {
  classifyLicenseAlerts,
  formatDateOnly,
  formatRelativeTime,
  formatSeatSummary,
  isFreeOrViralSku,
  isUpcomingRenewalAlert,
} from '../utils/format'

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

function OrgScaleCell({ orgId, mode }: { orgId: string; mode: 'full' | 'inline' }) {
  const { data } = useQuery<TenantSummary>(
    `summary:${orgId}`,
    () => api.getOrgSummary(orgId, false),
    { staleTime: 120_000 },
  )
  if (!data) return <span className="text-xs text-slate-400">—</span>
  const dom = data.verified_domains?.find((d) => d.is_default)?.id || data.verified_domains?.[0]?.id
  if (mode === 'inline') {
    return (
      <span className="truncate min-w-0">
        {data.total_users ?? '—'} 用户{dom ? ` · ${dom}` : ''}
      </span>
    )
  }
  return (
    <div className="leading-tight">
      <div className="text-xs font-medium text-slate-800 tabular-nums">
        {data.total_users ?? '—'} 用户
        {data.global_admin_count !== null && (
          <span className="text-slate-400 font-normal ml-1.5">· {data.global_admin_count} 管理员</span>
        )}
      </div>
      {dom && <div className="text-[12.5px] font-mono text-slate-500 truncate max-w-[280px] mt-0.5">{dom}</div>}
    </div>
  )
}

function OrgAlertPill({ orgId }: { orgId: string }) {
  const { data } = useQuery<TenantSummary>(
    `summary:${orgId}`,
    () => api.getOrgSummary(orgId, false),
    { staleTime: 120_000 },
  )
  if (!data) return null
  const { seriousCount, renewalCount, soonestRenewalDays } = classifyLicenseAlerts(data.licenses)
  if (seriousCount > 0) {
    return (
      <Badge tone="warning">
        <AlertTriangle className="w-3 h-3" />
        {seriousCount} 预警
      </Badge>
    )
  }
  if (renewalCount > 0) {
    return (
      <span className="inline-flex items-center text-[12px] text-slate-400 bg-slate-100/80 px-2 py-0.5 rounded-full whitespace-nowrap">
        {soonestRenewalDays === 0 ? '今日续期' : soonestRenewalDays !== null ? `${soonestRenewalDays} 天后续期` : '近期续期'}
      </span>
    )
  }
  return null
}

export function OrganizationsPage() {
  const { orgs, loading: orgLoading, setActiveOrgId, refreshOrgs } = useOrg()
  const { showToast } = useToast()
  const navigate = useNavigate()
  const location = useLocation()
  const fileRef = useRef<HTMLInputElement>(null)

  const [testingId, setTestingId] = useState<string | null>(null)
  const [testingAll, setTestingAll] = useState(false)
  const [permMap, setPermMap] = useState<Record<string, OrgPermissionCheckResult>>({})
  const [permModalOpen, setPermModalOpen] = useState(false)
  const [permModalResults, setPermModalResults] = useState<OrgPermissionCheckResult[]>([])
  const [permModalTitle, setPermModalTitle] = useState('连接与权限检测结果')
  const [expandedPermIds, setExpandedPermIds] = useState<Record<string, boolean>>({})
  const [query, setQuery] = useState('')

  // Add / Edit Modal
  const [modalOpen, setModalOpen] = useState(false)
  const [editingOrg, setEditingOrg] = useState<Organization | null>(null)
  const [form, setForm] = useState<OrgFormState>(EMPTY_FORM)
  const [formErrors, setFormErrors] = useState<Partial<Record<keyof OrgFormState, string>>>({})
  const [saving, setSaving] = useState(false)
  const [testAfter, setTestAfter] = useState(true)
  const [credTesting, setCredTesting] = useState(false)
  const [credResult, setCredResult] = useState<TestCredentialsResult | null>(null)
  const [showSecret, setShowSecret] = useState(false)
  const [confirmSameTenant, setConfirmSameTenant] = useState(false)

  // Import modal
  const [importOpen, setImportOpen] = useState(false)
  const [dragging, setDragging] = useState(false)
  const [importFile, setImportFile] = useState<File | null>(null)
  const [importing, setImporting] = useState(false)
  const [importResult, setImportResult] = useState<{ added: number; errors: string[] } | null>(null)

  // Delete confirm
  const [deletingOrg, setDeletingOrg] = useState<Organization | null>(null)
  const [deleting, setDeleting] = useState(false)

  // Summary drawer
  const [summaryOpen, setSummaryOpen] = useState(false)
  const [summaryOrg, setSummaryOrg] = useState<Organization | null>(null)
  const [summaryLoading, setSummaryLoading] = useState(false)
  const [summaryData, setSummaryData] = useState<TenantSummary | null>(null)
  const summarySeq = useRef(0)

  const openAdd = () => {
    setEditingOrg(null)
    setForm(EMPTY_FORM)
    setFormErrors({})
    setCredResult(null)
    setShowSecret(false)
    setConfirmSameTenant(false)
    setModalOpen(true)
  }

  const openEdit = (org: Organization) => {
    setEditingOrg(org)
    setForm({
      name: org.name,
      cloud_env: org.cloud_env,
      tenant_id: org.tenant_id,
      client_id: org.client_id,
      client_secret: '',
      notes: org.notes || '',
    })
    setFormErrors({})
    setCredResult(null)
    setShowSecret(false)
    setConfirmSameTenant(false)
    setModalOpen(true)
  }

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

  useEffect(() => {
    const qs = new URLSearchParams(location.search)
    const sumId = qs.get('summary')
    if (qs.has('add')) openAdd()
    if (qs.has('import')) {
      setImportResult(null)
      setImportOpen(true)
    }
    if (sumId) {
      const target = orgs.find((o) => o.id === sumId)
      if (target) void openSummary(target)
      else return
    }
    if (qs.has('add') || qs.has('import') || sumId) navigate('/orgs', { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.search, orgs])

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
    setSaving(true)
    try {
      const allowDupTenant = sameTenantOrgs.length > 0 && confirmSameTenant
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
        await api.updateOrg(editingOrg.id, body)
        for (const key of ['summary', 'meta', 'users', 'recycle']) invalidate(`${key}:${editingOrg.id}`, true)
        showToast('已更新', 'success')
      } else {
        const created = await api.createOrg({
          name: form.name.trim(),
          cloud_env: form.cloud_env,
          tenant_id: form.tenant_id.trim(),
          client_id: form.client_id.trim(),
          client_secret: form.client_secret.trim(),
          notes: form.notes,
          allow_duplicate_tenant: allowDupTenant,
        })
        setActiveOrgId(created.id)
        showToast('已添加组织', 'success')
        if (testAfter) void handleTest(created)
      }
      setModalOpen(false)
      invalidate('dashboard:')
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '保存失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async () => {
    if (!deletingOrg) return
    setDeleting(true)
    try {
      await api.deleteOrg(deletingOrg.id)
      for (const key of ['summary', 'meta', 'users', 'recycle']) invalidate(`${key}:${deletingOrg.id}`, true)
      invalidate('dashboard:')
      showToast('已移除组织', 'success')
      setDeletingOrg(null)
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '移除失败', 'error')
    } finally {
      setDeleting(false)
    }
  }

  const handleTest = async (org: Organization) => {
    setTestingId(org.id)
    try {
      const updated = await api.testOrg(org.id)
      if (updated.api_status === 'ok') {
        showToast(`${org.name} 正常 (${updated.api_latency_ms}ms)`, 'success')
      } else {
        showToast(`${org.name} 异常：${updated.api_last_error}`, 'error')
      }
      if (org.api_status !== updated.api_status) {
        invalidate('dashboard:')
        invalidate(`summary:${org.id}`)
      } else {
        invalidate('dashboard:', false, true)
      }
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '检测失败', 'error')
    } finally {
      setTestingId(null)
    }
  }

  const handleCheckPermissions = async (org: Organization) => {
    setTestingId(org.id)
    try {
      const res = await api.checkOrgPermissions(org.id)
      setPermMap((prev) => ({ ...prev, [org.id]: res }))
      setPermModalTitle(`${org.name} · 连接与权限检测`)
      setPermModalResults([res])
      setExpandedPermIds({})
      setPermModalOpen(true)
      const nextStatus = res.ok ? 'ok' : 'error'
      if (org.api_status !== nextStatus) {
        invalidate('dashboard:')
        invalidate(`summary:${org.id}`)
      } else {
        invalidate('dashboard:', false, true)
      }
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '权限检测失败', 'error')
    } finally {
      setTestingId(null)
    }
  }

  const handleTestAll = async () => {
    setTestingAll(true)
    try {
      const prevStatusById = new Map(orgs.map((o) => [o.id, o.api_status]))
      const res = await api.checkAllOrgsPermissions()
      const nextMap: Record<string, OrgPermissionCheckResult> = {}
      for (const item of res.results) {
        nextMap[item.org_id] = item
        const nextStatus = item.ok ? 'ok' : 'error'
        if (prevStatusById.get(item.org_id) !== nextStatus) {
          invalidate(`summary:${item.org_id}`)
        }
      }
      setPermMap((prev) => ({ ...prev, ...nextMap }))
      setPermModalTitle(`全部组织 · 连接与权限检测（完整 ${res.full}/${res.total}）`)
      setPermModalResults(res.results)
      setExpandedPermIds({})
      setPermModalOpen(true)
      showToast(
        `检测完成：完整 ${res.full}，缺权 ${res.partial}，异常 ${res.error}`,
        res.error > 0 || res.partial > 0 ? 'warning' : 'success',
      )
      invalidate('dashboard:')
      await refreshOrgs()
    } catch (err: any) {
      showToast(err.message || '检测失败', 'error')
    } finally {
      setTestingAll(false)
    }
  }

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
      const res = await api.importOrgs(file)
      setImportResult(res)
      setImportFile(null)
      invalidate('dashboard:')
      await refreshOrgs()
      if (res.added > 0 && res.errors.length === 0) {
        showToast(`已导入 ${res.added} 个组织`, 'success')
      }
    } catch (err: any) {
      showToast(err.message || '导入失败', 'error')
    } finally {
      setImporting(false)
      if (fileRef.current) fileRef.current.value = ''
    }
  }

  const openSummary = async (org: Organization, forceRefresh = false) => {
    const seq = ++summarySeq.current
    setSummaryOrg(org)
    setSummaryOpen(true)
    setSummaryLoading(true)
    const cacheKey = `summary:${org.id}`
    if (!forceRefresh) setSummaryData(getQueryData<TenantSummary>(cacheKey) || null)
    try {
      const res = forceRefresh ? await api.getOrgSummary(org.id, true)
        : await prefetchQuery(cacheKey, () => api.getOrgSummary(org.id), 120_000)
      if (!res) throw new Error('概况读取失败，请检查组织连接后重试。')
      if (seq !== summarySeq.current) return
      setSummaryData(res)
      if (forceRefresh) {
        setQueryData(cacheKey, res)
        showToast('已刷新', 'success')
        void refreshOrgs()
      }
    } catch (err: any) {
      if (seq === summarySeq.current) {
        showToast(err.message || '获取概况失败', 'error')
        if (!forceRefresh) setSummaryOpen(false)
      }
    } finally {
      if (seq === summarySeq.current) setSummaryLoading(false)
    }
  }

  const visibleOrgs = orgs.filter((o) =>
    [o.name, o.tenant_id, o.client_id, o.notes, o.cloud_env_label]
      .join(' ')
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  )

  return (
    <div className="space-y-5 animate-fade-in">
      <PageHeader
        title="组织管理"
        meta={orgs.length > 0 ? `共 ${orgs.length} 个租户` : undefined}
        actions={
          <>
            <Menu
              size="sm"
              label={testingAll ? '检测中…' : '更多操作'}
              icon={testingAll ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : undefined}
              disabled={testingAll}
              items={[
                ...(orgs.length > 0
                  ? [
                      {
                        label: '检测连接与权限',
                        hint: '一键校验连通性、活跃订阅与授权',
                        icon: <ShieldCheck className="w-4 h-4" />,
                        onClick: handleTestAll,
                      },
                    ]
                  : []),
                {
                  label: '导入 CSV / config.json',
                  hint: '兼容旧版配置与 4/6 列 CSV',
                  icon: <Upload className="w-4 h-4" />,
                  divider: orgs.length > 0,
                  onClick: () => {
                    setImportResult(null)
                    setImportOpen(true)
                  },
                },
                {
                  label: '下载 CSV 模板',
                  icon: <FileDown className="w-4 h-4" />,
                  onClick: () =>
                    downloadFile('/api/orgs/template', 'organizations_template.csv').catch((e) =>
                      showToast(e.message, 'error'),
                    ),
                },
                {
                  label: '导出 CSV 备份',
                  hint: '含完整密钥，可直接导入迁移',
                  icon: <Download className="w-4 h-4" />,
                  divider: true,
                  disabled: orgs.length === 0,
                  onClick: () =>
                    downloadFile('/api/orgs/export?fmt=csv', 'organizations_backup.csv').catch((e) =>
                      showToast(e.message, 'error'),
                    ),
                },
                {
                  label: '导出 JSON 备份',
                  hint: '含完整密钥，可直接导入迁移',
                  icon: <Download className="w-4 h-4" />,
                  disabled: orgs.length === 0,
                  onClick: () =>
                    downloadFile('/api/orgs/export?fmt=json', 'organizations_backup.json').catch((e) =>
                      showToast(e.message, 'error'),
                    ),
                },
              ]}
            />
            <Button size="sm" variant="primary" icon={<Plus className="w-3.5 h-3.5" />} onClick={openAdd}>
              新增组织
            </Button>
          </>
        }
      />

      {orgs.length > 5 && (
        <div className="relative max-w-xs">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索组织或备注…"
            className="pl-9"
          />
        </div>
      )}

      <Card padding={false} className="overflow-hidden">
        {orgLoading && !orgs.length ? <TableSkeleton rows={4} cols={4} /> : orgs.length === 0 ? (
          <EmptyState
            icon={<Building2 className="w-5 h-5" />}
            title="接入 Microsoft 365 组织"
            description="支持国际版与世纪互联，可手动填写凭证或导入配置。"
            actions={
              <>
                <Button variant="primary" icon={<Plus className="w-4 h-4" />} onClick={openAdd}>
                  新增组织
                </Button>
                <Button
                  variant="secondary"
                  icon={<Upload className="w-4 h-4" />}
                  onClick={() => {
                    setImportResult(null)
                    setImportOpen(true)
                  }}
                >
                  导入配置
                </Button>
              </>
            }
          />
        ) : visibleOrgs.length === 0 ? (
          <EmptyState
            icon={<Search className="w-5 h-5" />}
            title="没有匹配的组织"
            actions={
              <Button size="sm" variant="secondary" onClick={() => setQuery('')}>
                清除搜索
              </Button>
            }
          />
        ) : (
          <>
            {/* Mobile compact 2-line org list */}
            <div className="sm:hidden divide-y divide-slate-100">
              {visibleOrgs.map((org) => (
                <div
                  key={org.id}
                  onClick={() => openSummary(org)}
                  className="px-3 py-2.5 flex items-center gap-2.5 cursor-pointer active:bg-slate-50"
                >
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <StatusDot status={testingId === org.id ? 'running' : org.api_status} />
                      <span className="text-base font-semibold text-slate-900 truncate">{org.name}</span>
                      <Badge tone={org.cloud_env === 'china' ? 'primary' : 'neutral'}>{org.cloud_env_label}</Badge>
                      <OrgAlertPill orgId={org.id} />
                    </div>
                    <div className="text-[12.5px] text-slate-500 mt-0.5 flex items-center gap-1.5 min-w-0">
                      {org.api_status === 'ok' ? (
                        <span className="tabular-nums shrink-0">{org.api_latency_ms ? `${org.api_latency_ms}ms` : '正常'}</span>
                      ) : org.api_status === 'error' ? (
                        <span className="text-rose-600 font-medium shrink-0">连接异常</span>
                      ) : (
                        <span className="shrink-0">未检测</span>
                      )}
                      <span className="shrink-0">·</span>
                      <OrgScaleCell orgId={org.id} mode="inline" />
                    </div>
                  </div>
                  <div className="inline-flex items-center gap-1 shrink-0" onClick={(e) => e.stopPropagation()}>
                    <Button
                      size="xs"
                      variant="secondary"
                      onClick={() => {
                        setActiveOrgId(org.id)
                        navigate('/users')
                      }}
                    >
                      用户
                    </Button>
                    <Menu
                      trigger={
                        <IconButton label="更多操作" size="sm">
                          <MoreHorizontal className="w-4 h-4" />
                        </IconButton>
                      }
                      items={[
                        { label: '概况', icon: <BarChart3 className="w-4 h-4" />, onClick: () => openSummary(org) },
                        {
                          label: '权限检测',
                          icon: <ShieldCheck className="w-4 h-4" />,
                          disabled: testingId === org.id,
                          onClick: () => handleCheckPermissions(org),
                        },
                        {
                          label: '检测连接',
                          icon: <RefreshCw className="w-4 h-4" />,
                          disabled: testingId === org.id,
                          onClick: () => handleTest(org),
                        },
                        { label: '编辑', icon: <Edit3 className="w-4 h-4" />, onClick: () => openEdit(org) },
                        {
                          label: '移除',
                          icon: <Trash2 className="w-4 h-4" />,
                          danger: true,
                          divider: true,
                          onClick: () => setDeletingOrg(org),
                        },
                      ]}
                    />
                  </div>
                </div>
              ))}
            </div>

            {/* PC / Tablet dense table */}
            <div className="hidden sm:block tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th>组织</th>
                    <th>环境</th>
                    <th className="hidden md:table-cell">规模 / 默认域名</th>
                    <th>状态</th>
                    <th className="w-[1%] whitespace-nowrap text-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleOrgs.map((org) => (
                    <tr
                      key={org.id}
                      className="row-clickable"
                      onClick={() => openSummary(org)}
                    >
                      <td>
                        <div className="flex items-center gap-2 min-w-0">
                          <OrgMark org={org} small />
                          <button type="button" className="text-base font-semibold text-slate-900 hover:text-blue-600 truncate max-w-[200px]" title={org.name}>{org.name}</button>
                          <OrgAlertPill orgId={org.id} />
                        </div>
                        {org.notes && <div className="text-[12.5px] text-slate-500 truncate max-w-[260px] mt-0.5">{org.notes}</div>}
                      </td>
                      <td className="whitespace-nowrap">
                        <Badge tone={org.cloud_env === 'china' ? 'primary' : 'neutral'}>
                          {org.cloud_env_label}
                        </Badge>
                      </td>
                      <td className="hidden md:table-cell">
                        <OrgScaleCell orgId={org.id} mode="full" />
                      </td>
                      <td>
                        <div className="flex flex-col gap-0.5">
                          <div className="inline-flex items-center gap-1.5 text-xs text-slate-700 whitespace-nowrap">
                            <StatusDot status={testingId === org.id ? 'running' : org.api_status} />
                            {org.api_status === 'ok' ? (
                              <span className="tabular-nums">
                                正常
                                {org.api_latency_ms ? ` · ${org.api_latency_ms}ms` : ''}
                                {org.api_checked_at && <span className="block text-xs text-slate-500">{formatRelativeTime(org.api_checked_at)}</span>}
                              </span>
                            ) : org.api_status === 'error' ? (
                              <span className="text-rose-600 font-medium">异常</span>
                            ) : (
                              <span className="text-slate-400">未检测</span>
                            )}
                          </div>
                          {org.api_status === 'error' && org.api_last_error && (
                            <span
                              title={org.api_last_error}
                              className="text-[12.5px] text-rose-600 truncate max-w-[220px]"
                            >
                              {org.api_last_error}
                            </span>
                          )}
                          {permMap[org.id] && permMap[org.id].ok && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation()
                                setPermModalTitle(`${org.name} · 连接与权限检测`)
                                setPermModalResults([permMap[org.id]])
                                setPermModalOpen(true)
                              }}
                              className="self-start cursor-pointer mt-0.5"
                            >
                              <Badge tone={permMap[org.id].fully_authorized ? 'success' : 'warning'}>
                                <ShieldCheck className="w-3 h-3" />
                                {permMap[org.id].fully_authorized
                                  ? '授权完整'
                                  : permMap[org.id].directory_roles_unknown
                                    ? '角色待核实'
                                    : `缺 ${permMap[org.id].missing_required.length} 项必填`}
                              </Badge>
                            </button>
                          )}
                        </div>
                      </td>
                      <td className="w-[1%] text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                        <div className="inline-flex items-center justify-end gap-1">
                          <Button
                            size="xs"
                            variant="secondary"
                            icon={<BarChart3 className="w-3 h-3" />}
                            onClick={() => openSummary(org)}
                          >
                            概况
                          </Button>
                          <Button
                            size="xs"
                            variant="ghost"
                            icon={<Users className="w-3 h-3" />}
                            onClick={() => {
                              setActiveOrgId(org.id)
                              navigate('/users')
                            }}
                          >
                            用户
                          </Button>
                          <Menu
                            trigger={
                              <IconButton label="更多操作" size="sm">
                                <MoreHorizontal className="w-4 h-4" />
                              </IconButton>
                            }
                            items={[
                              {
                                label: '权限检测',
                                icon: <ShieldCheck className="w-4 h-4" />,
                                disabled: testingId === org.id,
                                onClick: () => handleCheckPermissions(org),
                              },
                              {
                                label: '检测连接',
                                icon: <RefreshCw className="w-4 h-4" />,
                                disabled: testingId === org.id,
                                onClick: () => handleTest(org),
                              },
                              {
                                label: '编辑',
                                icon: <Edit3 className="w-4 h-4" />,
                                onClick: () => openEdit(org),
                              },
                              {
                                label: '移除',
                                icon: <Trash2 className="w-4 h-4" />,
                                danger: true,
                                divider: true,
                                onClick: () => setDeletingOrg(org),
                              },
                            ]}
                          />
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Card>

      {/* Add / Edit Modal */}
      <Modal
        open={modalOpen}
        title={editingOrg ? '编辑组织' : '新增组织'}
        subtitle="应用密钥加密存储，保存后不再回显。"
        busy={saving || credTesting}
        closeOnBackdrop={false}
        onClose={() => setModalOpen(false)}
        size="md"
        footer={
          <div className="w-full flex flex-wrap items-center justify-between gap-2">
            <Button
              variant="secondary"
              size="sm"
              loading={credTesting} disabled={saving}
              icon={<RefreshCw className="w-3.5 h-3.5" />}
              onClick={handleTestCredentials}
            >
              {credTesting ? '检测中…' : '测试连接'}
            </Button>
            <div className="flex items-center gap-2">
              <Button variant="secondary" onClick={() => setModalOpen(false)} disabled={saving || credTesting}>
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
              <p className="text-slate-500">中国版租户请将云环境选为「世纪互联 (21Vianet)」。网页端密钥最长 24 个月，如需更长有效期可通过 Graph API <code className="font-mono">addPassword</code> 设置。</p>
            </div>
          </CollapsibleSection>
        </fieldset>
        </form>
      </Modal>

      {/* Import Modal */}
      <Modal
        open={importOpen}
        title="导入组织配置"
        subtitle="支持 CSV、旧版 config.json 与组织数组，重复名称、API 配置或同租户将自动跳过。"
        onClose={() => { setImportFile(null); setImportOpen(false) }}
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
              <Button onClick={() => { setImportFile(null); setImportOpen(false) }} disabled={importing}>关闭</Button>
              <Button variant="primary" loading={importing} disabled={!importFile} onClick={() => importFile && processImportFile(importFile)}>确认导入</Button>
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
          <button type="button" disabled={importing}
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
              {importing ? '正在导入…' : importFile?.name || '选择文件或拖到这里'}
            </div>
            <div className="text-xs text-slate-500 mt-1">{importFile ? '点击可重新选择' : 'CSV 或 JSON，最大 10 MB'}</div>
          </button>

          {importResult && (
            <div className="space-y-2.5">
              <Notice tone={importResult.errors.length ? 'warning' : 'success'}>
                成功导入 {importResult.added} 个组织
                {importResult.errors.length ? `，${importResult.errors.length} 条异常` : ''}
              </Notice>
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

      {/* Summary Modal */}
      <Modal
        open={summaryOpen}
        title={summaryOrg ? summaryOrg.name : '租户概况'}
        subtitle={
          summaryData ? `${summaryData.tenant_display_name} · ${summaryData.country_code}` : summaryOrg?.cloud_env_label
        }
        onClose={() => {
          ++summarySeq.current
          setSummaryOpen(false)
        }}
        size="lg"
        footer={
          summaryOrg && (
            <div className="w-full flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  className="min-w-[88px]"
                  loading={testingId === summaryOrg.id}
                  icon={<ShieldCheck className="w-3.5 h-3.5" />}
                  onClick={() => handleCheckPermissions(summaryOrg)}
                >
                  检测权限
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  className="min-w-[88px]"
                  loading={summaryLoading}
                  icon={<RefreshCw className="w-3.5 h-3.5" />}
                  onClick={() => openSummary(summaryOrg, true)}
                >
                  刷新
                </Button>
              </div>
              <Button
                size="sm"
                variant="primary"
                className="min-w-[96px]"
                icon={<Users className="w-3.5 h-3.5" />}
                onClick={() => {
                  setActiveOrgId(summaryOrg.id)
                  setSummaryOpen(false)
                  navigate('/users')
                }}
              >
                管理用户
              </Button>
            </div>
          )
        }
      >
        <div className="space-y-3.5">
          {summaryOrg && (
            <div className="bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1 text-xs text-slate-500">
              <span className="inline-flex items-center gap-1 min-w-0">
                <span className="shrink-0">Tenant ID:</span>
                <code className="font-mono text-slate-700 truncate">{summaryOrg.tenant_id}</code>
                <CopyButton value={summaryOrg.tenant_id} label="复制 Tenant ID" />
              </span>
              <span className="inline-flex items-center gap-1 min-w-0">
                <span className="shrink-0">Client ID:</span>
                <code className="font-mono text-slate-700 truncate">{summaryOrg.client_id}</code>
                <CopyButton value={summaryOrg.client_id} label="复制 Client ID" />
              </span>
            </div>
          )}

          {summaryLoading && !summaryData ? (
            <DetailSkeleton />
          ) : summaryData ? (
            <div className="space-y-3.5">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                <div className="bg-slate-50 rounded-xl p-3 border border-slate-200">
                  <div className="text-xs text-slate-500">总用户数</div>
                  <div className="text-xl font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {summaryData.total_users ?? '—'}
                  </div>
                </div>
                <div className="bg-slate-50 rounded-xl p-3 border border-slate-200">
                  <div className="text-xs text-slate-500">全局管理员</div>
                  <div className="text-xl font-semibold text-rose-600 mt-0.5 tabular-nums">
                    {summaryData.global_admin_count ?? '—'}
                  </div>
                </div>
                <div className="bg-slate-50 rounded-xl p-3 border border-slate-200">
                  <div className="text-xs text-slate-500">特权管理员</div>
                  <div className="text-xl font-semibold text-amber-600 mt-0.5 tabular-nums">
                    {summaryData.privileged_admin_count ?? '—'}
                  </div>
                </div>
                <div className="bg-slate-50 rounded-xl p-3 border border-slate-200">
                  <div className="text-xs text-slate-500">地区 / 预警</div>
                  <div className="text-xl font-semibold text-slate-900 mt-0.5 flex items-center gap-2">
                    <span>{summaryData.country_code}</span>
                    {(() => {
                      const { seriousCount, renewalCount } = classifyLicenseAlerts(summaryData.licenses)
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
                  {summaryData.verified_domains.map((d) => (
                    <Badge key={d.id} tone={d.is_default ? 'primary' : 'neutral'}>
                      {d.id}
                      {d.is_default ? ' (默认)' : ''}
                    </Badge>
                  ))}
                </div>
              </div>

              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-slate-600">订阅许可证</h4>
                {summaryData.licenses.length === 0 ? (
                  <div className="border border-slate-200 rounded-xl py-6 text-center text-xs text-slate-400">
                    无订阅信息
                  </div>
                ) : (
                  (() => {
                    const hasSerious = (l: TenantSummary['licenses'][number]) =>
                      l.alerts.some((a) => !isUpcomingRenewalAlert(a))
                    const coreLics = summaryData.licenses.filter((l) => !isFreeOrViralSku(l) || hasSerious(l))
                    const freeLics = summaryData.licenses.filter((l) => isFreeOrViralSku(l) && !hasSerious(l))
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
                        <div className="flex items-center gap-3">
                          <ProgressBar
                            value={lic.usage_percent}
                            tone={lic.is_low_stock ? 'warning' : 'primary'}
                            className="flex-1"
                          />
                          <span className="text-xs text-slate-600 tabular-nums shrink-0">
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

      <Modal
        open={permModalOpen}
        title={permModalTitle}
        subtitle="校验 Microsoft Graph 连通性、活跃正式订阅、JWT 应用程序权限与 Entra ID 目录角色。"
        size="lg"
        onClose={() => setPermModalOpen(false)}
        footer={
          <div className="w-full flex items-center justify-between gap-2">
            {permModalResults.some((r) => r.ok) ? (
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  const okIds = permModalResults.filter((r) => r.ok).map((r) => r.org_id)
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
                {permModalResults.filter((r) => r.ok).every((r) => expandedPermIds[r.org_id])
                  ? '全部折叠'
                  : '全部展开'}
              </Button>
            ) : (
              <span />
            )}
            <Button variant="primary" onClick={() => setPermModalOpen(false)}>
              关闭
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          {permModalResults.map((res) => {
            const isExpanded = Boolean(expandedPermIds[res.org_id])
            const coreLics = res.active_core_licenses || []
            const hasActiveCore = Boolean(res.has_active_core_licenses ?? coreLics.length > 0)
            const toggleExpand = () => {
              if (!res.ok) return
              setExpandedPermIds((prev) => ({ ...prev, [res.org_id]: !prev[res.org_id] }))
            }
            return (
              <div key={res.org_id} className="border border-slate-200 rounded-xl overflow-hidden bg-slate-50/40">
                <div className="p-3.5 space-y-2.5">
                  <div
                    role={res.ok ? 'button' : undefined}
                    tabIndex={res.ok ? 0 : undefined}
                    aria-expanded={res.ok ? isExpanded : undefined}
                    onClick={toggleExpand}
                    onKeyDown={(e) => {
                      if (res.ok && (e.key === 'Enter' || e.key === ' ')) {
                        e.preventDefault()
                        toggleExpand()
                      }
                    }}
                    className={`flex flex-wrap items-center justify-between gap-2 ${res.ok ? 'cursor-pointer select-none' : ''}`}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      {res.ok &&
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
                    <div className="pl-6 flex flex-wrap items-center gap-1.5 text-xs">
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
                        <span className="text-slate-500">
                          无活跃正式订阅许可证（不含免费与自助试用附带订阅）
                        </span>
                      )}
                    </div>
                  )}
                </div>

                {res.ok && isExpanded && (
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

      <ConfirmDialog
        open={!!deletingOrg}
        title="移除组织"
        message={
          <>
            确定移除 <strong>{deletingOrg?.name}</strong> 吗？仅删除本地托管凭证，不影响 Microsoft 365 租户本身的数据。
          </>
        }
        requireText={deletingOrg?.name}
        confirmText="确认移除"
        danger
        loading={deleting}
        onConfirm={handleDelete}
        onCancel={() => setDeletingOrg(null)}
      />
    </div>
  )
}
