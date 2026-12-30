import React, { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import {
  AlertTriangle,
  BarChart3,
  Building2,
  Download,
  Edit3,
  FileDown,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
  Users,
} from 'lucide-react'
import { api, downloadFile } from '../api/client'
import type { Organization, OrgPermissionCheckResult, TenantSummary } from '../api/types'
import { OrgFormModal, OrgImportModal, OrgPermissionModal, OrgSummaryModal } from '../components/OrgModals'
import { OrgMark } from '../components/OrgMark'
import { useToast } from '../components/Toast'
import { useOrg } from '../context/OrgContext'
import { invalidate, useQuery } from '../lib/query'
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  IconButton,
  Input,
  Menu,
  PageHeader,
  StatusDot,
  TableSkeleton,
} from '../ui'
import { classifyLicenseAlerts, formatRelativeTime } from '../utils/format'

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

  const [testingId, setTestingId] = useState<string | null>(null)
  const [testingAll, setTestingAll] = useState(false)
  const [permMap, setPermMap] = useState<Record<string, OrgPermissionCheckResult>>({})
  const [permModalOpen, setPermModalOpen] = useState(false)
  const [permModalResults, setPermModalResults] = useState<OrgPermissionCheckResult[]>([])
  const [permModalTitle, setPermModalTitle] = useState('连接与权限检测结果')
  const [query, setQuery] = useState('')

  // Add / Edit Modal
  const [modalOpen, setModalOpen] = useState(false)
  const [editingOrg, setEditingOrg] = useState<Organization | null>(null)

  // Import Modal
  const [importOpen, setImportOpen] = useState(false)

  // Delete Confirm
  const [deletingOrg, setDeletingOrg] = useState<Organization | null>(null)
  const [deleting, setDeleting] = useState(false)

  // Summary Modal
  const [summaryOrg, setSummaryOrg] = useState<Organization | null>(null)

  const openAdd = () => {
    setEditingOrg(null)
    setModalOpen(true)
  }

  const openEdit = (org: Organization) => {
    setEditingOrg(org)
    setModalOpen(true)
  }

  useEffect(() => {
    const qs = new URLSearchParams(location.search)
    const sumId = qs.get('summary')
    if (qs.has('add')) openAdd()
    if (qs.has('import')) setImportOpen(true)
    if (sumId) {
      const target = orgs.find((o) => o.id === sumId)
      if (target) setSummaryOrg(target)
      else return
    }
    if (qs.has('add') || qs.has('import') || sumId) navigate('/orgs', { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.search, orgs])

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
                  onClick: () => setImportOpen(true),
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
        {orgLoading && !orgs.length ? (
          <TableSkeleton rows={4} cols={4} />
        ) : orgs.length === 0 ? (
          <EmptyState
            icon={<Building2 className="w-5 h-5" />}
            title="接入 Microsoft 365 组织"
            description="支持国际版与世纪互联，可手动填写凭证或导入配置。"
            actions={
              <>
                <Button variant="primary" icon={<Plus className="w-4 h-4" />} onClick={openAdd}>
                  新增组织
                </Button>
                <Button variant="secondary" icon={<Upload className="w-4 h-4" />} onClick={() => setImportOpen(true)}>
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
                  onClick={() => setSummaryOrg(org)}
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
                        { label: '概况', icon: <BarChart3 className="w-4 h-4" />, onClick: () => setSummaryOrg(org) },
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
                      onClick={() => setSummaryOrg(org)}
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
                            onClick={() => setSummaryOrg(org)}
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

      <OrgFormModal
        open={modalOpen}
        editingOrg={editingOrg}
        orgs={orgs}
        onClose={() => setModalOpen(false)}
        onSaved={(saved, { isCreate, testAfter }) => {
          if (isCreate && testAfter) void handleTest(saved)
        }}
      />

      <OrgImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
      />

      <OrgSummaryModal
        open={Boolean(summaryOrg)}
        org={summaryOrg}
        checkingPermissions={Boolean(summaryOrg && testingId === summaryOrg.id)}
        onClose={() => setSummaryOrg(null)}
        onCheckPermissions={(target) => void handleCheckPermissions(target)}
        onManageUsers={(target) => {
          setActiveOrgId(target.id)
          setSummaryOrg(null)
          navigate('/users')
        }}
      />

      <OrgPermissionModal
        open={permModalOpen}
        title={permModalTitle}
        results={permModalResults}
        onClose={() => setPermModalOpen(false)}
      />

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
