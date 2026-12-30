import React, { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  ChevronLeft,
  ChevronRight,
  CreditCard,
  Download,
  FileSpreadsheet,
  FileText,
  KeyRound,
  LogOut,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Search,
  ToggleLeft,
  Trash2,
  UserCheck,
  Users,
  UserX,
  X,
} from 'lucide-react'
import { api, downloadFile } from '../../api/client'
import type { BatchTaskType, DomainInfo, PaginatedResponse, RoleSummary, SkuInfo, UserRow } from '../../api/types'
import { CollapsibleSection } from '../../components/CollapsibleSection'
import { useToast } from '../../components/Toast'
import { useOrg } from '../../context/OrgContext'
import { useDebouncedValue } from '../../lib/hooks'
import { TaskWizard } from '../tasks/TaskWizard'
import {
  applyPatchToUserRow,
  markUsersDeleted,
  markUsersPatched,
  reconcileActiveUsers,
  useOrgOptimistic,
} from '../../lib/optimistic'
import { invalidate, useQuery } from '../../lib/query'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  IconButton,
  InlineProgress,
  Input,
  Menu,
  Modal,
  Notice,
  ResultDialog,
  Segmented,
  Select,
  SelectionBar,
  TableSkeleton,
  UserAvatar,
  type ResultItem,
} from '../../ui'
import { formatDateOnly, formatSeatRemaining, isFreeOrViralSku, sortCoreSkusFirst } from '../../utils/format'

function roleTone(name: string): 'danger' | 'warning' | 'primary' {
  if (name === 'Global Administrator') return 'danger'
  if (name === 'Privileged Role Administrator') return 'warning'
  return 'primary'
}

export function UserList({
  orgId,
  orgName,
  activatedRoles,
  allRoles,
  ensureAllRoles,
  skus,
  verifiedDomains = [],
  onMetaRefresh,
  onOpenUser,
  onResetPassword,
  onOpenCreate,
  onTotalChange,
  hasDefaultDomain,
}: {
  orgId: string
  orgName: string
  activatedRoles: RoleSummary[]
  allRoles: RoleSummary[]
  ensureAllRoles: () => void
  skus: SkuInfo[]
  verifiedDomains?: DomainInfo[]
  onMetaRefresh: () => void
  onOpenUser: (user: UserRow) => void
  onResetPassword: (user: UserRow) => void
  onOpenCreate: () => void
  onTotalChange: (total: number) => void
  hasDefaultDomain: boolean
}) {
  const { showToast } = useToast()
  const { orgs } = useOrg()
  const navigate = useNavigate()
  const [taskWizard, setTaskWizard] = useState<{ open: boolean; kind?: BatchTaskType; upns?: string }>({ open: false })

  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(50)
  const [searchInput, setSearchInput] = useState('')
  const search = useDebouncedValue(searchInput.trim(), 280)
  const [statusFilter, setStatusFilter] = useState('')
  const [roleFilter, setRoleFilter] = useState('')
  const [domainFilter, setDomainFilter] = useState('')
  const [showAllRoles, setShowAllRoles] = useState(false)

  const [selection, setSelectedIds] = useState<string[]>([])
  const [exporting, setExporting] = useState(false)
  const [batchRunning, setBatchRunning] = useState(false)
  const [batchElapsed, setBatchElapsed] = useState(0)
  const metaRefreshTimerRef = useRef<number | null>(null)
  useEffect(() => () => {
    if (metaRefreshTimerRef.current !== null) window.clearTimeout(metaRefreshTimerRef.current)
  }, [])

  // Modals
  const [batchLicMode, setBatchLicMode] = useState<'assign_licenses' | 'remove_licenses' | null>(null)
  const [batchSkuIds, setBatchSkuIds] = useState<string[]>([])
  const [disableRevoke, setDisableRevoke] = useState(true)
  const [batchConfirm, setBatchConfirm] = useState<null | {
    action: 'enable' | 'disable' | 'revoke_sessions' | 'delete'
    ids: string[]
    labels: string[]
  }>(null)
  const [resultDialog, setResultDialog] = useState<null | {
    title: string
    action: string
    skuIds?: string[]
    revoke?: boolean
    items: ResultItem[]
  }>(null)

  useEffect(() => {
    setPage(1)
    setSearchInput('')
    setStatusFilter('')
    setRoleFilter('')
    setDomainFilter('')
    setShowAllRoles(false)
    setSelectedIds([])
  }, [orgId])

  useEffect(() => {
    setPage(1)
    setSelectedIds([])
  }, [search, statusFilter, roleFilter, domainFilter, pageSize])

  const queryKey = `users:${orgId}:${search}:${roleFilter}:${domainFilter}:${statusFilter}:${page}:${pageSize}`
  const { data, error, loading, fetching, refetch } = useQuery<PaginatedResponse<UserRow>>(
    queryKey,
    (signal, refresh) =>
      api.listUsers(
        orgId,
        {
          refresh,
          search,
          role_id: roleFilter,
          domain: domainFilter,
          account_enabled: statusFilter,
          page,
          page_size: pageSize,
        },
        signal,
      ),
    { staleTime: 60_000, keepPrevious: true },
  )

  const optimistic = useOrgOptimistic(orgId)
  const noFilters = !search && !roleFilter && !domainFilter && !statusFilter

  const rawUsers = data?.items || []
  const { users, total, hiddenCount, prependedIds } = useMemo(() => {
    const serverIds = new Set(rawUsers.map((u) => u.id))
    let hidden = 0
    const next: UserRow[] = []
    for (const u of rawUsers) {
      if (optimistic.deletedIds.has(u.id)) {
        hidden += 1
        continue
      }
      const patch = optimistic.patchedUsers.get(u.id)
      next.push(patch ? applyPatchToUserRow(u, patch) : u)
    }
    const prepended = new Set<string>()
    if (page === 1 && noFilters && optimistic.createdUsers.size > 0) {
      for (const [id, entry] of optimistic.createdUsers) {
        if (!serverIds.has(id) && !optimistic.deletedIds.has(id)) {
          next.unshift(entry.row)
          prepended.add(id)
        }
      }
    }
    const baseTotal = data?.total ?? 0
    return {
      users: next,
      total: Math.max(0, baseTotal - hidden + prepended.size),
      hiddenCount: hidden,
      prependedIds: prepended,
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rawUsers, data?.total, optimistic.version, page, noFilters])
  const totalPages = Math.max(1, data?.total_pages ?? 1)

  useEffect(() => {
    if (!data) return
    reconcileActiveUsers(orgId, rawUsers, {
      fullPageWithoutFilters: page === 1 && noFilters,
      hasNextPage: data.page < data.total_pages,
      serverTotal: data.total,
    })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, orgId, page, noFilters])

  useEffect(() => {
    if (data) onTotalChange(Math.max(0, data.total - hiddenCount + prependedIds.size))
  }, [data, hiddenCount, prependedIds.size, onTotalChange])

  // Gentle auto-convergence refetches while Microsoft Graph directory index settles
  useEffect(() => {
    if (!optimistic.isSyncing) return
    const delays = [6_000, 16_000, 32_000]
    const timers = delays.map((ms) =>
      window.setTimeout(() => {
        if (!document.hidden) void refetch(true)
      }, ms),
    )
    return () => timers.forEach((t) => window.clearTimeout(t))
  }, [optimistic.isSyncing, refetch])

  useEffect(() => {
    if (!batchRunning) {
      setBatchElapsed(0)
      return
    }
    const startedAt = Date.now()
    const timer = window.setInterval(() => setBatchElapsed(Math.floor((Date.now() - startedAt) / 1000)), 1000)
    return () => window.clearInterval(timer)
  }, [batchRunning])

  useEffect(() => {
    if (data && page > Math.max(1, data.total_pages)) setPage(Math.max(1, data.total_pages))
  }, [data, page])

  useEffect(() => { setSelectedIds([]) }, [queryKey, searchInput])
  const selectedUsers = users.filter((u) => selection.includes(u.id))
  const selectedIds = selectedUsers.map((u) => u.id)
  const hasProtected = selectedUsers.some((u) => u.roles_unknown || u.roles.length > 0)
  const hasFilters = Boolean(searchInput.trim() || statusFilter || roleFilter || domainFilter)
  const roleOptions = showAllRoles && allRoles.length > 0 ? allRoles : activatedRoles

  const clearFilters = () => {
    setSearchInput('')
    setStatusFilter('')
    setRoleFilter('')
    setDomainFilter('')
    setPage(1)
  }

  const handleHardRefresh = () => {
    if (fetching) return
    invalidate(`users:${orgId}:`)
    onMetaRefresh()
    void refetch(true)
  }

  const toggleAll = () => {
    if (users.length > 0 && selectedIds.length === users.length) setSelectedIds([])
    else setSelectedIds(users.map((u) => u.id))
  }

  const toggleOne = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const exportUsers = (scope: 'page' | 'selected' | 'all', fmt: 'xlsx' | 'csv' | 'txt') => {
    if (exporting || fetching || searchInput.trim() !== search) return
    const qs = new URLSearchParams({
      fmt,
      scope,
      page: String(scope === 'all' ? 1 : page),
      page_size: String(pageSize),
    })
    if (scope === 'selected') qs.set('ids', selectedIds.join(','))
    if (search) qs.set('search', search)
    if (roleFilter) qs.set('role_id', roleFilter)
    if (domainFilter) qs.set('domain', domainFilter)
    if (statusFilter === 'true' || statusFilter === 'false') qs.set('account_enabled', statusFilter)
    setExporting(true)
    downloadFile(`/api/orgs/${orgId}/users/export?${qs}`, `users.${fmt}`)
      .catch((e) => showToast(e.message, 'error'))
      .finally(() => setExporting(false))
  }

  const sendToTask = (kind: BatchTaskType) => {
    setTaskWizard({
      open: true,
      kind,
      upns: selectedUsers.map((u) => u.user_principal_name).join('\n'),
    })
  }

  const runQuickBatch = async (
    action: string,
    ids: string[],
    opts: { skuIds?: string[]; revoke?: boolean; title?: string } = {},
  ) => {
    if (!ids.length || batchRunning) return
    setBatchRunning(true)
    const idToLabel = new Map(users.map((u) => [u.id, u.user_principal_name]))
    try {
      const res = await api.quickBatchUsers(orgId, {
        user_ids: ids,
        action,
        sku_ids: opts.skuIds || [],
        revoke_sessions: Boolean(opts.revoke),
      })
      const okIds = (res.results || []).filter((r: any) => r.success).map((r: any) => String(r.id))
      if (okIds.length > 0) {
        if (action === 'delete') {
          markUsersDeleted(orgId, okIds, total)
        } else if (action === 'enable' || action === 'disable') {
          markUsersPatched(orgId, okIds, { account_enabled: action === 'enable' })
        } else if (action === 'assign_licenses' && opts.skuIds?.length) {
          const addLicenses = opts.skuIds.map((sid) => ({
            sku_id: sid,
            product_name: skus.find((s) => s.sku_id === sid)?.product_name || sid,
          }))
          markUsersPatched(orgId, okIds, { addLicenses })
        } else if (action === 'remove_licenses' && opts.skuIds?.length) {
          markUsersPatched(orgId, okIds, { removeLicenseIds: opts.skuIds })
        }
      }

      setBatchLicMode(null)
      setBatchConfirm(null)
      setBatchSkuIds([])
      setSelectedIds([])
      if (okIds.length > 0 && action !== 'revoke_sessions') {
        invalidate(`users:${orgId}`, false, true)
        invalidate(`summary:${orgId}`, false, true)
        if (action === 'delete') {
          invalidate(`recycle:${orgId}`, false, true)
        }
        if (action === 'delete' || action === 'assign_licenses' || action === 'remove_licenses') {
          invalidate(`meta:${orgId}`, false, true)
          if (metaRefreshTimerRef.current !== null) window.clearTimeout(metaRefreshTimerRef.current)
          metaRefreshTimerRef.current = window.setTimeout(() => {
            metaRefreshTimerRef.current = null
            if (!document.hidden) onMetaRefresh()
          }, 6_000)
        }
      }

      if (res.fail > 0) {
        const items: ResultItem[] = (res.results || []).map((r: any) => ({
          id: r.id,
          label: idToLabel.get(r.id) || r.id,
          ok: Boolean(r.success),
          message: r.message,
        }))
        setResultDialog({
          title: opts.title || '批量操作结果',
          action,
          skuIds: opts.skuIds,
          revoke: opts.revoke,
          items,
        })
      } else if (action === 'delete') {
        showToast(`已删除 ${res.success} 人（微软目录索引同步中，列表已即时更新）`, 'success')
      } else {
        showToast(`已完成 ${res.success} 人（列表已即时更新，微软目录后台同步中）`, 'success')
      }
    } catch (err: any) {
      showToast(err.message || '操作失败', 'error')
    } finally {
      setBatchRunning(false)
    }
  }

  return (
    <div className={selectedIds.length > 0 ? 'pb-24' : ''}>
      {/* Unified Panel Card: Filter Bar + List/Table + Pagination */}
      <Card padding={false} className="relative overflow-hidden">
        <InlineProgress active={fetching} />
        {optimistic.isSyncing && (
          <div className="px-3 sm:px-4 py-1.5 bg-blue-50/75 border-b border-blue-100 flex items-center justify-between gap-2 text-xs text-blue-700">
            <span className="inline-flex items-center gap-2 min-w-0">
              <span className="w-1.5 h-1.5 rounded-full bg-blue-500 animate-pulse shrink-0" />
              <span className="truncate">{optimistic.syncMessage}</span>
            </span>
            <button
              type="button"
              onClick={handleHardRefresh}
              disabled={fetching}
              className="shrink-0 font-medium hover:underline cursor-pointer disabled:opacity-50"
            >
              立即刷新
            </button>
          </div>
        )}

        {/* Integrated Compact Filter Header */}
        <div className="p-3 sm:p-4 border-b border-slate-200/80 bg-surface">
          {/* Desktop / Tablet single-row toolbar */}
          <div className="hidden sm:flex items-center gap-2 flex-wrap lg:flex-nowrap">
            <div className="relative flex-1 min-w-[170px] max-w-[260px]">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <Input
                data-search-input="true"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="搜索姓名、账号或 @域名"
                className="pl-8 pr-9 text-[12.5px]"
              />
              {searchInput ? (
                <button
                  type="button"
                  onClick={() => setSearchInput('')}
                  aria-label="清除搜索"
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              ) : (
                <kbd className="hidden lg:inline-flex items-center px-1.5 h-[18px] text-[12.5px] font-mono text-slate-400 bg-surface border border-slate-200 rounded absolute right-2 top-1/2 -translate-y-1/2 pointer-events-none">
                  /
                </kbd>
              )}
            </div>

            <Segmented
              size="sm"
              options={[
                { value: '', label: '全部' },
                { value: 'true', label: '启用' },
                { value: 'false', label: '禁用' },
              ]}
              value={statusFilter}
              onChange={(v) => setStatusFilter(v)}
            />

            {verifiedDomains.length > 1 && (
              <Select
                value={domainFilter}
                onChange={(e) => setDomainFilter(e.target.value)}
                className="w-auto min-w-[106px] max-w-[155px] text-xs"
                aria-label="按域名筛选"
              >
                <option value="">全部域名</option>
                {verifiedDomains.map((d) => (
                  <option key={d.id} value={d.id}>
                    @{d.id}
                  </option>
                ))}
              </Select>
            )}

            <Select
              value={roleFilter}
              onChange={(e) => {
                if (e.target.value === '__ALL__') {
                  setShowAllRoles(true)
                  ensureAllRoles()
                  return
                }
                setRoleFilter(e.target.value)
              }}
              className="w-auto min-w-[106px] max-w-[155px] text-xs"
              aria-label="按角色筛选"
            >
              <option value="">{showAllRoles ? '全部角色' : '已激活角色'}</option>
              {roleOptions.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.display_name}
                </option>
              ))}
              {!showAllRoles && <option value="__ALL__">更多角色…</option>}
            </Select>

            {hasFilters && (
              <Button size="xs" variant="ghost" onClick={clearFilters}>
                清除
              </Button>
            )}

            <div className="flex items-center gap-1.5 ml-auto">
              <IconButton label="刷新" disabled={fetching} size="sm" variant="secondary" onClick={handleHardRefresh}>
                <RefreshCw className={`w-3.5 h-3.5 ${fetching ? 'animate-spin' : ''}`} />
              </IconButton>
              <Menu
                size="sm"
                label={exporting ? '导出中…' : '导出'}
                icon={<Download className="w-3.5 h-3.5 text-slate-500" />}
                disabled={users.length === 0 || exporting || fetching || searchInput.trim() !== search}
                items={[
                  { header: `当前页 (${users.length})` },
                  { label: 'Excel (.xlsx)', icon: <FileSpreadsheet className="w-4 h-4" />, onClick: () => exportUsers('page', 'xlsx') },
                  { label: 'CSV (.csv)', icon: <FileText className="w-4 h-4" />, onClick: () => exportUsers('page', 'csv') },
                  { label: '仅 UPN (.txt)', icon: <FileText className="w-4 h-4" />, onClick: () => exportUsers('page', 'txt') },
                  ...(selectedIds.length > 0
                    ? [
                        { header: `已选 (${selectedIds.length})`, divider: true },
                        { label: 'Excel (.xlsx)', icon: <FileSpreadsheet className="w-4 h-4" />, onClick: () => exportUsers('selected', 'xlsx') },
                        { label: 'CSV (.csv)', icon: <FileText className="w-4 h-4" />, onClick: () => exportUsers('selected', 'csv') },
                      ]
                    : []),
                  { header: `全部筛选结果 (${total})`, divider: true },
                  { label: 'Excel (.xlsx)', icon: <FileSpreadsheet className="w-4 h-4" />, onClick: () => exportUsers('all', 'xlsx') },
                  { label: 'CSV (.csv)', icon: <FileText className="w-4 h-4" />, onClick: () => exportUsers('all', 'csv') },
                ]}
              />
            </div>
          </div>

          {/* Mobile compact 2-row balanced toolbar */}
          <div className="sm:hidden space-y-1.5">
            <div className="flex items-center gap-1.5">
              <div className="relative flex-1 min-w-0">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <Input
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="搜索姓名或账号…"
                  className="pl-8 pr-7 text-xs"
                />
                {searchInput && (
                  <button
                    type="button"
                    onClick={() => setSearchInput('')}
                    aria-label="清除搜索"
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
              <IconButton label="刷新" disabled={fetching} size="sm" variant="secondary" onClick={handleHardRefresh}>
                <RefreshCw className={`w-3.5 h-3.5 ${fetching ? 'animate-spin' : ''}`} />
              </IconButton>
              <Menu
                size="sm"
                trigger={
                  <IconButton label="导出" size="sm" variant="secondary" disabled={users.length === 0 || exporting || fetching || searchInput.trim() !== search}>
                    <Download className="w-3.5 h-3.5" />
                  </IconButton>
                }
                disabled={users.length === 0 || exporting || fetching || searchInput.trim() !== search}
                items={[
                  { header: `当前页 (${users.length})` },
                  { label: 'Excel (.xlsx)', icon: <FileSpreadsheet className="w-4 h-4" />, onClick: () => exportUsers('page', 'xlsx') },
                  { label: 'CSV (.csv)', icon: <FileText className="w-4 h-4" />, onClick: () => exportUsers('page', 'csv') },
                  { label: '仅 UPN (.txt)', icon: <FileText className="w-4 h-4" />, onClick: () => exportUsers('page', 'txt') },
                  { header: `全部筛选结果 (${total})`, divider: true },
                  { label: 'Excel (.xlsx)', icon: <FileSpreadsheet className="w-4 h-4" />, onClick: () => exportUsers('all', 'xlsx') },
                  { label: 'CSV (.csv)', icon: <FileText className="w-4 h-4" />, onClick: () => exportUsers('all', 'csv') },
                ]}
              />
            </div>

            <div className={`grid gap-1.5 ${verifiedDomains.length > 1 ? 'grid-cols-3' : 'grid-cols-2'}`}>
              <Select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="text-xs"
                aria-label="状态筛选"
              >
                <option value="">全部状态</option>
                <option value="true">仅启用</option>
                <option value="false">仅禁用</option>
              </Select>
              <Select
                value={roleFilter}
                onChange={(e) => {
                  if (e.target.value === '__ALL__') {
                    setShowAllRoles(true)
                    ensureAllRoles()
                    return
                  }
                  setRoleFilter(e.target.value)
                }}
                className="text-xs"
                aria-label="角色筛选"
              >
                <option value="">全部角色</option>
                {roleOptions.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.display_name}
                  </option>
                ))}
                {!showAllRoles && <option value="__ALL__">更多角色…</option>}
              </Select>
              {verifiedDomains.length > 1 && (
                <Select
                  value={domainFilter}
                  onChange={(e) => setDomainFilter(e.target.value)}
                  className="text-xs"
                  aria-label="域名筛选"
                >
                  <option value="">全部域名</option>
                  {verifiedDomains.map((d) => (
                    <option key={d.id} value={d.id}>
                      @{d.id}
                    </option>
                  ))}
                </Select>
              )}
            </div>
          </div>
        </div>

        {/* Body */}
        {error ? (
          <div className="p-3.5">
            <Notice
              tone="danger"
              action={
                <Button size="xs" variant="secondary" onClick={handleHardRefresh}>
                  重试
                </Button>
              }
            >
              {error}
            </Notice>
          </div>
        ) : loading && users.length === 0 ? (
          <TableSkeleton rows={8} cols={5} />
        ) : users.length === 0 ? (
          <EmptyState
            icon={<Users className="w-5 h-5" />}
            title={hasFilters ? '没有匹配的用户' : optimistic.isSyncing ? '微软目录索引同步中…' : '暂无用户'}
            description={
              hasFilters
                ? '请调整搜索词或筛选条件'
                : optimistic.isSyncing
                  ? '变更已提交云端，正在自动刷新最新名单，无需手动操作'
                  : '可以新建第一个用户'
            }
            actions={
              hasFilters ? (
                <Button size="xs" variant="secondary" onClick={clearFilters}>
                  清除筛选
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="primary"
                  disabled={!hasDefaultDomain}
                  icon={<Plus className="w-3.5 h-3.5" />}
                  onClick={onOpenCreate}
                >
                  新建用户
                </Button>
              )
            }
          />
        ) : (
          <>
            {/* High-density Mobile List (fits ~7-8 users per phone screen!) */}
            <div className={`sm:hidden transition-opacity duration-150 ${fetching ? 'opacity-65' : 'opacity-100'}`}>
              <div className="px-3 py-1.5 bg-surface-2/40 border-b border-slate-100 flex items-center justify-between text-[12.5px] text-slate-500">
                <Checkbox
                  checked={users.length > 0 && selectedIds.length === users.length}
                  indeterminate={selectedIds.length > 0 && selectedIds.length < users.length}
                  onChange={toggleAll}
                  label={<span className="text-[12.5px] text-slate-500">全选本页 ({users.length})</span>}
                />
                <span className="tabular-nums">共 {total} 人</span>
              </div>
              <div className="divide-y divide-slate-100">
                {users.map((u) => {
                  const isSelected = selectedIds.includes(u.id)
                  const isProtected = Boolean(u.roles_unknown || u.roles.length > 0)
                  const orderedLics = sortCoreSkusFirst(u.licenses)
                  const extraLics = Math.max(0, orderedLics.length - 2)
                  return (
                    <div
                      key={u.id}
                      onClick={() => onOpenUser(u)}
                      className={`px-3 py-2 flex items-start gap-2.5 cursor-pointer transition-colors ${
                        isSelected ? 'bg-blue-50/55' : 'active:bg-slate-50'
                      }`}
                    >
                      <div className="pt-1 shrink-0" onClick={(e) => e.stopPropagation()}>
                        <Checkbox
                          aria-label={u.user_principal_name}
                          checked={isSelected}
                          onChange={() => toggleOne(u.id)}
                        />
                      </div>
                      <UserAvatar name={u.display_name} upn={u.user_principal_name} size="md" className="mt-0.5" />
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="text-sm font-semibold text-slate-900 truncate">{u.display_name}</span>
                          {prependedIds.has(u.id) && <Badge tone="primary">同步中</Badge>}
                          {u.account_enabled ? (
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 shrink-0" title="已启用" />
                          ) : (
                            <Badge tone="danger">禁用</Badge>
                          )}
                          {u.roles_unknown ? (
                            <Badge tone="warning">未核实</Badge>
                          ) : u.roles.length > 0 ? (
                            <Badge tone={roleTone(u.roles[0].display_name)} className="max-w-[110px]">
                              <span className="truncate">{u.roles[0].display_name}</span>
                            </Badge>
                          ) : null}
                          {u.roles.length > 1 && <span className="text-[12.5px] text-slate-400">+{u.roles.length - 1}</span>}
                        </div>
                        <div className="text-[12.5px] font-mono text-slate-500 truncate leading-tight mt-0.5">
                          {u.user_principal_name}
                        </div>
                        {orderedLics.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1 mt-1">
                            {orderedLics.slice(0, 2).map((l) => (
                              <Badge key={l.sku_id} tone={isFreeOrViralSku(l) ? 'neutral' : 'primary'}>
                                <span className="truncate max-w-[155px]">{l.product_name}</span>
                              </Badge>
                            ))}
                            {extraLics > 0 && <Badge tone="neutral">+{extraLics}</Badge>}
                          </div>
                        )}
                      </div>
                      <div className="-mr-1 shrink-0" onClick={(e) => e.stopPropagation()}>
                        <Menu
                          trigger={
                            <IconButton label="操作" size="sm">
                              <MoreHorizontal className="w-4 h-4" />
                            </IconButton>
                          }
                          items={[
                            { label: '管理', icon: <Users className="w-4 h-4" />, onClick: () => onOpenUser(u) },
                            { label: '重置密码', icon: <KeyRound className="w-4 h-4" />, onClick: () => onResetPassword(u) },
                            u.account_enabled
                              ? {
                                  label: '禁用',
                                  icon: <UserX className="w-4 h-4" />,
                                  onClick: () => {
                                    setDisableRevoke(true)
                                    setBatchConfirm({
                                      action: 'disable',
                                      ids: [u.id],
                                      labels: [u.user_principal_name],
                                    })
                                  },
                                }
                              : {
                                  label: '启用',
                                  icon: <UserCheck className="w-4 h-4" />,
                                  onClick: () => setBatchConfirm({ action: 'enable', ids: [u.id], labels: [u.user_principal_name] }),
                                },
                            {
                              label: '撤销会话',
                              icon: <LogOut className="w-4 h-4" />,
                              onClick: () =>
                                setBatchConfirm({
                                  action: 'revoke_sessions',
                                  ids: [u.id],
                                  labels: [u.user_principal_name],
                                }),
                            },
                            {
                              label: isProtected ? '删除（角色保护中）' : '删除',
                              icon: <Trash2 className="w-4 h-4" />,
                              danger: true,
                              divider: true,
                              disabled: isProtected,
                              hint: isProtected ? '管理员或角色未核实账号受保护' : undefined,
                              onClick: () =>
                                setBatchConfirm({
                                  action: 'delete',
                                  ids: [u.id],
                                  labels: [u.user_principal_name],
                                }),
                            },
                          ]}
                        />
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>

            {/* Dense PC / Tablet Table */}
            <div key={queryKey} className="hidden sm:block tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th className="w-9">
                      <Checkbox
                        aria-label="选择当前页"
                        checked={users.length > 0 && selectedIds.length === users.length}
                        indeterminate={selectedIds.length > 0 && selectedIds.length < users.length}
                        onChange={toggleAll}
                      />
                    </th>
                    <th>用户</th>
                    <th>状态</th>
                    <th>角色</th>
                    <th>许可</th>
                    <th className="hidden 2xl:table-cell">地区 / 创建</th>
                    <th className="w-[1%] whitespace-nowrap text-right">操作</th>
                  </tr>
                </thead>
                <tbody className={`transition-opacity duration-150 ${fetching ? 'opacity-65' : 'opacity-100'}`}>
                  {users.map((u) => {
                    const isSelected = selectedIds.includes(u.id)
                    const isProtected = Boolean(u.roles_unknown || u.roles.length > 0)
                    const extraRoles = Math.max(0, u.roles.length - 2)
                    const orderedLics = sortCoreSkusFirst(u.licenses)
                    const extraLics = Math.max(0, orderedLics.length - 2)
                    const metaInfo = [
                      u.usage_location || '',
                      u.created_at ? formatDateOnly(u.created_at) : '',
                    ]
                      .filter((v) => v && v !== '未知')
                      .join(' · ')
                    return (
                      <tr
                        key={u.id}
                        className={`group row-clickable ${isSelected ? 'row-selected' : ''}`}
                        onClick={() => onOpenUser(u)}
                      >
                        <td onClick={(e) => e.stopPropagation()}>
                          <Checkbox
                            aria-label={u.user_principal_name}
                            checked={isSelected}
                            onChange={() => toggleOne(u.id)}
                          />
                        </td>
                        <td>
                          <div className="flex items-center gap-2.5 min-w-0 max-w-[235px]">
                            <UserAvatar name={u.display_name} upn={u.user_principal_name} />
                            <div className="min-w-0 leading-tight">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="text-sm font-semibold text-slate-900 truncate">{u.display_name}</span>
                                {prependedIds.has(u.id) && <Badge tone="primary">同步中</Badge>}
                              </div>
                              <div className="inline-flex items-center gap-1 max-w-full mt-0.5">
                                <span className="font-mono text-[12.5px] text-slate-500 truncate">
                                  {u.user_principal_name}
                                </span>
                                <CopyButton
                                  value={u.user_principal_name}
                                  label="复制登录名"
                                  className="w-5 h-5 opacity-0 group-hover:opacity-100 focus:opacity-100 transition-opacity"
                                />
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="whitespace-nowrap">
                          <Badge tone={u.account_enabled ? 'success' : 'danger'}>
                            {u.account_enabled ? '启用' : '禁用'}
                          </Badge>
                        </td>
                        <td className="whitespace-nowrap">
                          <div
                            className="flex flex-wrap gap-1 max-w-[220px]"
                            title={u.roles.map((r) => r.display_name).join('、') || undefined}
                          >
                            {u.roles_unknown ? (
                              <Badge tone="warning">未核实</Badge>
                            ) : u.roles.length === 0 ? (
                              <span className="text-xs text-slate-400">—</span>
                            ) : (
                              <>
                                {u.roles.slice(0, 2).map((r) => (
                                  <Badge key={r.id} tone={roleTone(r.display_name)}>
                                    <span className="truncate max-w-[140px]">{r.display_name}</span>
                                  </Badge>
                                ))}
                                {extraRoles > 0 && <Badge tone="neutral">+{extraRoles}</Badge>}
                              </>
                            )}
                          </div>
                        </td>
                        <td>
                          <div
                            className="flex flex-wrap gap-1 max-w-[360px]"
                            title={orderedLics.map((l) => l.product_name).join('、') || undefined}
                          >
                            {orderedLics.length === 0 ? (
                              <span className="text-xs text-slate-400">—</span>
                            ) : (
                              <>
                                {orderedLics.slice(0, 2).map((l) => (
                                  <Badge key={l.sku_id} tone={isFreeOrViralSku(l) ? 'neutral' : 'primary'}>
                                    <span className="truncate max-w-[165px]">{l.product_name}</span>
                                  </Badge>
                                ))}
                                {extraLics > 0 && <Badge tone="neutral">+{extraLics}</Badge>}
                              </>
                            )}
                          </div>
                        </td>
                        <td className="hidden 2xl:table-cell text-xs text-slate-500 tabular-nums whitespace-nowrap">
                          {metaInfo || '—'}
                        </td>
                        <td className="w-[1%] text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                          <div className="inline-flex items-center justify-end gap-0.5">
                            <IconButton
                              label="重置密码"
                              size="sm"
                              className="hidden lg:inline-flex"
                              onClick={() => onResetPassword(u)}
                            >
                              <KeyRound className="w-3.5 h-3.5" />
                            </IconButton>
                            <Menu
                              trigger={
                                <IconButton label="操作" size="sm">
                                  <MoreHorizontal className="w-4 h-4" />
                                </IconButton>
                              }
                              items={[
                                { label: '管理', icon: <Users className="w-4 h-4" />, onClick: () => onOpenUser(u) },
                                { label: '重置密码', icon: <KeyRound className="w-4 h-4" />, onClick: () => onResetPassword(u) },
                                u.account_enabled
                                  ? {
                                      label: '禁用',
                                      icon: <UserX className="w-4 h-4" />,
                                      onClick: () => {
                                        setDisableRevoke(true)
                                        setBatchConfirm({
                                          action: 'disable',
                                          ids: [u.id],
                                          labels: [u.user_principal_name],
                                        })
                                      },
                                    }
                                  : {
                                      label: '启用',
                                      icon: <UserCheck className="w-4 h-4" />,
                                      onClick: () => setBatchConfirm({ action: 'enable', ids: [u.id], labels: [u.user_principal_name] }),
                                    },
                                {
                                  label: '撤销会话',
                                  icon: <LogOut className="w-4 h-4" />,
                                  onClick: () =>
                                    setBatchConfirm({
                                      action: 'revoke_sessions',
                                      ids: [u.id],
                                      labels: [u.user_principal_name],
                                    }),
                                },
                                {
                                  label: isProtected ? '删除（角色保护中）' : '删除',
                                  icon: <Trash2 className="w-4 h-4" />,
                                  danger: true,
                                  divider: true,
                                  disabled: isProtected,
                                  hint: isProtected ? '管理员或角色未核实账号受保护' : undefined,
                                  onClick: () =>
                                    setBatchConfirm({
                                      action: 'delete',
                                      ids: [u.id],
                                      labels: [u.user_principal_name],
                                    }),
                                },
                              ]}
                            />
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}

        {/* Pagination */}
        {users.length > 0 && (
          <div className="px-3 py-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
            <span className="tabular-nums">
              {page}/{totalPages} 页 · 共 {total} 人
            </span>
            <div className="flex items-center gap-1.5">
              <Select
                value={pageSize}
                onChange={(e) => setPageSize(Number(e.target.value))}
                className="h-7 w-auto text-xs py-0.5"
                aria-label="每页条数"
              >
                <option value={25}>25 / 页</option>
                <option value={50}>50 / 页</option>
                <option value={100}>100 / 页</option>
                <option value={200}>200 / 页</option>
              </Select>
              <IconButton
                label="上一页"
                size="sm"
                variant="secondary"
                disabled={page <= 1}
                onClick={() => { setSelectedIds([]); setPage((p) => Math.max(1, p - 1)) }}
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </IconButton>
              <IconButton
                label="下一页"
                size="sm"
                variant="secondary"
                disabled={page >= totalPages}
                onClick={() => { setSelectedIds([]); setPage((p) => Math.min(totalPages, p + 1)) }}
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </IconButton>
            </div>
          </div>
        )}
      </Card>

      {/* Floating Selection Bar */}
      <SelectionBar
        count={selectedIds.length}
        onClear={() => setSelectedIds([])}
        dangerAction={
          <Button
            size="sm"
            variant="danger-soft"
            disabled={hasProtected || batchRunning}
            title={hasProtected ? '请先取消选择管理员或角色未核实的账号' : undefined}
            icon={<Trash2 className="w-3.5 h-3.5" />}
            onClick={() =>
              setBatchConfirm({
                action: 'delete',
                ids: selectedIds,
                labels: selectedUsers.map((u) => u.user_principal_name),
              })
            }
          >
            {hasProtected ? '受保护' : '删除'}
          </Button>
        }
      >
        <Button
          size="sm"
          variant="secondary"
          loading={batchRunning}
          icon={<UserCheck className="w-3.5 h-3.5" />}
          onClick={() => setBatchConfirm({ action: 'enable', ids: selectedIds, labels: selectedUsers.map(u => u.user_principal_name) })}
        >
          启用
        </Button>
        <Button
          size="sm"
          variant="secondary"
          disabled={batchRunning}
          icon={<UserX className="w-3.5 h-3.5" />}
          onClick={() => {
            setDisableRevoke(true)
            setBatchConfirm({
              action: 'disable',
              ids: selectedIds,
              labels: selectedUsers.map((u) => u.user_principal_name),
            })
          }}
        >
          禁用
        </Button>
        <Button
          size="sm"
          variant="secondary"
          disabled={batchRunning}
          icon={<KeyRound className="w-3.5 h-3.5" />}
          onClick={() => {
            if (selectedUsers.length === 1) onResetPassword(selectedUsers[0])
            else sendToTask('batch_reset_password')
          }}
        >
          改密
        </Button>
        <Button
          size="sm"
          variant="secondary"
          disabled={batchRunning}
          icon={<CreditCard className="w-3.5 h-3.5" />}
          onClick={() => {
            setBatchSkuIds([])
            setBatchLicMode('assign_licenses')
          }}
        >
          许可
        </Button>
        <Menu
          size="sm"
          label="更多"
          items={[
            {
              label: '回收许可',
              icon: <CreditCard className="w-4 h-4" />,
              onClick: () => {
                setBatchSkuIds([])
                setBatchLicMode('remove_licenses')
              },
            },
            {
              label: '撤销会话',
              icon: <LogOut className="w-4 h-4" />,
              onClick: () =>
                setBatchConfirm({
                  action: 'revoke_sessions',
                  ids: selectedIds,
                  labels: selectedUsers.map((u) => u.user_principal_name),
                }),
            },
            {
              label: '导出所选 (Excel)',
              icon: <Download className="w-4 h-4" />,
              onClick: () => exportUsers('selected', 'xlsx'),
            },
            {
              label: '转为后台任务执行…',
              hint: '适用于大批量操作与日志追踪',
              icon: <ToggleLeft className="w-4 h-4" />,
              divider: true,
              onClick: () => sendToTask('batch_license'),
            },
            {
              label: '批量删除（后台任务）…',
              hint: '大批量删除可异步追踪进度与日志',
              icon: <Trash2 className="w-4 h-4" />,
              danger: true,
              disabled: hasProtected,
              onClick: () => sendToTask('batch_delete'),
            },
          ]}
        />
      </SelectionBar>

      {/* Batch License Modal */}
      <Modal
        open={Boolean(batchLicMode)}
        title={batchLicMode === 'assign_licenses' ? '批量分配许可' : '批量回收许可'}
        subtitle={`${orgName} · ${selectedIds.length} 人`}
        busy={batchRunning}
        onClose={() => setBatchLicMode(null)}
        size="md"
        footer={
          <>
            <Button variant="secondary" onClick={() => setBatchLicMode(null)} disabled={batchRunning}>
              取消
            </Button>
            <Button
              variant="primary"
              loading={batchRunning}
              disabled={!selectedIds.length || !batchSkuIds.length}
              onClick={() =>
                batchLicMode &&
                runQuickBatch(batchLicMode, selectedIds, {
                  skuIds: batchSkuIds,
                  title: batchLicMode === 'assign_licenses' ? '批量分配许可' : '批量回收许可',
                })
              }
            >
              {batchLicMode === 'assign_licenses' ? '确认分配' : '确认回收'}
            </Button>
          </>
        }
      >
        <CollapsibleSection title={`核对账号（${selectedIds.length}）`}>
          <div className="text-xs max-h-32 overflow-y-auto break-all">
            {selectedUsers.map(u => <div key={u.id}>{u.user_principal_name}</div>)}
          </div>
        </CollapsibleSection>
        <div className="h-3" />
        {(() => {
          const coreSkus = skus.filter((s) => !isFreeOrViralSku(s))
          const freeSkus = skus.filter((s) => isFreeOrViralSku(s))
          const renderSku = (s: SkuInfo) => (
            <label key={s.sku_id} className="flex items-center justify-between px-3 py-2.5 text-sm hover:bg-slate-50 cursor-pointer gap-2">
              <span className="flex items-center gap-2 min-w-0">
                <Checkbox
                  checked={batchSkuIds.includes(s.sku_id)}
                  onChange={(e) =>
                    setBatchSkuIds((prev) =>
                      e.target.checked ? [...prev, s.sku_id] : prev.filter((id) => id !== s.sku_id),
                    )
                  }
                />
                <span className="truncate">{s.product_name}</span>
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
          return (
            <div className="space-y-3">
              {coreSkus.length > 0 && (
                <div className="max-h-52 overflow-y-auto border border-slate-200 rounded-xl divide-y divide-slate-100 scrollbar-thin">
                  {coreSkus.map(renderSku)}
                </div>
              )}
              {freeSkus.length > 0 && (
                <CollapsibleSection title={`免费与自助试用附带订阅 (${freeSkus.length})`} defaultOpen={coreSkus.length === 0}>
                  <div className="-mx-3.5 -my-3 divide-y divide-slate-100 max-h-44 overflow-y-auto scrollbar-thin">
                    {freeSkus.map(renderSku)}
                  </div>
                </CollapsibleSection>
              )}
              {batchRunning && batchElapsed >= 1 && (
                <div className="flex items-center gap-2 rounded-lg bg-slate-50 border border-slate-200 px-3 py-2 text-xs text-slate-600">
                  <span className="w-2 h-2 rounded-full bg-blue-500 animate-pulse shrink-0" />
                  <span>
                    正在批量更新许可证，请稍候…
                    <span className="tabular-nums text-slate-400 ml-1">（已耗时 {batchElapsed} 秒）</span>
                  </span>
                </div>
              )}
            </div>
          )
        })()}
      </Modal>

      {/* L1 Confirm Dialog */}
      <ConfirmDialog
        open={Boolean(batchConfirm)}
        title={
          batchConfirm?.action === 'enable' ? '启用账号' : batchConfirm?.action === 'disable'
            ? '禁用账号'
            : batchConfirm?.action === 'revoke_sessions'
              ? '撤销登录会话'
              : '删除用户'
        }
        danger={batchConfirm?.action !== 'enable'}
        loading={batchRunning}
        loadingMessage={
          batchConfirm?.action === 'delete'
            ? `正在批量提交删除 ${batchConfirm.ids.length} 人（微软 Graph 并发批处理中）…`
            : `正在批量处理 ${batchConfirm?.ids.length || 0} 人，请稍候…`
        }
        confirmText={
          batchConfirm?.action === 'enable' ? '确认启用' : batchConfirm?.action === 'disable'
            ? '确认禁用'
            : batchConfirm?.action === 'revoke_sessions'
              ? '确认撤销'
              : '确认删除'
        }
        requireText={batchConfirm?.action === 'delete' && batchConfirm.ids.length > 1 ? orgName : undefined}
        requireCheckLabel={batchConfirm?.action === 'delete' ? '已核对删除名单' : undefined}
        extra={
          batchConfirm?.action === 'disable' ? (
            <Checkbox
              checked={disableRevoke}
              onChange={(e) => setDisableRevoke(e.target.checked)}
              label="同时撤销登录会话"
            />
          ) : undefined
        }
        message={
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2 font-semibold">
              <Badge tone="primary">{orgName}</Badge>
              <span>共 {batchConfirm?.ids.length} 人</span>
            </div>
            <div className="max-h-36 overflow-y-auto rounded-lg border border-slate-200 bg-white p-2 text-xs font-mono text-slate-700 space-y-0.5 scrollbar-thin">
              {batchConfirm?.labels.map((label) => (
                <div key={label} className="break-all">
                  {label}
                </div>
              ))}
            </div>
            {batchConfirm?.action === 'delete' && (
              <div className="text-xs space-y-1">
                <div>将移入回收站，30 天内可恢复。删除后微软目录索引需约 5–30 秒同步，页面将即时更新并自动核对。</div>
                {batchConfirm.ids.length >= 20 && (
                  <div className="text-rose-700">提示：人数较多时也可通过底部「更多 → 批量删除（后台任务）」异步执行。</div>
                )}
              </div>
            )}
          </div>
        }
        onCancel={() => setBatchConfirm(null)}
        onConfirm={() => {
          if (!batchConfirm) return
          if (batchConfirm.action === 'disable') {
            void runQuickBatch('disable', batchConfirm.ids, { revoke: disableRevoke, title: '批量禁用' })
          } else {
            void runQuickBatch(batchConfirm.action, batchConfirm.ids, {
              title: batchConfirm.action === 'enable' ? '批量启用' : batchConfirm.action === 'delete' ? '批量删除' : '批量撤销会话',
            })
          }
        }}
      />

      {/* Batch Result Dialog */}
      <ResultDialog
        open={Boolean(resultDialog)}
        title={resultDialog?.title || '操作结果'}
        items={resultDialog?.items || []}
        retrying={batchRunning}
        onClose={() => setResultDialog(null)}
        onRetryFailed={(failedIds) => {
          if (!resultDialog) return
          const { action, skuIds, revoke, title } = resultDialog
          setResultDialog(null)
          if (action === 'delete' || action === 'disable' || action === 'enable' || action === 'revoke_sessions') {
            setBatchConfirm({ action, ids: failedIds, labels: resultDialog.items.filter(i => !i.ok).map(i => i.label) })
          } else {
            void runQuickBatch(action, failedIds, { skuIds, revoke, title })
          }
        }}
      />
      <TaskWizard
        open={taskWizard.open}
        orgs={orgs}
        initialOrgId={orgId}
        initialType={taskWizard.kind}
        initialStep={2}
        initialUpns={taskWizard.upns}
        onClose={() => setTaskWizard((prev) => ({ ...prev, open: false }))}
        onCreated={(created) => {
          setTaskWizard({ open: false })
          invalidate('tasks:')
          invalidate('dashboard:')
          navigate(`/tasks/${created.id}`)
        }}
      />
    </div>
  )
}
