import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  ChevronLeft,
  ChevronRight,
  Copy,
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
  SlidersHorizontal,
  ToggleLeft,
  Trash2,
  UserCheck,
  Users,
  UserX,
  X,
} from 'lucide-react'
import { api, downloadFile, uncertainWrite } from '../../api/client'
import type { BatchTaskType, DomainInfo, PaginatedResponse, RoleSummary, SkuInfo, UserRow } from '../../api/types'
import { CollapsibleSection } from '../../components/CollapsibleSection'
import { useToast } from '../../components/Toast'
import { useOrg } from '../../context/OrgContext'
import { useDebouncedValue, useMedia } from '../../lib/hooks'
import { TaskWizard } from '../tasks/TaskWizard'
import {
  applyPatchToUserRow,
  markUsersDeleted,
  markUsersPatched,
  reconcileActiveUsers,
  useOrgOptimistic,
} from '../../lib/optimistic'
import { useVerifyChanges } from '../../lib/verifyChanges'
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
  metaLoading,
  requestMeta,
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
  metaLoading: boolean
  requestMeta: () => void
}) {
  const { showToast } = useToast()
  const { orgs } = useOrg()
  const navigate = useNavigate()
  const [taskWizard, setTaskWizard] = useState<{ open: boolean; kind?: BatchTaskType; upns?: string; ids?: Record<string, string> }>({ open: false })

  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(50)
  const compact = useMedia('(max-width: 1099px)')
  const [filtersOpen, setFiltersOpen] = useState(false)
  const [expanded, setExpanded] = useState(false)
  const [searchInput, setSearch] = useState('')
  const setSearchInput = (value: string) => {
    setPage(1)
    setExpanded(false)
    setSearch(value)
  }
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

  const waiting = searchInput.trim() !== search
  const queryKey = 'users:' + orgId + ':' + JSON.stringify([search, expanded, roleFilter, domainFilter, statusFilter, page, pageSize])
  const { data, error, fetching: reading, refetch } = useQuery<PaginatedResponse<UserRow>>(
    waiting ? null : queryKey,
    (signal, refresh) => api.listUsers(orgId, {
      refresh, search, expanded, role_id: roleFilter, domain: domainFilter, account_enabled: statusFilter, page, page_size: pageSize,
    }, signal),
    { staleTime: 60_000 },
  )
  const fetching = waiting || reading
  const loading = !error && (fetching || !data)
  const locked = loading || !!error || !!data?.incomplete
  // Rows and labels have independent lifetimes. A delayed role map never gates navigation.
  const forceBadges = useRef(false)
  const ids = useMemo(() => data?.items.map(u => u.id) || [], [data])
  const badges = useQuery(
    !loading && !error && ids.length ? 'badges:' + orgId + ':' + ids.join(',') : null,
    (signal, refresh) => {
      const force = refresh || forceBadges.current
      forceBadges.current = false
      return api.userBadges(orgId, ids, force, signal)
    },
    { staleTime: 60_000 },
  )
  const labels = badges.error ? undefined : badges.data
  const optimistic = useOrgOptimistic(orgId)
  const noFilters = !search && !roleFilter && !domainFilter && !statusFilter

  const rawUsers = useMemo(() => (data?.items || []).map(u => {
    if (!labels) return u
    return {
      ...u, roles: labels.roles[u.id] || [], roles_unknown: labels.roles_unknown || !(u.id in labels.roles),
      licenses: u.licenses.map(l => ({ ...l, product_name: labels.sku_names[l.sku_id] || l.product_name })),
    }
  }), [data, labels])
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
  }, [data, rawUsers, orgId, page, noFilters])

  useEffect(() => {
    if (data) onTotalChange(Math.max(0, data.total - hiddenCount + prependedIds.size))
  }, [data, hiddenCount, prependedIds.size, onTotalChange])

  const checkWarning = useVerifyChanges(orgId, queryKey, data, optimistic, skus, noFilters, statusFilter, locked)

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

  useEffect(() => {
    setSelectedIds([])
    setBatchConfirm(null)
    setBatchLicMode(null)
    setResultDialog(null)
  }, [queryKey, searchInput])
  useEffect(() => {
    if (locked && !batchRunning) {
      setSelectedIds([])
      setBatchConfirm(null)
      setBatchLicMode(null)
    }
  }, [locked, batchRunning])
  const selectedUsers = locked ? [] : users.filter((u) => selection.includes(u.id))
  const selectedIds = selectedUsers.map((u) => u.id)
  const largeBatch = selectedIds.length > 20
  const stateUnknown = selectedUsers.some(u => u.account_enabled == null)
  const stateHint = stateUnknown ? '请先取消选择状态未核实的账号' : undefined
  const hasProtected = selectedUsers.some((u) => u.roles_unknown || u.roles.length > 0)
  const hasFilters = Boolean(searchInput.trim() || statusFilter || roleFilter || domainFilter)
  const filterCount = [statusFilter, roleFilter, domainFilter].filter(Boolean).length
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
    forceBadges.current = true
    invalidate(`badges:${orgId}:`, true, true)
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
    if (exporting || locked) return
    const qs = new URLSearchParams({
      fmt,
      scope,
      expanded: String(expanded),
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
      ids: Object.fromEntries(selectedUsers.map(u => [u.user_principal_name.toLowerCase(), u.id])),
      upns: selectedUsers.map((u) => u.user_principal_name).join('\n'),
    })
  }

  const runQuickBatch = async (
    action: string,
    ids: string[],
    opts: { skuIds?: string[]; revoke?: boolean; title?: string } = {},
  ) => {
    if (!ids.length || batchRunning || locked) return
    if (ids.some(id => !users.some(u => u.id === id))) {
      setBatchConfirm(null)
      showToast('名单已变化，请刷新后重新选择。', 'warning')
      return
    }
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
      const disabledIds = res.results.filter(r => r.completed_step === 'disable').map(r => r.id)
      if (disabledIds.length) markUsersPatched(orgId, disabledIds, { account_enabled: false })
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
      if ((okIds.length || res.pending || disabledIds.length) && action !== 'revoke_sessions') {
        invalidate('dashboard:', false, true)
        invalidate('overview:', false, true)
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
          pending: !!r.pending,
          completedStep: !!r.completed_step,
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
        showToast(`已删除 ${res.success} 人`, 'success')
      } else {
        showToast(`已完成 ${res.success} 人`, 'success')
      }
    } catch (err: any) {
      if (uncertainWrite(err)) {
        setBatchLicMode(null)
        setBatchConfirm(null)
        setSelectedIds([])
        setResultDialog({ title: '操作待核实', action, items: ids.map(id => ({
          id, label: idToLabel.get(id) || id, ok: false, pending: true, message: err.message || '未收到确认',
        })) })
      } else showToast(err.message || '操作失败', 'error')
    } finally {
      setBatchRunning(false)
    }
  }

  return (
    <div className={selectedIds.length > 0 ? 'pb-36 sm:pb-24' : ''}>
      {/* Unified Panel Card: Filter Bar + List/Table + Pagination */}
      <Card padding={false} className="relative overflow-hidden">
        <InlineProgress active={fetching} />
        {data?.incomplete && <Notice tone="warning" action={
          <Button size="xs" onClick={() => navigate('/orgs?summary=' + encodeURIComponent(orgId))}>检查组织</Button>
        }>{data.warning || '部分角色成员未核实，已暂停批量操作和导出。'}</Notice>}
        {!data?.incomplete && (badges.error || labels?.roles_unknown) && <Notice tone="warning" action={
          <Button size="xs" loading={badges.fetching} onClick={() => void badges.refetch(true)}>重新读取</Button>
        }>{badges.error || '角色尚未核实，已暂停删除。'}</Notice>}
        {checkWarning && <Notice tone="warning">{checkWarning}</Notice>}
        {optimistic.isSyncing && !checkWarning && (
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

        <div className="p-3 sm:p-4 border-b border-slate-100 bg-surface">
          <div className="flex items-center flex-wrap gap-2">
            <div className="relative grow w-full sm:w-auto sm:max-w-lg min-w-0">
              <Search size={16} className="text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <Input aria-label="搜索用户" data-search-input="true" value={searchInput}
                onChange={e => setSearchInput(e.target.value)} placeholder="搜索姓名、账号或 @域名"
                className="pl-9 pr-10" />
              {searchInput ? <button type="button" onClick={() => setSearchInput('')} aria-label="清除搜索"
                className="absolute inset-y-0 right-0 w-10 grid place-items-center text-slate-500"><X size={16} /></button> :
                <kbd className="hidden lg:block text-xs text-slate-500 border border-slate-200 rounded absolute px-1.5 right-2 top-1/2 -translate-y-1/2">/</kbd>}
            </div>
            <Button aria-expanded={filtersOpen} size="sm" icon={<SlidersHorizontal size={15} />}
              onClick={() => { if (!filtersOpen) requestMeta(); setFiltersOpen(v => !v) }} className={filterCount || filtersOpen ? 'tinted-button' : ''}>
              筛选{filterCount > 0 && ' ' + filterCount}
            </Button>
            <div className="flex gap-2 items-center ml-auto">
              <IconButton label="刷新" disabled={fetching} variant="secondary" onClick={handleHardRefresh}>
                <RefreshCw size={15} className={fetching ? 'animate-spin' : ''} />
              </IconButton>
              <Menu
                size="sm"
                label={exporting ? '导出中…' : '导出'}
                icon={<Download className="w-3.5 h-3.5 text-slate-500" />}
                disabled={users.length === 0 || exporting || locked}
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
          {filtersOpen && <div className="mt-3 flex flex-wrap items-center gap-2">
            <Select value={statusFilter} onChange={e => { setPage(1); setStatusFilter(e.target.value) }}
              className="sm:w-auto sm:min-w-[130px]" aria-label="状态筛选">
              <option value="">全部状态</option><option value="true">仅启用</option><option value="false">仅禁用</option>
            </Select>
            {metaLoading && <span className="text-xs text-slate-500" role="status">读取域名和角色…</span>}
            {verifiedDomains.length > 1 && <Select value={domainFilter}
              onChange={e => { setPage(1); setDomainFilter(e.target.value) }}
              className="sm:w-auto sm:max-w-[275px]" aria-label="按域名筛选">
              <option value="">全部域名</option>
              {verifiedDomains.map(d => <option key={d.id} value={d.id}>@{d.id}</option>)}
            </Select>}
            <Select value={roleFilter} disabled={metaLoading} onChange={e => {
              if (e.target.value === '__ALL__') { setShowAllRoles(true); void ensureAllRoles(); return }
              setPage(1)
              setRoleFilter(e.target.value)
            }} className="sm:w-auto sm:max-w-[260px]" aria-label="按角色筛选">
              <option value="">全部角色</option>
              {roleOptions.map(r => <option key={r.id} value={r.id}>{r.display_name}</option>)}
              {!allRoles.length && <option value="__ALL__">更多角色…</option>}
            </Select>
            {hasFilters && <Button size="sm" variant="ghost" onClick={clearFilters}>清除筛选</Button>}
          </div>}
          {expanded && <p className="text-xs text-slate-500 pt-2">已扩大搜索范围 · <button type="button" className="text-blue-700"
            onClick={() => { setPage(1); setExpanded(false) }}>恢复前缀搜索</button></p>}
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
        ) : loading ? (
          <TableSkeleton rows={8} cols={5} />
        ) : users.length === 0 ? (
          <EmptyState
            icon={<Users className="w-5 h-5" />}
            title={hasFilters ? '没有匹配的用户' : optimistic.isSyncing ? '微软目录索引同步中…' : '暂无用户'}
            description={
              hasFilters
                ? '请调整搜索词或筛选条件'
                : optimistic.isSyncing
                  ? '目录尚未更新，请稍后刷新'
                  : '可以新建第一个用户'
            }
            actions={
              hasFilters ? (
                <>
                  {search && !expanded && <Button variant="primary" onClick={() => { setPage(1); setExpanded(true) }}>扩大搜索</Button>}
                  <Button onClick={clearFilters}>清除筛选</Button>
                </>
              ) : (
                <Button
                  size="sm"
                  variant="primary"
                  loading={metaLoading}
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
            {compact ? <div>
              <div className="px-3 py-1.5 bg-surface-2/40 border-b border-slate-100 flex items-center justify-between text-[12.5px] text-slate-500">
                <Checkbox
                  checked={users.length > 0 && selectedIds.length === users.length}
                  indeterminate={selectedIds.length > 0 && selectedIds.length < users.length}
                  disabled={locked} onChange={toggleAll}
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
                      <label className="row-check shrink-0" onClick={(e) => e.stopPropagation()}>
                        <Checkbox
                          aria-label={u.user_principal_name}
                          checked={isSelected}
                          disabled={locked} onChange={() => toggleOne(u.id)}
                        />
                      </label>
                      <UserAvatar name={u.display_name} upn={u.user_principal_name} size="md" className="mt-0.5" />
                      <div className="flex-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                          <button type="button" className="text-sm text-left font-semibold text-slate-900 truncate max-w-full" aria-label={`打开 ${u.user_principal_name} ${u.display_name || ''}`}>{u.display_name || u.user_principal_name}</button>
                          {prependedIds.has(u.id) && <Badge tone="primary">同步中</Badge>}
                          {u.account_enabled == null ? <Badge tone="warning">状态未核实</Badge> : u.account_enabled ? (
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 shrink-0" title="已启用" />
                          ) : (
                            <Badge tone="danger">禁用</Badge>
                          )}
                          {u.roles_unknown && badges.loading ? <span className="text-xs text-slate-500">角色读取中</span> : u.roles_unknown ? (
                            <Badge tone="warning">未核实</Badge>
                          ) : u.roles.length > 0 ? (
                            <Badge tone={roleTone(u.roles[0].display_name)} className="max-w-[110px]">
                              <span className="truncate">{u.roles[0].display_name}</span>
                            </Badge>
                          ) : null}
                          {u.roles.length > 1 && <span className="text-[12.5px] text-slate-400">+{u.roles.length - 1}</span>}
                        </div>
                        <div className="text-[12.5px] font-mono text-slate-500 break-all leading-snug mt-0.5 select-text">
                          {u.user_principal_name}
                        </div>
                        {u.licenses_unknown && <Badge tone="warning">许可待核实</Badge>}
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
                            { label: '复制登录名', icon: <Copy size={16} />, onClick: async () => {
                              try {
                                await navigator.clipboard.writeText(u.user_principal_name)
                                showToast('已复制登录名', 'success')
                              } catch { showToast('请长按登录名复制', 'warning') }
                            } },
                            { label: '管理', icon: <Users className="w-4 h-4" />, onClick: () => onOpenUser(u) },
                            { label: '重置密码', icon: <KeyRound className="w-4 h-4" />, onClick: () => onResetPassword(u) },
                            u.account_enabled == null ? { label: '状态未核实', disabled: true } : u.account_enabled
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
            </div> : <div key={queryKey} className="tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th className="w-9">
                      <Checkbox
                        aria-label="选择当前页"
                        checked={users.length > 0 && selectedIds.length === users.length}
                        indeterminate={selectedIds.length > 0 && selectedIds.length < users.length}
                        disabled={locked} onChange={toggleAll}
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
                            disabled={locked} onChange={() => toggleOne(u.id)}
                          />
                        </td>
                        <td>
                          <div className="flex items-center gap-2.5 min-w-0 w-[clamp(245px,22vw,400px)]">
                            <UserAvatar name={u.display_name} upn={u.user_principal_name} />
                            <div className="min-w-0 leading-tight">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <button type="button" className="text-sm text-left font-semibold text-slate-900 truncate" aria-label={`打开 ${u.user_principal_name} ${u.display_name || ''}`}>{u.display_name || u.user_principal_name}</button>
                                {prependedIds.has(u.id) && <Badge tone="primary">同步中</Badge>}
                              </div>
                              <div className="inline-flex items-center gap-1 max-w-full mt-0.5">
                                <span className="font-mono text-[12.5px] text-slate-500 break-all line-clamp-2" title={u.user_principal_name}>
                                  {u.user_principal_name}
                                </span>
                                <CopyButton
                                  value={u.user_principal_name}
                                  label="复制登录名"
                                  className="w-7 h-7 shrink-0 opacity-65 group-hover:opacity-100 focus:opacity-100 transition-opacity"
                                />
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="whitespace-nowrap">
                          <Badge tone={u.account_enabled == null ? 'warning' : u.account_enabled ? 'success' : 'danger'}>
                            {u.account_enabled == null ? '未核实' : u.account_enabled ? '启用' : '禁用'}
                          </Badge>
                        </td>
                        <td className="whitespace-nowrap">
                          <div
                            className="flex flex-wrap gap-1 max-w-[220px]"
                            title={u.roles.map((r) => r.display_name).join('、') || undefined}
                          >
                            {u.roles_unknown && badges.loading ? <span className="text-xs text-slate-500">角色读取中</span> : u.roles_unknown ? (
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
                            {u.licenses_unknown ? <Badge tone="warning">待核实</Badge> : orderedLics.length === 0 ? (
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
                                u.account_enabled == null ? { label: '状态未核实', disabled: true } : u.account_enabled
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
            </div>}
          </>
        )}

        {/* Pagination */}
        {!locked && users.length > 0 && (
          <div className="px-3 py-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
            <span className="tabular-nums">
              {page}/{totalPages} 页 · 共 {total} 人
            </span>
            <div className="flex items-center gap-1.5">
              <Select
                value={pageSize}
                onChange={(e) => { setPage(1); setPageSize(Number(e.target.value)) }}
                className="sm:h-7 w-auto text-xs py-0.5"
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
      >
        {largeBatch ? <Button size="sm" disabled={batchRunning || stateUnknown} title={stateHint} icon={<ToggleLeft size={16} />}
          onClick={() => sendToTask('batch_status')}>启用 / 禁用</Button> : <>
        <Button
          size="sm"
          variant="secondary"
          loading={batchRunning}
          disabled={stateUnknown}
          title={stateHint}
          icon={<UserCheck className="w-3.5 h-3.5" />}
          onClick={() => setBatchConfirm({ action: 'enable', ids: selectedIds, labels: selectedUsers.map(u => u.user_principal_name) })}
        >
          启用
        </Button>
        <Button
          size="sm"
          variant="secondary"
          disabled={batchRunning || stateUnknown}
          title={stateHint}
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
        </Button></>}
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
            if (largeBatch) { sendToTask('batch_license'); return }
            setBatchSkuIds([])
            requestMeta()
            setBatchLicMode('assign_licenses')
          }}
        >
          许可
        </Button>
        <Menu
          size="sm"
          label="更多"
          disabled={batchRunning}
          items={[
            {
              label: '回收许可',
              disabled: largeBatch,
              icon: <CreditCard className="w-4 h-4" />,
              onClick: () => {
                setBatchSkuIds([])
                requestMeta()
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
              label: '批量许可（后台任务）…',
              hint: '适用于大批量操作与日志追踪',
              icon: <ToggleLeft className="w-4 h-4" />,
              divider: true,
              onClick: () => sendToTask('batch_license'),
            },
            { header: '危险操作', divider: true },
            {
              label: hasProtected ? '暂不可删除' : largeBatch ? '批量删除（后台任务）…' : '删除所选用户…',
              hint: hasProtected ? '先取消选择管理员或角色未核实的账号' : '移入回收站，提交前需核对名单',
              icon: <Trash2 className="w-4 h-4" />,
              danger: true,
              disabled: hasProtected,
              onClick: () => largeBatch ? sendToTask('batch_delete') : setBatchConfirm({
                action: 'delete', ids: selectedIds, labels: selectedUsers.map(u => u.user_principal_name),
              }),
            },
          ]}
        />
      </SelectionBar>

      {/* Batch License Modal */}
      <Modal
        open={!!batchLicMode && (!locked || batchRunning)}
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
              disabled={metaLoading || !selectedIds.length || !batchSkuIds.length || batchSkuIds.some(id => !skus.some(s => s.sku_id === id))}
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
        {metaLoading ? <p role="status" className="text-sm text-slate-500 py-3">正在读取许可…</p>
          : !skus.length && <Notice tone="warning">未读取到可用许可，请检查组织订阅或权限。</Notice>}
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
        disabled={locked}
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
            ? `正在将 ${batchConfirm.ids.length} 个账号移入回收站…`
            : `正在批量处理 ${batchConfirm?.ids.length || 0} 人，请稍候…`
        }
        confirmText={
          batchConfirm?.action === 'enable' ? '确认启用' : batchConfirm?.action === 'disable'
            ? disableRevoke ? '禁用并撤销会话' : '确认禁用'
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
              <strong className="break-all">{orgName}</strong>
              <span>共 {batchConfirm?.ids.length} 人</span>
            </div>
            <div tabIndex={0} aria-label="待操作账号" role="region" className="max-h-36 overflow-y-auto rounded-lg border border-slate-200 bg-white p-2 text-xs font-mono text-slate-700 space-y-0.5 scrollbar-thin">
              {batchConfirm?.labels.map((label) => (
                <div key={label} className="break-all">
                  {label}
                </div>
              ))}
            </div>
            {batchConfirm?.action === 'disable' && <p>账号将无法登录。{disableRevoke && '现有会话也将失效。'}</p>}
            {batchConfirm?.action === 'revoke_sessions' && <p>这些用户将需要重新登录。</p>}
            {batchConfirm?.action === 'delete' && (
              <div className="text-xs space-y-1">
                <div>将移入回收站，30 天内可恢复。</div>
              </div>
            )}
          </div>
        }
        onCancel={() => setBatchConfirm(null)}
        onConfirm={() => {
          if (!batchConfirm || locked) return
          if (batchConfirm.ids.some((id, i) => !users.some(u => u.id === id && u.user_principal_name === batchConfirm.labels[i]))) {
            setBatchConfirm(null)
            showToast('名单已变化，请刷新后重新选择。', 'warning')
            return
          }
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
          if (!resultDialog || locked) return
          const { action, skuIds, revoke, title } = resultDialog
          setResultDialog(null)
          if (action === 'delete' || action === 'disable' || action === 'enable' || action === 'revoke_sessions') {
            setBatchConfirm({ action, ids: failedIds, labels: resultDialog.items.filter(i => failedIds.includes(i.id)).map(i => i.label) })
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
        expectedIds={taskWizard.ids}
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
