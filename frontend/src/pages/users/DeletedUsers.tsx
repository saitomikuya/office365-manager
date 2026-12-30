import React, { useEffect, useMemo, useState } from 'react'
import { MoreHorizontal, RefreshCw, RotateCcw, Search, Trash2 } from 'lucide-react'
import { api, uncertainWrite } from '../../api/client'
import type { DeletedUser } from '../../api/types'
import { useToast } from '../../components/Toast'
import { markRecycleRemoved, reconcileDeletedUsers, useOrgOptimistic } from '../../lib/optimistic'
import { useMedia } from '../../lib/hooks'
import { invalidate, useQuery } from '../../lib/query'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  EmptyState,
  IconButton,
  InlineProgress,
  Input,
  Menu,
  Notice,
  SelectionBar, ResultDialog, type ResultItem,
  TableSkeleton,
} from '../../ui'
import { formatDateTime } from '../../utils/format'

export function DeletedUsers({
  orgId,
  orgName,
}: {
  orgId: string
  orgName: string
}) {
  const { showToast } = useToast()
  const compact = useMedia('(max-width: 940px)')
  const [results, setResults] = useState<ResultItem[]>([])
  const [search, setSearch] = useState('')
  const [selection, setSelected] = useState<string[]>([])
  const [processing, setProcessing] = useState(false)
  const [confirmTarget, setConfirmTarget] = useState<{ mode: 'single' | 'batch'; ids: string[] } | null>(null)

  const { data: items = [], error, loading, fetching, refetch } = useQuery<DeletedUser[]>(
    `recycle:${orgId}`,
    (signal, refresh) => api.listDeletedUsers(orgId, signal, refresh),
    { staleTime: 60_000 },
  )
  const optimistic = useOrgOptimistic(orgId)

  useEffect(() => {
    if (!loading && !error) reconcileDeletedUsers(orgId, items)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [items, loading, orgId])

  useEffect(() => {
    if (fetching || error) {
      setSelected([])
      setConfirmTarget(null)
    }
  }, [error, fetching])

  useEffect(() => {
    if (!optimistic.isSyncing) return
    const timer = window.setTimeout(() => {
      if (!document.hidden && !document.querySelector('dialog[open]')) void refetch(true)
    }, 12_000)
    return () => window.clearTimeout(timer)
  }, [optimistic.isSyncing, refetch])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return items.filter((i) => {
      if (optimistic.removedDeletedIds.has(i.id)) return false
      if (!q) return true
      return (
        (i.display_name || '').toLowerCase().includes(q) ||
        (i.user_principal_name || '').toLowerCase().includes(q)
      )
    })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [items, search, optimistic.version])

  const selected = error || fetching ? [] : filtered.filter(item => selection.includes(item.id)).map(item => item.id)
  const allChecked = filtered.length > 0 && filtered.every((i) => selected.includes(i.id))
  const someChecked = selected.length > 0 && !allChecked

  const toggleAll = () => {
    if (allChecked) setSelected([])
    else setSelected(filtered.map((i) => i.id))
  }

  const toggleOne = (id: string) => {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const perform = async (ids: string[], action: 'restore' | 'permanent_delete') => {
    if (!ids.length || processing || fetching || error) return
    const labels = new Map(filtered.map(u => [u.id, u.user_principal_name]))
    if (!ids.every(id => labels.has(id))) {
      setConfirmTarget(null)
      showToast('名单已变化，请刷新后重新选择。', 'warning')
      return
    }
    setProcessing(true)
    const restore = action === 'restore'
    try {
      let completed: string[]
      if (ids.length === 1) {
        if (restore) await api.restoreDeletedUser(orgId, ids[0])
        else await api.permanentDeleteUser(orgId, ids[0])
        completed = ids
      } else {
        const res = await api.batchDeletedUsers(orgId, ids, action)
        const rows = (res.results || []).map(r => ({
          id: r.id, label: labels.get(r.id) || r.id, ok: r.success, pending: r.pending, message: r.message,
        }))
        completed = rows.filter(r => r.ok).map(r => r.id)
        if (completed.length < ids.length) setResults(rows)
      }
      if (completed.length === ids.length) showToast((restore ? '已恢复 ' : '已永久清除 ') + ids.length + ' 人', 'success')
      if (completed.length) {
        markRecycleRemoved(orgId, completed, restore ? 'restore' : 'purge', items.length)
        if (restore) invalidate('users:' + orgId, false, true)
        invalidate('summary:' + orgId, false, true)
        invalidate('recycle:' + orgId, false, true)
        invalidate('overview:', false, true)
        invalidate('dashboard:', false, true)
      }
    } catch (err: any) {
      if (uncertainWrite(err)) setResults(ids.map(id => ({ id, label: labels.get(id) || id, ok: false, pending: true, message: err.message })))
      else showToast(err.message || '操作失败', 'error')
    } finally {
      setProcessing(false)
      setConfirmTarget(null)
      setSelected([])
    }
  }

  const handleRestore = (ids: string[]) => perform(ids, 'restore')
  const handlePurge = () => confirmTarget && perform(confirmTarget.ids, 'permanent_delete')

  return (
    <div className={selected.length > 0 ? 'pb-24' : ''}>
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
              onClick={() => refetch(true)}
              disabled={fetching}
              className="shrink-0 font-medium hover:underline cursor-pointer disabled:opacity-50"
            >
              立即刷新
            </button>
          </div>
        )}
        <div className="p-3 sm:p-4 border-b border-slate-200/80 bg-surface flex items-center gap-2">
          <div className="relative flex-1 min-w-0 max-w-xs">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <Input
              aria-label="筛选已删除用户"
              data-search-input="true"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value)
                setConfirmTarget(null)
                setSelected([])
              }}
              placeholder="筛选已删除用户…"
              className="pl-8 text-xs"
            />
          </div>
          <Button
            size="sm"
            variant="secondary"
            className="ml-auto shrink-0"
            icon={<RefreshCw className={`w-3.5 h-3.5 ${fetching ? 'animate-spin' : ''}`} />}
            disabled={fetching}
            onClick={() => refetch(true)}
          >
            刷新
          </Button>
        </div>

        {error ? (
          <div className="p-3.5">
            <Notice
              tone="danger"
              action={
                <Button size="xs" variant="secondary" onClick={() => refetch(true)}>
                  重试
                </Button>
              }
            >
              {error}
            </Notice>
          </div>
        ) : loading || fetching ? (
          <TableSkeleton rows={5} cols={5} />
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={<Trash2 className="w-5 h-5" />}
            title={search ? '没有匹配的已删除用户' : optimistic.isSyncing ? '回收站数据同步中…' : '回收站为空'}
            description={
              search
                ? '请尝试更换关键词'
                : optimistic.isSyncing
                  ? '刚删除或清理的账号需约 5–30 秒在微软云端同步，页面将自动刷新'
                  : '删除的用户暂存 30 天，期间可随时恢复'
            }
          />
        ) : (
          <>
            {compact ? <div className="divide-y divide-slate-100">
              <div className="flex px-3 py-2">
                <Checkbox checked={allChecked} indeterminate={someChecked} onChange={toggleAll} label={`全选（${filtered.length} 人）`} />
              </div>
              {filtered.map((u) => (
                <div
                  key={u.id}
                  className={`px-3 py-2 flex items-start gap-2.5 ${selected.includes(u.id) ? 'bg-blue-50/55' : ''}`}
                >
                  <div className="pt-1 shrink-0">
                    <Checkbox
                      aria-label={u.user_principal_name}
                      checked={selected.includes(u.id)}
                      onChange={() => toggleOne(u.id)}
                    />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="text-sm font-semibold text-slate-900 truncate">
                        {u.display_name || '—'}
                      </span>
                      {u.days_remaining !== null && (
                        <Badge tone={u.days_remaining <= 5 ? 'danger' : 'warning'}>剩 {u.days_remaining} 天</Badge>
                      )}
                    </div>
                    <div className="text-[12.5px] font-mono text-slate-500 truncate mt-0.5">
                      {u.user_principal_name}
                    </div>
                    <div className="text-[12.5px] text-slate-400 tabular-nums mt-0.5">
                      删除于 {formatDateTime(u.deleted_at).slice(5, 16)}
                    </div>
                  </div>
                  <div className="inline-flex items-center gap-0.5 shrink-0">
                    <Button size="xs" variant="secondary" disabled={processing} onClick={() => handleRestore([u.id])}>
                      恢复
                    </Button>
                    <Menu
                      trigger={
                        <IconButton label="更多操作" size="sm">
                          <MoreHorizontal className="w-4 h-4" />
                        </IconButton>
                      }
                      items={[
                        {
                          label: '彻底清除',
                          icon: <Trash2 className="w-4 h-4" />,
                          danger: true,
                          disabled: processing,
                          onClick: () => setConfirmTarget({ mode: 'single', ids: [u.id] }),
                        },
                      ]}
                    />
                  </div>
                </div>
              ))}
            </div> : <div className="tbl-wrap">
              <table className="tbl">
                <thead>
                  <tr>
                    <th className="w-9">
                      <Checkbox
                        aria-label="选择全部"
                        checked={allChecked}
                        indeterminate={someChecked}
                        onChange={toggleAll}
                      />
                    </th>
                    <th>用户</th>
                    <th>删除时间</th>
                    <th>剩余保留</th>
                    <th className="w-[1%] whitespace-nowrap text-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((u) => (
                    <tr key={u.id} className={selected.includes(u.id) ? 'row-selected' : undefined}>
                      <td>
                        <Checkbox
                          aria-label={u.user_principal_name}
                          checked={selected.includes(u.id)}
                          onChange={() => toggleOne(u.id)}
                        />
                      </td>
                      <td>
                        <div className="text-sm font-semibold text-slate-900">{u.display_name || '—'}</div>
                        <div className="font-mono text-[12.5px] text-slate-500">{u.user_principal_name}</div>
                      </td>
                      <td className="text-xs text-slate-500 tabular-nums whitespace-nowrap">
                        {formatDateTime(u.deleted_at)}
                      </td>
                      <td className="whitespace-nowrap">
                        {u.days_remaining !== null ? (
                          <Badge tone={u.days_remaining <= 5 ? 'danger' : 'warning'}>
                            剩 {u.days_remaining} 天
                          </Badge>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="w-[1%] text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            size="xs"
                            variant="secondary"
                            disabled={processing}
                            icon={<RotateCcw className="w-3 h-3" />}
                            onClick={() => handleRestore([u.id])}
                          >
                            恢复
                          </Button>
                          <Menu
                            trigger={
                              <IconButton label="更多操作" size="sm">
                                <MoreHorizontal className="w-4 h-4" />
                              </IconButton>
                            }
                            items={[
                              {
                                label: '彻底清除',
                                icon: <Trash2 className="w-4 h-4" />,
                                danger: true,
                                disabled: processing,
                                onClick: () => setConfirmTarget({ mode: 'single', ids: [u.id] }),
                              },
                            ]}
                          />
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>}
          </>
        )}
      </Card>

      <SelectionBar count={selected.length} onClear={() => setSelected([])}>
        <Button
          size="sm"
          variant="primary"
          loading={processing}
          icon={<RotateCcw className="w-3.5 h-3.5" />}
          onClick={() => handleRestore(selected)}
        >
          批量恢复
        </Button>
        <Menu
          size="sm"
          label="更多"
          items={[
            {
              label: '彻底清除',
              icon: <Trash2 className="w-4 h-4" />,
              danger: true,
              disabled: processing,
              onClick: () => setConfirmTarget({ mode: 'batch', ids: selected }),
            },
          ]}
        />
      </SelectionBar>

      <ResultDialog open={!!results.length} title="回收站处理结果" items={results} onClose={() => setResults([])} />
      <ConfirmDialog
        disabled={fetching || !!error}
        open={Boolean(confirmTarget)}
        title="彻底清除用户"
        danger
        loading={processing}
        loadingMessage={`正在永久清除 ${confirmTarget?.ids.length || 0} 人（微软 Graph 并发批处理中）…`}
        confirmText="永久清除"
        requireText={confirmTarget ? orgName : undefined}
        requireCheckLabel="我确认永久删除，无法通过回收站恢复"
        message={
          <div className="space-y-2">
            <div className="font-semibold">
              {orgName} · 永久清除 {confirmTarget?.ids.length} 人
            </div>
            <div className="max-h-36 overflow-y-auto rounded-lg border border-rose-200 bg-white p-2 text-xs font-mono text-slate-700 space-y-0.5 scrollbar-thin">
              {items
                .filter((i) => confirmTarget?.ids.includes(i.id))
                .map((i) => (
                  <div key={i.id} className="break-all">
                    {i.user_principal_name}
                  </div>
                ))}
            </div>
            <div className="text-xs">清除后无法恢复。</div>
          </div>
        }
        onCancel={() => setConfirmTarget(null)}
        onConfirm={handlePurge}
      />
    </div>
  )
}
