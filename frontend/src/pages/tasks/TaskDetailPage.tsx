import React, { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import {
  ArrowLeft,
  Download,
  FileSpreadsheet,
  FileText,
  KeyRound,
  MoreHorizontal,
  Pause,
  Play,
  RotateCcw,
  Square,
  Trash2,
} from 'lucide-react'
import { api, downloadFile, requestText } from '../../api/client'
import type { BatchTaskDetail } from '../../api/types'
import { ReviewTask } from '../../components/ReviewDeletion'
import { useToast } from '../../components/Toast'
import { markOrgSyncing } from '../../lib/optimistic'
import { invalidate, useQuery } from '../../lib/query'
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  DetailSkeleton,
  Field,
  IconButton,
  InlineProgress,
  Input,
  Menu,
  Modal,
  Notice,
  ProgressBar,
  Segmented,
  Select,
} from '../../ui'
import { copyToClipboard, formatDateTime, formatDuration } from '../../utils/format'

const STATUS_TONE: Record<string, 'neutral' | 'primary' | 'warning' | 'success' | 'danger'> = {
  pending: 'neutral',
  running: 'primary',
  paused: 'warning',
  completed: 'success',
  cancelled: 'neutral',
  failed: 'danger',
}

const SEP_KEY = 'office365.separator'

export function TaskDetailPage() {
  const { taskId } = useParams<{ taskId: string }>()
  const navigate = useNavigate()
  const { showToast } = useToast()
  const id = Number(taskId)

  const [separator, setSeparatorState] = useState(() => {
    try {
      return localStorage.getItem(SEP_KEY) || ' ---- '
    } catch {
      return ' ---- '
    }
  })
  const setSeparator = (val: string) => {
    setSeparatorState(val)
    try {
      localStorage.setItem(SEP_KEY, val)
    } catch {
      // ignore
    }
  }

  const [itemFilter, setItemFilter] = useState<'all' | 'success' | 'failed' | 'review'>('all')
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [check, setCheck] = useState<'start' | 'resume' | 'retry' | null>(null)
  const [busy, setBusy] = useState(false)

  // Claim credentials modal
  const [claimOpen, setClaimOpen] = useState(false)
  const [adminPassword, setAdminPassword] = useState('')
  const [claimFmt, setClaimFmt] = useState('txt')
  const [claiming, setClaiming] = useState(false)

  const prevStatusRef = useRef<string | null>(null)

  const queryKey = Number.isSafeInteger(id) && id > 0 ? `task:${id}:${itemFilter}` : null
  const { data: task, error, loading, fetching, refetch } = useQuery<BatchTaskDetail>(
    queryKey,
    (signal) => api.getTaskDetail(id, signal, itemFilter),
    {
      staleTime: 2_000,
      keepPrevious: false,
      refetchInterval: (t) =>
        t.status === 'running' ? 2_500 : t.status === 'paused' || t.status === 'pending' ? 30_000 : 0,
    },
  )

  // Update browser tab title while running and toast on completion
  useEffect(() => {
    if (!task) return
    const prev = prevStatusRef.current
    if (prev === 'running' && task.status === 'completed') {
      showToast(`成功 ${task.success_count} · 失败 ${task.fail_count - task.pending_review} · 待核实 ${task.pending_review}`, task.fail_count ? 'warning' : 'success')
    } else if (prev === 'running' && task.status === 'failed') {
      showToast(`任务失败：${task.name}`, 'error')
    }
    if (prev && prev !== task.status) {
      invalidate('tasks:')
      invalidate('dashboard:')
      if (task.org_id && task.status !== 'running') {
        if (prev === 'running' && task.status === 'completed') {
          markOrgSyncing(task.org_id, '批量任务已完成，微软目录索引同步中（约 5–30 秒）')
        }
        for (const key of ['users', 'summary', 'meta', 'recycle']) invalidate(`${key}:${task.org_id}`)
      }
    }
    prevStatusRef.current = task.status

    if (task.status === 'running') {
      document.title = `(${Math.round(task.progress_percent)}%) ${task.name}`
    } else {
      document.title = `${task.name} · Office365 Manager`
    }
  }, [task, showToast])

  useEffect(() => {
    return () => {
      document.title = 'Office365 Manager'
    }
  }, [])

  const closeClaim = () => {
    setClaimOpen(false)
    setAdminPassword('')
  }

  const collectCredentials = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!adminPassword || claiming) return
    setClaiming(true)
    const path = `/api/tasks/${id}/credentials`
    const init = {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: adminPassword, fmt: claimFmt === 'copy' ? 'txt' : claimFmt, separator }),
    }
    setAdminPassword('')
    try {
      if (claimFmt === 'copy') {
        const text = await requestText(path, init)
        if (!text.trim()) throw new Error('没有可领取的账号')
        if (!(await copyToClipboard(text))) throw new Error('复制失败，请下载 TXT')
        showToast('已复制全部账密，请及时清空剪贴板', 'success')
      } else {
        await downloadFile(path, `task_${id}.${claimFmt}`, init)
        showToast('已开始下载', 'success')
      }
      closeClaim()
    } catch (err: any) {
      showToast(err.message || '领取失败', 'error')
    } finally {
      setClaiming(false)
    }
  }

  const runAction = async (action: 'start' | 'pause' | 'resume' | 'cancel' | 'retry') => {
    setBusy(true)
    try {
      if (action === 'start') await api.startTask(id)
      else if (action === 'pause') await api.pauseTask(id)
      else if (action === 'resume') await api.resumeTask(id)
      else if (action === 'retry') {
        const res = await api.retryFailedTask(id)
        showToast(`已重置 ${res.retried} 条失败记录并开始重试`, 'success')
      } else await api.cancelTask(id)
      if (action !== 'retry') showToast('已提交', 'success')
      setConfirmCancel(false)
      setCheck(null)
      await refetch(true)
    } catch (err: any) {
      showToast(err.message || '操作失败', 'error')
    } finally {
      setBusy(false)
    }
  }

  const handleDelete = async () => {
    setBusy(true)
    try {
      await api.deleteTask(id)
      invalidate('tasks:')
      invalidate('dashboard:')
      showToast('已删除任务', 'success')
      navigate('/tasks')
    } catch (err: any) {
      showToast(err.message || '删除失败', 'error')
    } finally {
      setBusy(false)
    }
  }

  const handleExport = (fmt: 'txt' | 'csv' | 'xlsx') => {
    const qs = new URLSearchParams({ fmt, separator })
    downloadFile(`/api/tasks/${id}/export?${qs}`, `task_${id}.${fmt}`).catch((e) =>
      showToast(e.message, 'error'),
    )
  }

  const filteredItems = useMemo(() => {
    if (!task) return []
    if (itemFilter === 'all') return task.recent_items
    return task.recent_items.filter(it => itemFilter === 'review' ? it.pending_review : !it.pending_review && it.status === itemFilter)
  }, [task, itemFilter])

  if (!Number.isSafeInteger(id) || id < 1) {
    return (
      <Notice
        tone="danger"
        action={
          <Button size="sm" variant="secondary" onClick={() => navigate('/tasks')}>
            返回任务列表
          </Button>
        }
      >
        任务编号无效
      </Notice>
    )
  }

  if (loading && !task) {
    return (
      <Card>
        <DetailSkeleton />
      </Card>
    )
  }

  if (!task) {
    return (
      <Notice
        tone="danger"
        action={
          <>
            <Button size="sm" variant="secondary" onClick={() => refetch(true)}>
              重试
            </Button>
            <Button size="sm" variant="secondary" onClick={() => navigate('/tasks')}>
              任务列表
            </Button>
          </>
        }
      >
        {error || '未找到任务'}
      </Notice>
    )
  }

  const hasCredentials =
    task.processed_count > 0 &&
    (task.task_type.startsWith('batch_create') || task.task_type === 'batch_reset_password')
  const retryable = Math.max(0, task.fail_count - task.pending_review)
  const showCredBanner = hasCredentials && ['completed', 'cancelled', 'failed'].includes(task.status)

  return (
    <div className="space-y-5 animate-fade-in">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <IconButton label="返回任务列表" variant="secondary" onClick={() => navigate('/tasks')}>
            <ArrowLeft className="w-4 h-4" />
          </IconButton>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center justify-end gap-2 w-full sm:w-auto">
              <h1 className="text-xl font-semibold text-slate-900 line-clamp-2 sm:truncate">
                <span className="text-slate-400 font-mono text-base mr-1.5">#{task.id}</span>
                {task.name}
              </h1>
              <Badge tone={task.fail_count ? 'warning' : STATUS_TONE[task.status] || 'neutral'}>
                {task.status_label}
              </Badge>
            </div>
            <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
              {task.org_name} · {task.task_type_label} · 并发 {task.concurrency} · {formatDateTime(task.created_at)}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2 w-full sm:w-auto">
          {task.status === 'pending' && (
            <Button
              variant="primary"
              loading={busy}
              icon={<Play className="w-4 h-4" />}
              onClick={() => setCheck('start')}
            >
              启动
            </Button>
          )}
          {task.status === 'running' && (
            <>
              <Button variant="secondary" loading={busy} icon={<Pause className="w-4 h-4" />} onClick={() => runAction('pause')}>
                暂停
              </Button>
              <Button variant="danger-soft" icon={<Square className="w-4 h-4" />} onClick={() => setConfirmCancel(true)}>
                终止
              </Button>
            </>
          )}
          {task.status === 'paused' && (
            <>
              <Button
                variant="primary"
                loading={busy}
                icon={<Play className="w-4 h-4" />}
                onClick={() => setCheck('resume')}
              >
                继续
              </Button>
              <Button variant="danger-soft" icon={<Square className="w-4 h-4" />} onClick={() => setConfirmCancel(true)}>
                终止
              </Button>
            </>
          )}
          {['completed', 'failed', 'cancelled'].includes(task.status) && retryable > 0 && (
            <Button
              variant="primary"
              loading={busy}
              icon={<RotateCcw className="w-4 h-4" />}
              onClick={() => setCheck('retry')}
            >
              重试失败项 ({retryable})
            </Button>
          )}
          {task.status !== 'running' && (
            <Menu
              trigger={
                <IconButton label="更多操作" variant="secondary">
                  <MoreHorizontal className="w-4 h-4" />
                </IconButton>
              }
              items={[
                ...(hasCredentials
                  ? [
                      {
                        label: '下载账号密码',
                        icon: <KeyRound className="w-4 h-4" />,
                        onClick: () => setClaimOpen(true),
                      },
                    ]
                  : []),
                { label: '导出 Excel', icon: <FileSpreadsheet className="w-4 h-4" />, onClick: () => handleExport('xlsx') },
                { label: '导出 CSV', icon: <FileText className="w-4 h-4" />, onClick: () => handleExport('csv') },
                { label: '导出 TXT', icon: <FileText className="w-4 h-4" />, onClick: () => handleExport('txt') },
                {
                  label: '删除任务',
                  icon: <Trash2 className="w-4 h-4" />,
                  danger: true,
                  divider: true,
                  onClick: () => setConfirmDelete(true),
                },
              ]}
            />
          )}
        </div>
      </div>

      {error && (
        <Notice
          tone="warning"
          action={
            <Button size="sm" variant="secondary" onClick={() => refetch(true)}>
              重试
            </Button>
          }
        >
          刷新失败，当前显示上次结果。
        </Notice>
      )}

      {task.pending_review > 0 && <Notice tone="warning" action={<Button size="sm" onClick={() => setItemFilter('review')}>查看记录</Button>}>
        {task.pending_review} 条写入结果待核实，重试会自动跳过。请核对账号状态，密码重置需人工确认。
      </Notice>}
      {showCredBanner && (
        <Notice
          tone={task.fail_count > 0 ? 'warning' : 'success'}
          action={
            <Button variant="primary" size="sm" icon={<KeyRound className="w-3.5 h-3.5" />} onClick={() => setClaimOpen(true)}>
              下载账号密码
            </Button>
          }
        >
          {task.status_label} · 成功 {task.success_count} · 失败 {retryable} · 待核实 {task.pending_review}
        </Notice>
      )}

      {task.last_error && <Notice tone="warning">{task.last_error}</Notice>}

      {/* Metrics & Progress */}
      <Card className="relative overflow-hidden space-y-4">
        <InlineProgress active={fetching} />
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="bg-slate-50/70 border border-slate-200/70 rounded-xl p-3">
            <div className="text-xs text-slate-500">总数量</div>
            <div className="text-2xl font-semibold text-slate-900 tabular-nums mt-0.5">{task.total_count}</div>
          </div>
          <div className="bg-slate-50/70 border border-slate-200/70 rounded-xl p-3">
            <div className="text-xs text-slate-500">已处理</div>
            <div className="text-2xl font-semibold text-blue-600 tabular-nums mt-0.5">{task.processed_count}</div>
          </div>
          <div className="bg-slate-50/70 border border-slate-200/70 rounded-xl p-3">
            <div className="text-xs text-slate-500">成功</div>
            <div className="text-2xl font-semibold text-emerald-600 tabular-nums mt-0.5">{task.success_count}</div>
          </div>
          <div className="bg-slate-50/70 border border-slate-200/70 rounded-xl p-3">
            <div className="text-xs text-slate-500">失败</div>
            <div className="text-2xl font-semibold text-rose-600 tabular-nums mt-0.5">{retryable}</div>
          </div>
          <div className="col-span-2 sm:col-span-1 bg-slate-50/70 border border-slate-200/70 rounded-xl p-3">
            <div className="text-xs text-slate-500">速率 / 剩余</div>
            <div className="text-sm font-semibold text-slate-800 mt-1 tabular-nums">
              {task.rate_per_min ? `${task.rate_per_min}/分` : '—'}
              <div className="text-xs font-normal text-slate-500">{formatDuration(task.eta_seconds)}</div>
            </div>
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>
              总体进度
              {!!task.skipped_count && <span className="text-amber-700 ml-1.5">· {task.skipped_count} 人未执行</span>}
            </span>
            <span className="tabular-nums font-medium">{task.progress_percent}%</span>
          </div>
          <ProgressBar
            value={task.progress_percent}
            tone={task.fail_count ? 'warning' : task.status === 'completed' ? 'success' : 'primary'}
          />
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2 pt-3 border-t border-slate-100">
          {hasCredentials && !showCredBanner && (
            <Button size="sm" variant="primary" icon={<KeyRound className="w-3.5 h-3.5" />} onClick={() => setClaimOpen(true)}>
              下载账号密码
            </Button>
          )}
          <Menu
            size="sm"
            label="导出结果"
            icon={<Download className="w-3.5 h-3.5 text-slate-500" />}
            items={[
              { label: 'Excel (.xlsx)', icon: <FileSpreadsheet className="w-4 h-4" />, onClick: () => handleExport('xlsx') },
              { label: 'CSV (.csv)', icon: <FileText className="w-4 h-4" />, onClick: () => handleExport('csv') },
              { label: 'TXT (.txt)', icon: <FileText className="w-4 h-4" />, onClick: () => handleExport('txt') },
            ]}
          />
        </div>
      </Card>

      {/* Failure aggregation */}
      {task.failures.length > 0 && (
        <Card className="border-rose-200 space-y-2.5">
          <h2 className="text-sm font-semibold text-rose-800">待处理原因</h2>
          <div className="space-y-1.5">
            {task.failures.map((f, idx) => (
              <div
                key={idx}
                className="flex items-start justify-between gap-3 text-xs bg-rose-50 px-3 py-2 rounded-lg"
              >
                <span className="text-rose-900 break-all">{f.reason}</span>
                <Badge tone="danger" className="shrink-0">
                  {f.count} 次
                </Badge>
              </div>
            ))}
          </div>
        </Card>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Recent items */}
        <Card padding={false} className="overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-semibold text-slate-800">
              最近 100 条{itemFilter === 'review' ? '待核实' : itemFilter === 'failed' ? '失败' : itemFilter === 'success' ? '成功' : ''}记录
            </span>
            <div className="w-full sm:w-auto overflow-x-auto no-scrollbar">
              <Segmented
                size="sm"
                options={[
                  { value: 'all', label: '全部' },
                  { value: 'success', label: '成功' },
                  { value: 'failed', label: '失败' },
                  ...(task.pending_review ? [{ value: 'review', label: '待核实' }] : []),
                ]}
                value={itemFilter}
                onChange={(v) => setItemFilter(v as 'all' | 'success' | 'failed' | 'review')}
              />
            </div>
          </div>
          <div className="sm:hidden divide-y divide-slate-100 max-h-[60dvh] overflow-y-auto scrollbar-thin">
            {filteredItems.length === 0 ? (
              <div className="py-10 text-center text-xs text-slate-400">暂无记录</div>
            ) : (
              filteredItems.map((it) => (
                <div key={it.id} className="px-3.5 py-2.5 space-y-1 text-xs">
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-mono text-slate-700 break-all min-w-0 flex-1">{it.target_upn}</span>
                    <Badge
                      className="shrink-0"
                      tone={it.pending_review ? 'warning' : it.status === 'success' ? 'success' : 'danger'}
                    >
                      {it.pending_review ? '待核实' : it.status === 'success' ? '成功' : '失败'}
                    </Badge>
                  </div>
                  {it.message && <div className="text-slate-500 break-all leading-relaxed">{it.message}</div>}
                </div>
              ))
            )}
          </div>
          <div className="hidden sm:block max-h-96 overflow-auto scrollbar-thin">
            <table className="tbl text-xs">
              <thead>
                <tr>
                  <th>账号</th>
                  <th>状态</th>
                  <th>详情</th>
                </tr>
              </thead>
              <tbody>
                {filteredItems.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-10 text-center text-slate-400">
                      暂无记录
                    </td>
                  </tr>
                ) : (
                  filteredItems.map((it) => (
                    <tr key={it.id}>
                      <td className="font-mono text-slate-700 break-all">{it.target_upn}</td>
                      <td className="whitespace-nowrap">
                        <Badge tone={it.pending_review ? 'warning' : it.status === 'success' ? 'success' : 'danger'}>
                          {it.pending_review ? '待核实' : it.status === 'success' ? '成功' : '失败'}
                        </Badge>
                      </td>
                      <td className="text-slate-600 break-all">{it.message || '—'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Card>

        {/* Logs */}
        <details className="bg-slate-950 rounded-xl border border-slate-800 text-slate-100 self-start w-full overflow-hidden">
          <summary className="px-4 py-3 cursor-pointer text-sm font-medium select-none">
            运行日志 · 最近 120 行
          </summary>
          <pre className="px-4 pb-4 text-xs text-emerald-300 font-mono overflow-auto max-h-96 whitespace-pre-wrap break-all scrollbar-thin">
            {task.logs.length > 0 ? task.logs.join('\n') : '暂无日志'}
          </pre>
        </details>
      </div>

      {check && (
        <ReviewTask
          task={task}
          action={check}
          onCancel={() => setCheck(null)}
          onConfirm={() => (check === 'retry' ? runAction('retry') : runAction(check))}
        />
      )}

      {/* Claim credentials modal */}
      <Modal
        open={claimOpen}
        title="下载账号密码"
        subtitle={`${task.org_name} · ${task.name}`}
        busy={claiming}
        onClose={closeClaim}
        size="sm"
        footer={
          <>
            <Button variant="secondary" disabled={claiming} onClick={closeClaim}>
              取消
            </Button>
            <Button
              variant="primary"
              loading={claiming}
              disabled={!adminPassword}
              type="submit"
              form="claim-cred-form"
            >
              验证并领取
            </Button>
          </>
        }
      >
        <form id="claim-cred-form" onSubmit={collectCredentials} className="space-y-4">
          <Notice tone="info">
            包含所有成功创建或改密的账号，操作会记录到审计日志。
          </Notice>
          <Field label="领取方式">
            <Select value={claimFmt} onChange={(e) => setClaimFmt(e.target.value)}>
              <option value="txt">下载 TXT</option>
              <option value="xlsx">下载 Excel</option>
              <option value="csv">下载 CSV</option>
              <option value="copy">复制到剪贴板</option>
            </Select>
          </Field>
          {(claimFmt === 'txt' || claimFmt === 'copy') && (
            <Field label="TXT 分隔符">
              <Input
                value={separator}
                onChange={(e) => setSeparator(e.target.value)}
                className="font-mono"
              />
            </Field>
          )}
          <Field label="当前管理员密码" required>
            <Input
              autoComplete="current-password"
              required
              type="password"
              value={adminPassword}
              onChange={(e) => setAdminPassword(e.target.value)}
            />
          </Field>
        </form>
      </Modal>

      <ConfirmDialog
        open={confirmCancel}
        title="终止任务"
        message="确定终止该任务吗？未处理的项目将不再执行。"
        confirmText="确认终止"
        danger
        loading={busy}
        onConfirm={() => runAction('cancel')}
        onCancel={() => setConfirmCancel(false)}
      />

      <ConfirmDialog
        open={confirmDelete}
        title="删除任务"
        message="确定删除此任务及其所有日志和导出文件吗？"
        confirmText="确认删除"
        danger
        loading={busy}
        onConfirm={handleDelete}
        onCancel={() => setConfirmDelete(false)}
      />
    </div>
  )
}
