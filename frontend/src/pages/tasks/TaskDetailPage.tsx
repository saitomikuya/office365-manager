import React, { useEffect, useRef, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import {
  ArrowLeft,
  Download,
  FileSpreadsheet,
  FileText,
  KeyRound,
  MoreHorizontal,
  Square,
  Trash2,
} from 'lucide-react'
import { api, downloadFile, requestText } from '../../api/client'
import type { BatchTaskDetail, TaskItemFilter } from '../../api/types'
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
  Select,
} from '../../ui'
import { copyToClipboard, formatDateTime, formatDuration } from '../../utils/format'

import { Pager } from '../../components/OrganizationList'
import { ItemStatus, isActiveTask, ResolveTaskItem, TaskAction, TaskStatus } from './TaskControls'

const SEP_KEY = 'office365.separator'

export function TaskDetailPage() {
  const { taskId } = useParams<{ taskId: string }>()
  return <TaskDetail key={taskId} id={Number(taskId)} />
}

function TaskDetail({ id }: { id: number }) {
  const navigate = useNavigate()
  const { showToast } = useToast()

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

  const [itemFilter, changeFilter] = useState<TaskItemFilter>('all')
  const [itemPage, setItemPage] = useState(1)
  const [resolving, setResolving] = useState<BatchTaskDetail['recent_items'][number]>()
  const itemsRef = useRef<HTMLDivElement>(null)
  const setItemFilter = (filter: TaskItemFilter) => {
    changeFilter(filter)
    setItemPage(1)
    requestAnimationFrame(() => itemsRef.current?.scrollIntoView({ block: 'nearest' }))
  }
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

  const queryKey = Number.isSafeInteger(id) && id > 0 ? `task:${id}:${itemFilter}:${itemPage}` : null
  const { data: task, error, loading, fetching, refetch, previousData } = useQuery<BatchTaskDetail>(
    queryKey,
    (signal) => api.getTaskDetail(id, signal, itemFilter, itemPage),
    {
      staleTime: 2_000,
      keepPrevious: true,
      refetchInterval: (t) =>
        isActiveTask(t) ? 2_500 : t.status === 'paused' || t.status === 'pending' ? 30_000 : 0,
    },
  )

  // Update browser tab title while running and toast on completion
  useEffect(() => {
    if (!task) return
    const prev = prevStatusRef.current
    if (prev === 'running' && task.status === 'completed') {
      showToast(`成功 ${task.success_count} · 失败 ${task.fail_count - task.pending_review} · 待核实 ${task.pending_review}`, task.fail_count ? 'warning' : 'success')
    } else if (prev === 'running' && task.status === 'failed') {
      showToast(`任务失败 · ${task.name}`, 'error')
    }
    if (prev && prev !== task.status) {
      invalidate('tasks:')
      invalidate('dashboard:')
      if (task.org_id && !isActiveTask(task)) {
        if (prev === 'running' && task.status === 'completed') {
          markOrgSyncing(task.org_id, '批量任务已完成，微软目录索引同步中（约 5–30 秒）')
        }
        for (const key of ['users', 'summary', 'meta', 'recycle', 'badges']) invalidate(`${key}:${task.org_id}`)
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
      if (action !== 'retry') showToast(action === 'cancel' || action === 'pause'
        ? '已停止新请求，正在核对已发出的结果。' : '任务已提交', 'success')
      setConfirmCancel(false)
      setCheck(null)
      invalidate('tasks:')
      invalidate('task:' + id + ':')
      invalidate('dashboard:')
    } catch (err: any) {
      setCheck(null)
      void refetch(true)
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

  const filteredItems = previousData ? [] : task?.recent_items || []
  useEffect(() => {
    if (!previousData && task && task.item_page < itemPage) setItemPage(task.item_page)
  }, [task, previousData, itemPage])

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
  const retryable = task.confirmed_fail_count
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
            <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
              <h1 className="text-xl font-semibold text-slate-900 line-clamp-2 sm:truncate">
                <span className="text-slate-400 font-mono text-base mr-1.5">#{task.id}</span>
                {task.name}
              </h1>
              <TaskStatus task={task} />
            </div>
            <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
              {task.org_name} · {task.task_type_label} · 并发 {task.concurrency} · {formatDateTime(task.created_at)}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2 w-full sm:w-auto">
          <TaskAction task={task} busy={busy} onPause={() => void runAction('pause')} onReview={setCheck} />
          {['running', 'paused', 'failed'].includes(task.status) && (
            <Button variant="danger-soft" disabled={busy} icon={<Square size={15} />} onClick={() => setConfirmCancel(true)}>
              终止
            </Button>
          )}
          {!isActiveTask(task) && (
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
                  label: task.pending_review ? '核实结果后可删除' : '删除任务',
                  disabled: !!task.pending_review,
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

      {['pausing', 'stopping'].includes(task.status) && <Notice tone="info">
        已停止发送新请求。正在核对 {task.in_flight} 条已发出的请求，完成前不能继续或删除。
      </Notice>}
      {task.pending_review > 0 && <Notice tone="warning" action={<Button size="sm" onClick={() => setItemFilter('review')}>查看记录</Button>}>
        {task.pending_review} 条结果待核实，重试时会跳过。{isActiveTask(task) ? '任务停止后可核对。' : ''}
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
          账号密码需要管理员验证后下载，请妥善保管。
        </Notice>
      )}

      {task.last_error && <Notice tone="warning">{task.last_error}</Notice>}

      {/* Metrics & Progress */}
      <Card className="relative overflow-hidden space-y-4">
        <InlineProgress active={fetching} />
        <div className="grid grid-cols-3 sm:grid-cols-6 gap-2">
          {([
            ['未执行', task.unprocessed_count, 'pending', 'text-slate-800'],
            ['处理中', task.in_flight, 'pending', 'text-blue-700'],
            ['成功', task.success_count, 'success', 'text-emerald-700'],
            ['明确失败', retryable, 'failed', 'text-rose-700'],
            ['待核实', task.pending_review, 'review', 'text-amber-700'],
            ['另行处理', task.closed_count, 'closed', 'text-slate-800'],
          ] as const).map(([label, value, filter, tone]) => (
            <button key={label} type="button" onClick={() => setItemFilter(filter)}
              className="bg-slate-50/70 border border-slate-200/70 rounded-xl p-2.5 sm:p-3 hover:border-blue-400 text-left">
              <span className="block text-xs text-slate-600">{label}</span>
              <strong className={`block text-xl sm:text-2xl font-semibold tabular-nums mt-1 ${value ? tone : 'text-slate-500'}`}>{value}</strong>
            </button>
          ))}
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>
              已处理 {task.processed_count} / {task.total_count}
              {task.status === 'running' && !!task.rate_per_min && <span> · 每分钟 {task.rate_per_min} 人 · 预计还需 {formatDuration(task.eta_seconds)}</span>}
            </span>
            <span className="tabular-nums font-medium">{task.progress_percent}%</span>
          </div>
          <ProgressBar
            value={task.progress_percent}
            tone={task.fail_count ? 'warning' : task.status === 'completed' ? 'success' : 'primary'}
          />
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2">
          {task.requires_new_task && !!(task.unprocessed_count || retryable) &&
            <span className="mr-auto text-xs text-slate-600">旧任务未记录原租户配置。请核对已有账号，仅为剩余名单新建任务。</span>}
          {task.needs_recheck && !isActiveTask(task) && !!(task.unprocessed_count || retryable) &&
            <span className="mr-auto text-xs text-slate-600">请先重新核对原名单。账号或保护范围变化时会停止执行。</span>}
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

      <div ref={itemsRef} className="scroll-mt-20">
        <Card padding={false} className="overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-800">
              任务记录{!previousData && ' · ' + task.item_total}
            </h2>
            <Select aria-label="记录状态" value={itemFilter} onChange={e => setItemFilter(e.target.value as TaskItemFilter)} className="w-auto">
              <option value="all">已处理</option>
              <option value="pending">未执行和处理中</option>
              <option value="success">成功</option>
              <option value="failed">明确失败</option>
              <option value="review">待核实</option>
              <option value="closed">另行处理</option>
            </Select>
          </div>
          <div className="max-h-[56dvh] divide-y divide-slate-100 overflow-auto scrollbar-thin"
            tabIndex={0} role="region" aria-label="任务记录" key={itemFilter + ':' + itemPage}>
            {!filteredItems.length && <div className="py-10 text-center text-sm text-slate-500">
              {previousData ? '正在读取…' : '暂无记录'}
            </div>}
            {filteredItems.map(it => <div key={it.id} className="grid grid-cols-[minmax(0,1fr)_auto] md:grid-cols-[minmax(0,3fr)_8rem_minmax(0,4fr)] px-4 py-3 gap-x-3 gap-y-1 items-center text-xs">
              <span className="font-mono text-slate-700 break-all"><span className="mr-2 text-slate-500">#{it.seq}</span>{it.target_upn}</span>
              <span><ItemStatus item={it} disabled={isActiveTask(task) || busy} check={() => setResolving(it)} /></span>
              <span className="text-slate-600 break-all col-span-2 md:col-span-1">
                {it.message && (it.message.length > 100 || it.message.includes('\n')
                  ? <details><summary className="cursor-pointer">{it.message.slice(0, 60)}…</summary>
                    <p className="mt-2 whitespace-pre-line">{it.message}</p></details>
                  : it.message)}
              </span>
            </div>)}
          </div>
          {!previousData && <Pager page={itemPage} total={task.item_total} size={100} change={setItemPage} />}
        </Card>
      </div>
      <details className="bg-surface rounded-xl border border-slate-200 w-full overflow-hidden">
        <summary className="px-4 py-3 cursor-pointer text-sm font-medium select-none">
          运行日志 · 最近 120 行
        </summary>
        <pre tabIndex={0} aria-label="运行日志" className="bg-slate-950 p-4 text-xs text-emerald-300 font-mono overflow-auto max-h-96 whitespace-pre-wrap break-all scrollbar-thin">
          {task.logs.length > 0 ? task.logs.join('\n') : '暂无日志'}
        </pre>
      </details>
      {resolving && <ResolveTaskItem key={resolving.id} task={task} item={resolving} close={() => setResolving(undefined)} />}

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
        message={<><strong>{task.org_name} · {task.name}</strong>
          <p>停止发送新请求。已执行的操作无法撤回，已发出的请求会继续核对结果。</p></>}
        confirmText="确认终止"
        danger
        loading={busy}
        onConfirm={() => runAction('cancel')}
        onCancel={() => setConfirmCancel(false)}
      />

      <ConfirmDialog
        open={confirmDelete}
        title="删除任务"
        message={`确定删除 ${task.org_name} 的「${task.name}」及所有日志和导出文件吗？`}
        confirmText="确认删除"
        danger
        loading={busy}
        onConfirm={handleDelete}
        onCancel={() => setConfirmDelete(false)}
      />
    </div>
  )
}
